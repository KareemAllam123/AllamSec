"""Shutdown integration tests for the authentication launcher."""

import sys
import uuid

from copy import deepcopy
from unittest.mock import Mock

import pytest

from app import monitor_launcher as launcher
from app import shutdown_control
from app.config_manager import DEFAULT_CONFIG
from app.shutdown_control import (
    ShutdownController,
    ShutdownSignal,
)


@pytest.fixture
def runtime(monkeypatch, tmp_path):
    for name in (
        shutdown_control.SESSION_ENV,
        shutdown_control.PARENT_PID_ENV,
        shutdown_control.PARENT_CREATED_ENV,
    ):
        monkeypatch.delenv(name, raising=False)

    shutdown_root = tmp_path / "shutdown"

    monkeypatch.setattr(
        shutdown_control,
        "SHUTDOWN_DIR",
        shutdown_root,
    )

    config = deepcopy(DEFAULT_CONFIG)

    monkeypatch.setattr(
        launcher,
        "load_config",
        Mock(return_value=config),
    )

    checkpoint = tmp_path / "checkpoint.json"

    monkeypatch.setattr(
        launcher,
        "resolve_checkpoint_path",
        Mock(return_value=checkpoint),
    )

    monitor = Mock()

    monkeypatch.setattr(
        launcher,
        "monitor_windows",
        monitor,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        ["monitor_launcher"],
    )

    return {
        "monitor": monitor,
        "checkpoint": checkpoint,
        "shutdown_root": shutdown_root,
        "config": config,
    }


def create_controller(runtime, monkeypatch):
    controller = ShutdownController(
        str(uuid.uuid4()),
        root=runtime["shutdown_root"],
    )

    for name, value in controller.environment().items():
        monkeypatch.setenv(name, value)

    return controller


def test_standalone_launcher(runtime):
    assert launcher.main() == 0

    runtime["monitor"].assert_called_once()

    options = runtime["monitor"].call_args.kwargs

    assert "shutdown_signal" not in options

    assert options["collector"] is (
        launcher.collect_restricted_events
    )

    assert options["checkpoint_path"] == (
        runtime["checkpoint"]
    )


def test_managed_launcher(runtime, monkeypatch):
    create_controller(runtime, monkeypatch)

    assert launcher.main() == 0

    runtime["monitor"].assert_called_once()

    signal = runtime["monitor"].call_args.kwargs[
        "shutdown_signal"
    ]

    assert isinstance(signal, ShutdownSignal)
    assert signal.managed
    assert not signal.is_set()


def test_existing_shutdown_request(runtime, monkeypatch):
    controller = create_controller(
        runtime,
        monkeypatch,
    )

    controller.request_stop()

    try:
        assert launcher.main() == 0

        signal = runtime["monitor"].call_args.kwargs[
            "shutdown_signal"
        ]

        assert signal.managed
        assert signal.is_set()

    finally:
        controller.cleanup()


def test_shutdown_after_launcher_starts(
    runtime,
    monkeypatch,
):
    controller = create_controller(
        runtime,
        monkeypatch,
    )

    def run_monitor(**kwargs):
        signal = kwargs["shutdown_signal"]

        assert not signal.is_set()

        controller.request_stop()

        assert signal.is_set()

    runtime["monitor"].side_effect = run_monitor

    try:
        assert launcher.main() == 0

        runtime["monitor"].assert_called_once()

    finally:
        controller.cleanup()


@pytest.mark.parametrize(
    "missing_variable",
    [
        shutdown_control.SESSION_ENV,
        shutdown_control.PARENT_PID_ENV,
        shutdown_control.PARENT_CREATED_ENV,
    ],
)
def test_incomplete_shutdown_environment(
    runtime,
    monkeypatch,
    missing_variable,
):
    create_controller(runtime, monkeypatch)

    monkeypatch.delenv(missing_variable)

    assert launcher.main() == 1

    runtime["monitor"].assert_not_called()


@pytest.mark.parametrize(
    "variable,value",
    [
        (
            shutdown_control.SESSION_ENV,
            "invalid-session",
        ),
        (
            shutdown_control.SESSION_ENV,
            "../invalid",
        ),
        (
            shutdown_control.PARENT_PID_ENV,
            "invalid",
        ),
        (
            shutdown_control.PARENT_PID_ENV,
            "0",
        ),
        (
            shutdown_control.PARENT_PID_ENV,
            "-1",
        ),
        (
            shutdown_control.PARENT_CREATED_ENV,
            "invalid",
        ),
        (
            shutdown_control.PARENT_CREATED_ENV,
            "nan",
        ),
        (
            shutdown_control.PARENT_CREATED_ENV,
            "inf",
        ),
        (
            shutdown_control.PARENT_CREATED_ENV,
            "-1",
        ),
    ],
)
def test_invalid_shutdown_environment(
    runtime,
    monkeypatch,
    variable,
    value,
):
    create_controller(runtime, monkeypatch)

    monkeypatch.setenv(variable, value)

    assert launcher.main() == 1

    runtime["monitor"].assert_not_called()


def test_parent_identity_mismatch(
    runtime,
    monkeypatch,
):
    controller = create_controller(
        runtime,
        monkeypatch,
    )

    environment = controller.environment()

    created_at = float(
        environment[
            shutdown_control.PARENT_CREATED_ENV
        ]
    )

    monkeypatch.setenv(
        shutdown_control.PARENT_CREATED_ENV,
        str(created_at + 3600),
    )

    assert launcher.main() == 0

    signal = runtime["monitor"].call_args.kwargs[
        "shutdown_signal"
    ]

    assert signal.managed
    assert signal.is_set()


def test_managed_configuration_preserved(
    runtime,
    monkeypatch,
):
    create_controller(runtime, monkeypatch)

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "monitor_launcher",
            "--cycles",
            "3",
        ],
    )

    assert launcher.main() == 0

    options = runtime["monitor"].call_args.kwargs

    config = runtime["config"]

    assert options["max_cycles"] == 3

    assert options["interval"] == (
        config["monitoring"]["interval_seconds"]
    )

    assert options["max_events"] == (
        config["monitoring"]["max_events"]
    )

    assert options["detection_threshold"] == (
        config["detection"]["brute_force_threshold"]
    )

    assert options["detection_window"] == (
        config["detection"]["window_seconds"]
    )

    assert options["email_enabled"] == (
        config["notifications"]["email_enabled"]
    )

    assert options["minimum_severity"] == (
        config["notifications"]["minimum_severity"]
    )

    assert options["checkpoint_path"] == (
        runtime["checkpoint"]
    )

    assert options["collector"] is (
        launcher.collect_restricted_events
    )

    assert options["shutdown_signal"].managed


def test_invalid_cycles(runtime, monkeypatch):
    create_controller(runtime, monkeypatch)

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "monitor_launcher",
            "--cycles",
            "0",
        ],
    )

    assert launcher.main() == 1

    runtime["monitor"].assert_not_called()


@pytest.mark.parametrize(
    "error_type",
    [
        RuntimeError,
        OSError,
        ValueError,
    ],
)
def test_managed_monitor_failure(
    runtime,
    monkeypatch,
    error_type,
):
    create_controller(runtime, monkeypatch)

    runtime["monitor"].side_effect = error_type(
        "Simulated monitoring failure."
    )

    assert launcher.main() == 1

    runtime["monitor"].assert_called_once()


def test_shutdown_session_isolation(
    runtime,
    monkeypatch,
):
    first = create_controller(
        runtime,
        monkeypatch,
    )

    second = ShutdownController(
        str(uuid.uuid4()),
        root=runtime["shutdown_root"],
    )

    first.request_stop()

    try:
        for name, value in second.environment().items():
            monkeypatch.setenv(name, value)

        assert launcher.main() == 0

        signal = runtime["monitor"].call_args.kwargs[
            "shutdown_signal"
        ]

        assert signal.managed
        assert not signal.is_set()

    finally:
        first.cleanup()
        second.cleanup()
