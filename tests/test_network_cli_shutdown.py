"""Tests for network CLI cooperative shutdown integration."""

import sys
import uuid

from copy import deepcopy
from unittest.mock import Mock

import pytest

from app import network_monitor as network
from app import shutdown_control as shutdown
from app.config_manager import DEFAULT_CONFIG


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    for key in (
        shutdown.SESSION_ENV,
        shutdown.PARENT_PID_ENV,
        shutdown.PARENT_CREATED_ENV,
    ):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def cli(monkeypatch, tmp_path):
    config = deepcopy(DEFAULT_CONFIG)
    config["network_monitoring"]["enabled"] = True

    monkeypatch.setattr(
        network,
        "load_config",
        lambda path: config,
    )

    monitor = Mock()

    monitor.run.return_value = {
        "failed_cycles": 0,
    }

    factory = Mock(return_value=monitor)

    monkeypatch.setattr(
        network,
        "NetworkMonitor",
        factory,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "network-monitor",
            "--db",
            str(tmp_path / "network.db"),
            "--cycles",
            "3",
            "--stop-on-error",
        ],
    )

    return config, factory, monitor


@pytest.fixture
def controller(monkeypatch, tmp_path):
    monkeypatch.setattr(
        shutdown,
        "SHUTDOWN_DIR",
        tmp_path / "shutdown",
    )

    controller = shutdown.ShutdownController(
        str(uuid.uuid4())
    )

    for key, value in controller.environment().items():
        monkeypatch.setenv(key, value)

    return controller


def test_standalone_cli(cli):
    _, factory, monitor = cli

    assert network.main() == 0

    signal = factory.call_args.kwargs["shutdown_signal"]

    assert isinstance(signal, shutdown.ShutdownSignal)
    assert not signal.managed
    assert not signal.is_set()

    monitor.run.assert_called_once_with(
        max_cycles=3,
        stop_on_error=True,
    )


def test_managed_cli(cli, controller):
    _, factory, monitor = cli

    assert network.main() == 0

    signal = factory.call_args.kwargs["shutdown_signal"]

    assert signal.managed
    assert not signal.is_set()

    monitor.run.assert_called_once()


def test_cli_detects_desktop_shutdown(cli, controller):
    _, factory, monitor = cli

    def run(**kwargs):
        signal = factory.call_args.kwargs["shutdown_signal"]

        assert not signal.is_set()

        controller.request_stop()

        assert signal.is_set()

        return {"failed_cycles": 0}

    monitor.run.side_effect = run

    assert network.main() == 0


def test_cli_detects_existing_shutdown(cli, controller):
    _, factory, _ = cli

    controller.request_stop()

    assert network.main() == 0

    signal = factory.call_args.kwargs["shutdown_signal"]

    assert signal.is_set()


def test_cli_detects_parent_exit(
    cli,
    controller,
    monkeypatch,
):
    _, factory, monitor = cli

    monkeypatch.setattr(
        shutdown,
        "parent_is_alive",
        lambda *args: False,
    )

    def run(**kwargs):
        signal = factory.call_args.kwargs["shutdown_signal"]

        assert signal.is_set()

        return {"failed_cycles": 0}

    monitor.run.side_effect = run

    assert network.main() == 0


@pytest.mark.parametrize(
    "missing_key",
    [
        shutdown.SESSION_ENV,
        shutdown.PARENT_PID_ENV,
        shutdown.PARENT_CREATED_ENV,
    ],
)
def test_incomplete_shutdown_environment(
    cli,
    controller,
    monkeypatch,
    missing_key,
):
    _, factory, monitor = cli

    monkeypatch.delenv(missing_key)

    assert network.main() == 1

    factory.assert_not_called()
    monitor.run.assert_not_called()


@pytest.mark.parametrize(
    "key,value",
    [
        (shutdown.SESSION_ENV, "../invalid"),
        (shutdown.SESSION_ENV, ""),
        (shutdown.PARENT_PID_ENV, "invalid"),
        (shutdown.PARENT_PID_ENV, "0"),
        (shutdown.PARENT_CREATED_ENV, "invalid"),
        (shutdown.PARENT_CREATED_ENV, "nan"),
        (shutdown.PARENT_CREATED_ENV, "inf"),
    ],
)
def test_invalid_shutdown_environment(
    cli,
    controller,
    monkeypatch,
    key,
    value,
):
    _, factory, monitor = cli

    monkeypatch.setenv(key, value)

    assert network.main() == 1

    factory.assert_not_called()
    monitor.run.assert_not_called()


def test_disabled_monitor_skips_shutdown_setup(
    cli,
    monkeypatch,
):
    config, factory, monitor = cli

    config["network_monitoring"]["enabled"] = False

    monkeypatch.setenv(
        shutdown.SESSION_ENV,
        "invalid",
    )

    assert network.main() == 0

    factory.assert_not_called()
    monitor.run.assert_not_called()


def test_managed_cli_preserves_failure_exit_code(
    cli,
    controller,
):
    _, _, monitor = cli

    monitor.run.return_value = {
        "failed_cycles": 1,
    }

    assert network.main() == 1


def test_managed_cli_preserves_lock_exit_code(
    cli,
    controller,
):
    _, _, monitor = cli

    monitor.run.side_effect = (
        network.MonitorAlreadyRunningError(
            "Monitor already running."
        )
    )

    assert network.main() == 2


def test_managed_cli_preserves_runtime_error(
    cli,
    controller,
):
    _, _, monitor = cli

    monitor.run.side_effect = RuntimeError(
        "Simulated monitoring failure."
    )

    assert network.main() == 1
