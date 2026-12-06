"""Tests for desktop cooperative shutdown coordination."""

import subprocess
import uuid

from unittest.mock import Mock

import pytest

import start_allamsec as desktop

from app.shutdown_control import (
    ShutdownController,
    ShutdownSignal,
    SESSION_ENV,
    PARENT_PID_ENV,
    PARENT_CREATED_ENV,
)


MODULES = [
    "dashboard.server",
    "app.monitor_launcher",
    "app.network_monitor_launcher",
]


@pytest.fixture
def controller(tmp_path):
    return ShutdownController(
        str(uuid.uuid4()),
        root=tmp_path / "shutdown",
    )


@pytest.mark.parametrize("module", MODULES)
@pytest.mark.parametrize("frozen", [False, True])
def test_shutdown_environment_propagation(
    module,
    frozen,
    controller,
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(
        desktop,
        "IS_FROZEN",
        frozen,
    )

    monkeypatch.setattr(
        desktop,
        "LOG_DIR",
        tmp_path / "logs",
    )

    monkeypatch.setattr(
        desktop,
        "PROJECT_ROOT",
        tmp_path,
    )

    monkeypatch.setenv(SESSION_ENV, "old-session")
    monkeypatch.setenv(PARENT_PID_ENV, "999")
    monkeypatch.setenv(PARENT_CREATED_ENV, "1")

    popen = Mock()

    monkeypatch.setattr(
        desktop.subprocess,
        "Popen",
        popen,
    )

    desktop.start_process(
        module,
        controller.session_id,
        shutdown_controller=controller,
    )

    environment = popen.call_args.kwargs["env"]

    for key, value in controller.environment().items():
        assert environment[key] == value

    assert (
        environment["ALLAMSEC_SESSION_ID"]
        == controller.session_id
    )

    signal = ShutdownSignal.from_environment(
        environment,
        root=controller.path.parent,
    )

    assert signal.managed
    assert not signal.is_set()

    controller.request_stop()

    assert signal.is_set()

    controller.cleanup()


def test_unmanaged_launch_removes_inherited_identity(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(
        desktop,
        "LOG_DIR",
        tmp_path / "logs",
    )

    monkeypatch.setenv(SESSION_ENV, "old-session")
    monkeypatch.setenv(PARENT_PID_ENV, "999")
    monkeypatch.setenv(PARENT_CREATED_ENV, "1")

    popen = Mock()

    monkeypatch.setattr(
        desktop.subprocess,
        "Popen",
        popen,
    )

    desktop.start_process(
        "dashboard.server",
        "standalone-test",
    )

    environment = popen.call_args.kwargs["env"]

    for key in (
        SESSION_ENV,
        PARENT_PID_ENV,
        PARENT_CREATED_ENV,
    ):
        assert key not in environment


def test_controller_session_mismatch_rejected(
    controller,
    tmp_path,
    monkeypatch,
):
    monkeypatch.setattr(
        desktop,
        "LOG_DIR",
        tmp_path / "logs",
    )

    popen = Mock()

    monkeypatch.setattr(
        desktop.subprocess,
        "Popen",
        popen,
    )

    with pytest.raises(
        ValueError,
        match="session mismatch",
    ):
        desktop.start_process(
            "dashboard.server",
            str(uuid.uuid4()),
            shutdown_controller=controller,
        )

    popen.assert_not_called()


def test_optional_monitor_receives_controller(
    controller,
    monkeypatch,
):
    start = Mock()

    monkeypatch.setattr(
        desktop,
        "start_process",
        start,
    )

    result = desktop.start_optional_monitor(
        "app.monitor_launcher",
        controller.session_id,
        shutdown_controller=controller,
    )

    assert result is start.return_value

    start.assert_called_once_with(
        "app.monitor_launcher",
        controller.session_id,
        shutdown_controller=controller,
    )


def test_shutdown_broadcast_before_wait(controller):
    processes = [Mock() for _ in range(3)]

    def wait_for_exit(timeout):
        assert controller.path.is_file()
        assert timeout >= 0
        return 0

    for process in processes:
        process.poll.return_value = None
        process.wait.side_effect = wait_for_exit

    components = tuple(
        (process, f"component-{index}")
        for index, process in enumerate(processes)
    )

    desktop.request_cooperative_shutdown(
        controller,
        components,
    )

    for process in processes:
        process.wait.assert_called_once()
        process.terminate.assert_not_called()
        process.kill.assert_not_called()

    controller.cleanup()


def test_shared_shutdown_deadline(
    controller,
    monkeypatch,
):
    first = Mock()
    second = Mock()
    third = Mock()

    for process in (first, second, third):
        process.poll.return_value = None
        process.wait.return_value = 0

    monkeypatch.setattr(
        desktop,
        "COOPERATIVE_SHUTDOWN_TIMEOUT",
        10,
    )

    clock = Mock(
        side_effect=[100, 101, 106, 112]
    )

    monkeypatch.setattr(
        desktop.time,
        "monotonic",
        clock,
    )

    desktop.request_cooperative_shutdown(
        controller,
        [
            (first, "first"),
            (second, "second"),
            (third, "third"),
        ],
    )

    first.wait.assert_called_once_with(timeout=9)
    second.wait.assert_called_once_with(timeout=4)
    third.wait.assert_called_once_with(timeout=0)

    controller.cleanup()


def test_shutdown_timeout_preserves_other_components(
    controller,
):
    first = Mock()
    second = Mock()

    first.poll.return_value = None
    second.poll.return_value = None

    first.wait.side_effect = subprocess.TimeoutExpired(
        cmd="first",
        timeout=1,
    )

    second.wait.return_value = 0

    desktop.request_cooperative_shutdown(
        controller,
        [
            (first, "first"),
            (second, "second"),
        ],
    )

    first.wait.assert_called_once()
    second.wait.assert_called_once()

    controller.cleanup()


def test_shutdown_skips_missing_and_exited_components(
    controller,
):
    exited = Mock()
    exited.poll.return_value = 0

    desktop.request_cooperative_shutdown(
        controller,
        [
            (None, "missing"),
            (exited, "exited"),
        ],
    )

    assert controller.path.is_file()

    exited.wait.assert_not_called()

    controller.cleanup()


def test_signal_publication_failure_preserves_fallback(
    monkeypatch,
):
    controller = Mock()
    process = Mock()

    controller.request_stop.side_effect = OSError(
        "Simulated filesystem failure."
    )

    desktop.request_cooperative_shutdown(
        controller,
        [(process, "dashboard")],
    )

    process.wait.assert_not_called()


def test_wait_failure_does_not_skip_other_components(
    controller,
):
    first = Mock()
    second = Mock()

    first.poll.return_value = None
    second.poll.return_value = None

    first.wait.side_effect = OSError(
        "Simulated process wait failure."
    )

    second.wait.return_value = 0

    desktop.request_cooperative_shutdown(
        controller,
        [
            (first, "first"),
            (second, "second"),
        ],
    )

    second.wait.assert_called_once()

    controller.cleanup()


def test_cleanup_after_all_components_exit(controller):
    controller.request_stop()

    process = Mock()
    process.poll.return_value = 0

    desktop.cleanup_shutdown_controller(
        controller,
        [
            (process, "dashboard"),
            (None, "monitor"),
        ],
    )

    assert not controller.path.exists()


def test_cleanup_retains_signal_for_active_component(
    controller,
):
    controller.request_stop()

    process = Mock()
    process.poll.return_value = None

    desktop.cleanup_shutdown_controller(
        controller,
        [(process, "dashboard")],
    )

    assert controller.path.is_file()

    controller.cleanup()


def test_cleanup_failure_is_logged(caplog):
    controller = Mock()

    controller.cleanup.side_effect = OSError(
        "Simulated cleanup failure."
    )

    desktop.cleanup_shutdown_controller(
        controller,
        [],
    )

    assert "Unable to clean up shutdown controller" in (
        caplog.text
    )


def test_missing_controller_is_safe():
    process = Mock()

    desktop.request_cooperative_shutdown(
        None,
        [(process, "dashboard")],
    )

    desktop.cleanup_shutdown_controller(
        None,
        [(process, "dashboard")],
    )

    process.poll.assert_not_called()
    process.wait.assert_not_called()
