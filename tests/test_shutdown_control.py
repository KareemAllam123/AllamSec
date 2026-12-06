"""Tests for cooperative desktop shutdown infrastructure."""

import os
import threading
import uuid

import psutil
import pytest

from app import shutdown_control as shutdown


@pytest.fixture
def session_id():
    return str(uuid.uuid4())


@pytest.fixture
def controller(session_id, tmp_path):
    return shutdown.ShutdownController(
        session_id,
        root=tmp_path,
    )


@pytest.fixture
def signal(controller, tmp_path):
    return shutdown.ShutdownSignal.from_environment(
        controller.environment(),
        root=tmp_path,
    )


def test_valid_session_id(session_id):
    assert (
        shutdown.validate_session_id(session_id)
        == session_id
    )


@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        "",
        "../escape",
        r"..\escape",
        "invalid",
        "A" * 32,
        "a" * 32,
        "{00000000-0000-0000-0000-000000000000}",
    ],
)
def test_invalid_session_id(value):
    with pytest.raises(ValueError):
        shutdown.validate_session_id(value)


def test_shutdown_path(session_id, tmp_path):
    assert shutdown.get_shutdown_path(
        session_id,
        root=tmp_path,
    ) == tmp_path / f"{session_id}.stop"


@pytest.mark.parametrize(
    "pid,created_at",
    [
        (0, 100),
        (-1, 100),
        (True, 100),
        ("123", 100),
        (123, 0),
        (123, -1),
        (123, float("nan")),
        (123, float("inf")),
        (123, "100"),
        (123, True),
    ],
)
def test_invalid_parent_identity(pid, created_at):
    with pytest.raises(ValueError):
        shutdown.validate_parent_identity(
            pid,
            created_at,
        )


def test_controller_environment(controller):
    environment = controller.environment()

    assert (
        environment[shutdown.SESSION_ENV]
        == controller.session_id
    )

    assert (
        int(environment[shutdown.PARENT_PID_ENV])
        == os.getpid()
    )

    assert float(
        environment[shutdown.PARENT_CREATED_ENV]
    ) == psutil.Process().create_time()


def test_controller_initial_state(controller):
    assert not controller.path.exists()


def test_request_creates_signal(controller):
    controller.request_stop()

    assert controller.path.is_file()


def test_request_is_idempotent(controller):
    controller.request_stop()
    controller.request_stop()

    assert controller.path.is_file()


def test_cleanup_is_idempotent(controller):
    controller.request_stop()

    controller.cleanup()
    controller.cleanup()

    assert not controller.path.exists()


def test_cleanup_before_request(controller):
    controller.cleanup()

    assert not controller.path.exists()


def test_invalid_signal_path(controller):
    controller.path.mkdir(parents=True)

    with pytest.raises(RuntimeError):
        controller.request_stop()


def test_standalone_signal():
    signal = shutdown.ShutdownSignal.from_environment({})

    assert not signal.managed
    assert not signal.is_set()


def test_standalone_local_stop():
    signal = shutdown.ShutdownSignal()

    signal.request_stop()

    assert signal.is_set()


def test_managed_signal(signal):
    assert signal.managed
    assert not signal.is_set()


def test_managed_signal_detects_request(
    controller,
    signal,
):
    controller.request_stop()

    assert signal.is_set()


def test_managed_signal_remains_stopped(
    controller,
    signal,
):
    controller.request_stop()

    assert signal.is_set()

    controller.cleanup()

    assert signal.is_set()


def test_managed_local_stop(signal):
    signal.request_stop()

    assert signal.is_set()


def test_sessions_are_isolated(
    controller,
    signal,
    tmp_path,
):
    other = shutdown.ShutdownController(
        str(uuid.uuid4()),
        root=tmp_path,
    )

    other_signal = (
        shutdown.ShutdownSignal.from_environment(
            other.environment(),
            root=tmp_path,
        )
    )

    controller.request_stop()

    assert signal.is_set()
    assert not other_signal.is_set()


@pytest.mark.parametrize(
    "missing_key",
    [
        shutdown.SESSION_ENV,
        shutdown.PARENT_PID_ENV,
        shutdown.PARENT_CREATED_ENV,
    ],
)
def test_incomplete_environment(
    controller,
    missing_key,
):
    environment = controller.environment()

    del environment[missing_key]

    with pytest.raises(ValueError):
        shutdown.ShutdownSignal.from_environment(
            environment
        )


@pytest.mark.parametrize(
    "key,value",
    [
        (shutdown.SESSION_ENV, "../escape"),
        (shutdown.PARENT_PID_ENV, "invalid"),
        (shutdown.PARENT_PID_ENV, "0"),
        (shutdown.PARENT_CREATED_ENV, "invalid"),
        (shutdown.PARENT_CREATED_ENV, "nan"),
        (shutdown.PARENT_CREATED_ENV, "inf"),
    ],
)
def test_invalid_environment(controller, key, value):
    environment = controller.environment()

    environment[key] = value

    with pytest.raises(ValueError):
        shutdown.ShutdownSignal.from_environment(
            environment
        )


def test_parent_identity_without_session():
    with pytest.raises(ValueError):
        shutdown.ShutdownSignal(
            parent_pid=os.getpid(),
            parent_created_at=100,
        )


def test_current_process_identity():
    process = psutil.Process()

    assert shutdown.parent_is_alive(
        process.pid,
        process.create_time(),
    )


def test_reused_process_id_rejected():
    process = psutil.Process()

    assert not shutdown.parent_is_alive(
        process.pid,
        process.create_time() - 100,
    )


def test_missing_parent(monkeypatch):

    def missing(pid):
        raise psutil.NoSuchProcess(pid)

    monkeypatch.setattr(
        shutdown.psutil,
        "Process",
        missing,
    )

    assert not shutdown.parent_is_alive(
        123,
        100,
    )


def test_parent_access_denied(monkeypatch):

    def denied(pid):
        raise psutil.AccessDenied(pid)

    monkeypatch.setattr(
        shutdown.psutil,
        "Process",
        denied,
    )

    assert shutdown.parent_is_alive(
        123,
        100,
    )


def test_parent_termination_detected(
    monkeypatch,
    signal,
):
    monkeypatch.setattr(
        shutdown,
        "parent_is_alive",
        lambda *args: False,
    )

    assert signal.is_set()


def test_standalone_wait_timeout():
    signal = shutdown.ShutdownSignal()

    assert signal.wait(0.01) is False


def test_managed_wait_timeout(signal):
    assert signal.wait(0.01) is False


def test_zero_timeout(signal):
    assert signal.wait(0) is False


def test_wait_already_stopped(signal):
    signal.request_stop()

    assert signal.wait(60) is True


def test_wait_interrupted_by_local_request(signal):
    timer = threading.Timer(
        0.05,
        signal.request_stop,
    )

    timer.start()

    try:
        assert signal.wait(5) is True

    finally:
        timer.cancel()
        timer.join()


def test_wait_interrupted_by_desktop_request(
    controller,
    signal,
):
    timer = threading.Timer(
        0.05,
        controller.request_stop,
    )

    timer.start()

    try:
        assert signal.wait(5) is True

    finally:
        timer.cancel()
        timer.join()


def test_wait_detects_parent_termination(
    monkeypatch,
    signal,
):
    parent_alive = threading.Event()
    parent_alive.set()

    monkeypatch.setattr(
        shutdown,
        "parent_is_alive",
        lambda *args: parent_alive.is_set(),
    )

    timer = threading.Timer(
        0.05,
        parent_alive.clear,
    )

    timer.start()

    try:
        assert signal.wait(5) is True

    finally:
        timer.cancel()
        timer.join()


@pytest.mark.parametrize(
    "timeout",
    [
        None,
        True,
        "1",
        -1,
        float("nan"),
        float("inf"),
    ],
)
def test_invalid_wait_timeout(signal, timeout):
    with pytest.raises(ValueError):
        signal.wait(timeout)


def test_genuine_permission_error_preserved(
    controller,
    monkeypatch,
):
    from pathlib import Path

    def denied(*args, **kwargs):
        raise PermissionError("Access denied.")

    monkeypatch.setattr(Path, "open", denied)

    with pytest.raises(PermissionError):
        controller.request_stop()


@pytest.mark.parametrize(
    "error_type",
    [
        FileExistsError,
        PermissionError,
        IsADirectoryError,
    ],
)
def test_directory_collision_cross_platform(
    controller,
    monkeypatch,
    error_type,
):
    from pathlib import Path

    controller.path.mkdir(parents=True)

    def collision(*args, **kwargs):
        raise error_type("Directory collision.")

    monkeypatch.setattr(Path, "open", collision)

    with pytest.raises(
        RuntimeError,
        match="Invalid shutdown signal path",
    ):
        controller.request_stop()
