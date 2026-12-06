"""Tests for cooperative dashboard shutdown."""

import sys
import uuid

from unittest.mock import Mock

import pytest

from app import shutdown_control
from app.shutdown_control import (
    ShutdownController,
    ShutdownSignal,
)
from dashboard import server
from dashboard import managed_server as managed


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    for key in (
        shutdown_control.SESSION_ENV,
        shutdown_control.PARENT_PID_ENV,
        shutdown_control.PARENT_CREATED_ENV,
    ):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def launcher(monkeypatch):
    monkeypatch.setattr(
        sys,
        "argv",
        ["dashboard.server"],
    )

    monkeypatch.setattr(
        server,
        "load_config",
        Mock(return_value={
            "dashboard": {
                "host": "127.0.0.1",
                "port": 5050,
            }
        }),
    )

    standalone = Mock()
    cooperative = Mock()

    monkeypatch.setattr(
        server,
        "serve",
        standalone,
    )

    monkeypatch.setattr(
        server,
        "serve_managed",
        cooperative,
    )

    return standalone, cooperative


@pytest.fixture
def controller(monkeypatch, tmp_path):
    root = tmp_path / "shutdown"

    monkeypatch.setattr(
        shutdown_control,
        "SHUTDOWN_DIR",
        root,
    )

    controller = ShutdownController(
        str(uuid.uuid4()),
        root=root,
    )

    for key, value in controller.environment().items():
        monkeypatch.setenv(key, value)

    yield controller

    controller.cleanup()


def test_standalone_dashboard(launcher):
    standalone, cooperative = launcher

    assert server.main() == 0

    standalone.assert_called_once_with(
        server.app,
        host="127.0.0.1",
        port=5050,
        threads=4,
    )

    cooperative.assert_not_called()


def test_managed_dashboard(launcher, controller):
    standalone, cooperative = launcher

    assert server.main() == 0

    standalone.assert_not_called()
    cooperative.assert_called_once()

    options = cooperative.call_args.kwargs

    assert options["host"] == "127.0.0.1"
    assert options["port"] == 5050
    assert options["threads"] == 4
    assert options["shutdown_signal"].managed


def test_existing_shutdown_signal(
    launcher,
    controller,
):
    _, cooperative = launcher

    controller.request_stop()

    assert server.main() == 0

    signal = cooperative.call_args.kwargs[
        "shutdown_signal"
    ]

    assert signal.is_set()


@pytest.mark.parametrize(
    "key",
    [
        shutdown_control.SESSION_ENV,
        shutdown_control.PARENT_PID_ENV,
        shutdown_control.PARENT_CREATED_ENV,
    ],
)
def test_incomplete_environment(
    launcher,
    controller,
    monkeypatch,
    key,
):
    standalone, cooperative = launcher

    monkeypatch.delenv(key)

    assert server.main() == 1

    standalone.assert_not_called()
    cooperative.assert_not_called()


@pytest.mark.parametrize(
    "key,value",
    [
        (shutdown_control.SESSION_ENV, "../invalid"),
        (shutdown_control.PARENT_PID_ENV, "0"),
        (shutdown_control.PARENT_CREATED_ENV, "nan"),
    ],
)
def test_invalid_environment(
    launcher,
    controller,
    monkeypatch,
    key,
    value,
):
    standalone, cooperative = launcher

    monkeypatch.setenv(key, value)

    assert server.main() == 1

    standalone.assert_not_called()
    cooperative.assert_not_called()


def test_managed_runtime_failure(
    launcher,
    controller,
):
    _, cooperative = launcher

    cooperative.side_effect = RuntimeError(
        "Simulated shutdown failure."
    )

    assert server.main() == 1


def test_parent_exit_detected(
    launcher,
    controller,
    monkeypatch,
):
    _, cooperative = launcher

    monkeypatch.setattr(
        shutdown_control,
        "parent_is_alive",
        lambda *args: False,
    )

    assert server.main() == 0

    signal = cooperative.call_args.kwargs[
        "shutdown_signal"
    ]

    assert signal.is_set()


def test_shutdown_before_server_creation(monkeypatch):
    signal = ShutdownSignal()
    signal.request_stop()

    factory = Mock()

    monkeypatch.setattr(
        managed,
        "create_server",
        factory,
    )

    managed.serve_managed(
        server.app,
        "127.0.0.1",
        5050,
        signal,
    )

    factory.assert_not_called()


@pytest.fixture
def lifecycle(monkeypatch):
    dispatcher = Mock()
    dispatcher.lock = __import__(
        "threading"
    ).Lock()

    dispatcher.threads = set()
    dispatcher.queue = []
    dispatcher.active_count = 0

    monkeypatch.setattr(
        managed,
        "ThreadedTaskDispatcher",
        Mock(return_value=dispatcher),
    )

    def create(*args, **kwargs):
        kwargs["map"][1] = Mock()
        return Mock()

    factory = Mock(side_effect=create)

    monkeypatch.setattr(
        managed,
        "create_server",
        factory,
    )

    stop = Mock()
    drain = Mock(return_value=True)
    close = Mock()

    monkeypatch.setattr(
        managed,
        "stop_accepting",
        stop,
    )

    monkeypatch.setattr(
        managed,
        "drain_requests",
        drain,
    )

    monkeypatch.setattr(
        managed,
        "close_connections",
        close,
    )

    return dispatcher, factory, stop, drain, close


def test_cooperative_server_shutdown(
    lifecycle,
    monkeypatch,
):
    dispatcher, factory, stop, drain, close = lifecycle

    signal = ShutdownSignal()

    def poll(*args, **kwargs):
        signal.request_stop()

    monkeypatch.setattr(
        managed,
        "poll_server",
        Mock(side_effect=poll),
    )

    managed.serve_managed(
        server.app,
        "127.0.0.1",
        5050,
        signal,
    )

    dispatcher.set_thread_count.assert_called_once_with(4)

    socket_map = factory.call_args.kwargs["map"]

    stop.assert_called_once_with(socket_map)

    drain.assert_called_once_with(
        socket_map,
        dispatcher,
    )

    close.assert_called_once_with(socket_map)

    dispatcher.shutdown.assert_called_once_with(
        cancel_pending=True,
        timeout=managed.WORKER_TIMEOUT,
    )


def test_startup_failure_cleans_resources(lifecycle):
    dispatcher, factory, stop, drain, close = lifecycle

    factory.side_effect = OSError(
        "Simulated socket binding failure."
    )

    with pytest.raises(OSError):
        managed.serve_managed(
            server.app,
            "127.0.0.1",
            5050,
            ShutdownSignal(),
        )

    close.assert_called_once()
    dispatcher.shutdown.assert_called_once()


def test_poll_failure_cleans_resources(
    lifecycle,
    monkeypatch,
):
    dispatcher, _, _, _, close = lifecycle

    monkeypatch.setattr(
        managed,
        "poll_server",
        Mock(side_effect=RuntimeError(
            "Simulated polling failure."
        )),
    )

    with pytest.raises(RuntimeError):
        managed.serve_managed(
            server.app,
            "127.0.0.1",
            5050,
            ShutdownSignal(),
        )

    close.assert_called_once()
    dispatcher.shutdown.assert_called_once()


def test_drain_failure_still_cleans_resources(
    lifecycle,
    monkeypatch,
):
    dispatcher, _, _, drain, close = lifecycle

    signal = ShutdownSignal()

    monkeypatch.setattr(
        managed,
        "poll_server",
        lambda *args: signal.request_stop(),
    )

    drain.side_effect = RuntimeError(
        "Simulated request drain failure."
    )

    with pytest.raises(RuntimeError):
        managed.serve_managed(
            server.app,
            "127.0.0.1",
            5050,
            signal,
        )

    close.assert_called_once()
    dispatcher.shutdown.assert_called_once()


def test_worker_timeout_reported(
    lifecycle,
    monkeypatch,
):
    dispatcher, _, _, _, _ = lifecycle

    dispatcher.threads = {1}

    signal = ShutdownSignal()

    monkeypatch.setattr(
        managed,
        "poll_server",
        lambda *args: signal.request_stop(),
    )

    with pytest.raises(
        RuntimeError,
        match="worker shutdown deadline",
    ):
        managed.serve_managed(
            server.app,
            "127.0.0.1",
            5050,
            signal,
        )


def test_empty_socket_map_drains():
    assert managed.drain_requests({}, Mock())


def test_poll_runs_single_iteration(monkeypatch):
    loop = Mock()

    monkeypatch.setattr(
        managed.wasyncore,
        "loop",
        loop,
    )

    socket_map = {}

    managed.poll_server(socket_map)

    loop.assert_called_once_with(
        timeout=0.25,
        map=socket_map,
        count=1,
    )
