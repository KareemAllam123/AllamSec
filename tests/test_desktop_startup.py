"""Tests for desktop startup configuration and process isolation."""

import sys

from copy import deepcopy
from unittest.mock import Mock, call

import pytest

import start_allamsec as desktop

from app.config_manager import DEFAULT_CONFIG
from app import shutdown_control


@pytest.fixture
def desktop_environment(tmp_path, monkeypatch):

    config = deepcopy(DEFAULT_CONFIG)

    process_tracker = Mock()
    process_tracker.register.return_value = True
    process_tracker.cleanup.return_value = True
    process_tracker.tracking_failed = False

    monkeypatch.setattr(
        desktop,
        "ComponentProcessTracker",
        Mock(return_value=process_tracker),
    )

    monkeypatch.setattr(
        shutdown_control,
        "SHUTDOWN_DIR",
        tmp_path / "shutdown",
    )

    dashboard_process = Mock(name="dashboard")
    auth_process = Mock(name="authentication")
    network_process = Mock(name="network")

    dashboard_process.poll.return_value = None
    auth_process.poll.return_value = None
    network_process.poll.return_value = None

    processes = {
        "dashboard.server": dashboard_process,
        "app.monitor_launcher": auth_process,
        "app.network_monitor_launcher": network_process,
    }

    webview = Mock()

    monkeypatch.setitem(
        sys.modules,
        "webview",
        webview,
    )

    monkeypatch.setattr(
        desktop,
        "PROJECT_ROOT",
        tmp_path,
    )

    monkeypatch.setattr(
        desktop,
        "LOG_DIR",
        tmp_path / "logs",
    )

    monkeypatch.setattr(
        desktop.os,
        "chdir",
        Mock(),
    )

    monkeypatch.setattr(
        desktop,
        "load_config",
        Mock(return_value=config),
    )

    monkeypatch.setattr(
        desktop,
        "check_port",
        Mock(),
    )

    monkeypatch.setattr(
        desktop,
        "check_security_log_access",
        Mock(return_value={"allowed": True}),
    )

    monkeypatch.setattr(
        desktop,
        "initialize_status",
        Mock(),
    )

    monkeypatch.setattr(
        desktop,
        "update_status",
        Mock(),
    )

    monkeypatch.setattr(
        desktop,
        "wait_for_dashboard",
        Mock(),
    )

    monkeypatch.setattr(
        desktop,
        "start_process",
        Mock(
            side_effect=lambda module, session_id, **kwargs:
                processes[module]
        ),
    )

    def stop_component(process, name):
        if process is not None:
            process.poll.return_value = 0

        return True

    monkeypatch.setattr(
        desktop,
        "stop_process",
        Mock(side_effect=stop_component),
    )

    monkeypatch.setattr(
        desktop,
        "show_error",
        Mock(),
    )

    return {
        "config": config,
        "webview": webview,
        "processes": processes,
        "process_tracker": process_tracker,
    }


@pytest.mark.parametrize(
    "enabled,allowed",
    [
        (True, True),
        (True, False),
        (False, True),
        (False, False),
    ],
)
def test_desktop_startup_combinations(
    desktop_environment,
    enabled,
    allowed,
):

    environment = desktop_environment

    environment["config"][
        "network_monitoring"
    ]["enabled"] = enabled

    desktop.check_security_log_access.return_value = {
        "allowed": allowed,
    }

    assert desktop.main() == 0

    modules = [
        entry.args[0]
        for entry in desktop.start_process.call_args_list
    ]

    expected = ["dashboard.server"]

    if allowed:
        expected.append("app.monitor_launcher")

    if enabled:
        expected.append(
            "app.network_monitor_launcher"
        )

    assert modules == expected

    environment["webview"].create_window.assert_called_once()
    environment["webview"].start.assert_called_once()

    desktop.show_error.assert_not_called()


def test_all_components_share_desktop_session(
    desktop_environment,
):

    assert desktop.main() == 0

    sessions = [
        entry.args[1]
        for entry in desktop.start_process.call_args_list
    ]

    assert len(sessions) == 3
    assert len(set(sessions)) == 1
    assert sessions[0]

    assert (
        desktop.initialize_status.call_args.kwargs[
            "session_id"
        ]
        == sessions[0]
    )


def test_dashboard_ready_before_monitor_start(
    desktop_environment,
):

    events = []

    processes = desktop_environment["processes"]

    def start_component(module, session_id, **kwargs):
        events.append(module)
        return processes[module]

    def dashboard_ready(*args, **kwargs):
        events.append("dashboard-ready")

    desktop.start_process.side_effect = start_component

    desktop.wait_for_dashboard.side_effect = (
        dashboard_ready
    )

    assert desktop.main() == 0

    assert events == [
        "dashboard.server",
        "dashboard-ready",
        "app.monitor_launcher",
        "app.network_monitor_launcher",
    ]


def test_desktop_closes_all_components(
    desktop_environment,
):

    processes = desktop_environment["processes"]

    assert desktop.main() == 0

    assert desktop.stop_process.call_args_list == [
        call(
            processes["app.network_monitor_launcher"],
            "Network monitor",
        ),
        call(
            processes["app.monitor_launcher"],
            "Windows monitor",
        ),
        call(
            processes["dashboard.server"],
            "Security dashboard",
        ),
    ]


def test_network_disabled_does_not_start_process(
    desktop_environment,
):

    desktop_environment["config"][
        "network_monitoring"
    ]["enabled"] = False

    assert desktop.main() == 0

    modules = [
        entry.args[0]
        for entry in desktop.start_process.call_args_list
    ]

    assert "app.network_monitor_launcher" not in modules

    desktop.stop_process.assert_any_call(
        None,
        "Network monitor",
    )


def test_network_monitor_independent_of_auth_permission(
    desktop_environment,
):

    desktop.check_security_log_access.return_value = {
        "allowed": False,
    }

    assert desktop.main() == 0

    modules = [
        entry.args[0]
        for entry in desktop.start_process.call_args_list
    ]

    assert modules == [
        "dashboard.server",
        "app.network_monitor_launcher",
    ]

    title = desktop_environment[
        "webview"
    ].create_window.call_args.kwargs["title"]

    assert "Authentication inactive" in title
    assert "Monitoring inactive" not in title


def test_both_monitors_disabled_title(
    desktop_environment,
):

    desktop_environment["config"][
        "network_monitoring"
    ]["enabled"] = False

    desktop.check_security_log_access.return_value = {
        "allowed": False,
    }

    assert desktop.main() == 0

    title = desktop_environment[
        "webview"
    ].create_window.call_args.kwargs["title"]

    assert "Monitoring inactive" in title


def test_invalid_configuration_prevents_startup(
    desktop_environment,
):

    desktop.load_config.side_effect = ValueError(
        "Invalid configuration."
    )

    assert desktop.main() == 1

    desktop.start_process.assert_not_called()
    desktop.show_error.assert_called_once()

    desktop_environment[
        "webview"
    ].create_window.assert_not_called()


@pytest.mark.parametrize(
    "host",
    ["0.0.0.0", "192.168.1.10", "localhost"],
)
def test_non_loopback_configuration_rejected(
    desktop_environment,
    host,
):

    desktop_environment["config"][
        "dashboard"
    ]["host"] = host

    assert desktop.main() == 1

    desktop.start_process.assert_not_called()
    desktop.show_error.assert_called_once()


def test_dashboard_startup_failure_prevents_monitors(
    desktop_environment,
):

    desktop.wait_for_dashboard.side_effect = RuntimeError(
        "Dashboard startup failed."
    )

    assert desktop.main() == 1

    modules = [
        entry.args[0]
        for entry in desktop.start_process.call_args_list
    ]

    assert modules == ["dashboard.server"]

    desktop.stop_process.assert_any_call(
        desktop_environment["processes"][
            "dashboard.server"
        ],
        "Security dashboard",
    )

    desktop_environment[
        "webview"
    ].create_window.assert_not_called()


def test_webview_failure_stops_all_components(
    desktop_environment,
):

    desktop_environment[
        "webview"
    ].start.side_effect = RuntimeError(
        "Webview startup failed."
    )

    assert desktop.main() == 1

    processes = desktop_environment["processes"]

    desktop.stop_process.assert_any_call(
        processes["app.network_monitor_launcher"],
        "Network monitor",
    )

    desktop.stop_process.assert_any_call(
        processes["app.monitor_launcher"],
        "Windows monitor",
    )

    desktop.stop_process.assert_any_call(
        processes["dashboard.server"],
        "Security dashboard",
    )

    desktop.show_error.assert_called_once()


def test_desktop_keyboard_interrupt_cleanup(
    desktop_environment,
):

    desktop_environment[
        "webview"
    ].start.side_effect = KeyboardInterrupt

    assert desktop.main() == 0

    assert desktop.stop_process.call_count == 3

    desktop.show_error.assert_not_called()


def test_desktop_session_marked_inactive_on_close(
    desktop_environment,
):

    assert desktop.main() == 0

    session_id = (
        desktop.initialize_status.call_args.kwargs[
            "session_id"
        ]
    )

    desktop.update_status.assert_called_with(
        session_id,
        collector_status="inactive",
        message="AllamSec desktop session closed.",
    )


@pytest.mark.parametrize(
    "module",
    [
        "app.monitor_launcher",
        "app.network_monitor_launcher",
    ],
)
@pytest.mark.parametrize(
    "exception_type",
    [OSError, RuntimeError],
)
def test_optional_monitor_launch_failure(
    desktop_environment,
    module,
    exception_type,
):

    processes = desktop_environment["processes"]

    def start_component(name, session_id, **kwargs):

        if name == module:
            raise exception_type(
                "Simulated startup failure."
            )

        return processes[name]

    desktop.start_process.side_effect = start_component

    assert desktop.main() == 0

    desktop_environment[
        "webview"
    ].create_window.assert_called_once()

    desktop_environment[
        "webview"
    ].start.assert_called_once()

    desktop.show_error.assert_not_called()

    other_module = (
        "app.network_monitor_launcher"
        if module == "app.monitor_launcher"
        else "app.monitor_launcher"
    )

    started_modules = [
        entry.args[0]
        for entry in desktop.start_process.call_args_list
    ]

    assert other_module in started_modules


def test_both_collectors_fail_to_launch(
    desktop_environment,
):

    processes = desktop_environment["processes"]

    def start_component(module, session_id, **kwargs):

        if module == "dashboard.server":
            return processes[module]

        raise OSError(
            "Simulated collector startup failure."
        )

    desktop.start_process.side_effect = start_component

    assert desktop.main() == 0

    desktop_environment[
        "webview"
    ].start.assert_called_once()

    desktop.show_error.assert_not_called()

    title = desktop_environment[
        "webview"
    ].create_window.call_args.kwargs["title"]

    assert "Monitoring inactive" in title


@pytest.mark.parametrize(
    "module",
    [
        "app.monitor_launcher",
        "app.network_monitor_launcher",
    ],
)
@pytest.mark.parametrize(
    "exit_code",
    [0, 1, 2],
)
def test_collector_exits_during_startup(
    desktop_environment,
    module,
    exit_code,
    caplog,
):

    process = desktop_environment["processes"][module]

    process.poll.return_value = exit_code

    assert desktop.main() == 0

    desktop_environment[
        "webview"
    ].start.assert_called_once()

    desktop.show_error.assert_not_called()

    assert (
        f"Monitoring component {module} "
        f"exited with code {exit_code}."
        in caplog.text
    )


def test_both_collectors_exit_during_startup(
    desktop_environment,
):

    processes = desktop_environment["processes"]

    processes[
        "app.monitor_launcher"
    ].poll.return_value = 1

    processes[
        "app.network_monitor_launcher"
    ].poll.return_value = 2

    assert desktop.main() == 0

    title = desktop_environment[
        "webview"
    ].create_window.call_args.kwargs["title"]

    assert "Monitoring inactive" in title

    desktop.show_error.assert_not_called()


def test_authentication_startup_failure_reported(
    desktop_environment,
):

    desktop_environment["processes"][
        "app.monitor_launcher"
    ].poll.return_value = 1

    assert desktop.main() == 0

    session_id = (
        desktop.initialize_status.call_args.kwargs[
            "session_id"
        ]
    )

    desktop.update_status.assert_any_call(
        session_id,
        collector_status="error",
        message=(
            "The Windows collector could not start. "
            "Check monitoring logs."
        ),
    )


def test_failure_reporting_error_is_isolated(
    desktop_environment,
):

    desktop_environment["processes"][
        "app.monitor_launcher"
    ].poll.return_value = 1

    def update_status(session_id, **kwargs):

        if kwargs["collector_status"] == "error":
            raise OSError(
                "Simulated health file failure."
            )

    desktop.update_status.side_effect = update_status

    assert desktop.main() == 0

    desktop_environment[
        "webview"
    ].start.assert_called_once()

    desktop.show_error.assert_not_called()


def test_dashboard_launch_failure_remains_fatal(
    desktop_environment,
):

    desktop.start_process.side_effect = OSError(
        "Simulated dashboard startup failure."
    )

    assert desktop.main() == 1

    desktop.start_process.assert_called_once()

    desktop.show_error.assert_called_once()

    desktop_environment[
        "webview"
    ].create_window.assert_not_called()


def test_network_failure_preserves_authentication(
    desktop_environment,
):

    processes = desktop_environment["processes"]

    processes[
        "app.network_monitor_launcher"
    ].poll.return_value = 2

    assert desktop.main() == 0

    desktop.stop_process.assert_any_call(
        processes["app.monitor_launcher"],
        "Windows monitor",
    )

    desktop.stop_process.assert_any_call(
        None,
        "Network monitor",
    )


def test_authentication_failure_preserves_network(
    desktop_environment,
):

    processes = desktop_environment["processes"]

    processes[
        "app.monitor_launcher"
    ].poll.return_value = 1

    assert desktop.main() == 0

    desktop.stop_process.assert_any_call(
        processes["app.network_monitor_launcher"],
        "Network monitor",
    )

    desktop.stop_process.assert_any_call(
        None,
        "Windows monitor",
    )


def test_desktop_shares_shutdown_controller(
    desktop_environment,
):
    assert desktop.main() == 0

    controllers = [
        entry.kwargs["shutdown_controller"]
        for entry in desktop.start_process.call_args_list
    ]

    assert len(controllers) == 3

    assert all(
        controller is controllers[0]
        for controller in controllers
    )

    controller = controllers[0]

    assert controller.session_id == (
        desktop.initialize_status.call_args.kwargs[
            "session_id"
        ]
    )

    assert not controller.path.exists()


def test_desktop_broadcasts_before_fallback(
    desktop_environment,
):
    processes = desktop_environment["processes"]

    observed = []

    def stop_component(process, name):
        controller = (
            desktop.start_process.call_args_list[0]
            .kwargs["shutdown_controller"]
        )

        assert controller.path.is_file()

        observed.append(name)

        if process is not None:
            process.poll.return_value = 0

        return True

    desktop.stop_process.side_effect = stop_component

    assert desktop.main() == 0

    assert observed == [
        "Network monitor",
        "Windows monitor",
        "Security dashboard",
    ]


def test_startup_failure_broadcasts_shutdown(
    desktop_environment,
):
    desktop.wait_for_dashboard.side_effect = RuntimeError(
        "Simulated dashboard startup failure."
    )

    observed = []

    def stop_component(process, name):
        controller = (
            desktop.start_process.call_args_list[0]
            .kwargs["shutdown_controller"]
        )

        assert controller.path.is_file()

        observed.append(name)

        if process is not None:
            process.poll.return_value = 0

        return True

    desktop.stop_process.side_effect = stop_component

    assert desktop.main() == 1

    assert "Security dashboard" in observed

    controller = (
        desktop.start_process.call_args_list[0]
        .kwargs["shutdown_controller"]
    )

    assert not controller.path.exists()


def test_incomplete_shutdown_returns_exit_code_two(
    desktop_environment,
):

    desktop.stop_process.side_effect = [
        False,
        True,
        True,
    ]

    assert desktop.main() == 2

    assert desktop.stop_process.call_count == 3

    controller = (
        desktop.start_process.call_args_list[0]
        .kwargs["shutdown_controller"]
    )

    assert controller.path.is_file()

    desktop.update_status.assert_called_with(
        controller.session_id,
        collector_status="error",
        message=(
            "AllamSec desktop shutdown "
            "was incomplete. Check the logs."
        ),
    )


def test_startup_failure_preserves_exit_code(
    desktop_environment,
):

    desktop.wait_for_dashboard.side_effect = RuntimeError(
        "Simulated startup failure."
    )

    desktop.stop_process.side_effect = [
        True,
        True,
        False,
    ]

    assert desktop.main() == 1

    assert desktop.stop_process.call_count == 3

    controller = (
        desktop.start_process.call_args_list[0]
        .kwargs["shutdown_controller"]
    )

    assert controller.path.is_file()

    desktop.update_status.assert_called_with(
        controller.session_id,
        collector_status="error",
        message=(
            "AllamSec desktop shutdown "
            "was incomplete. Check the logs."
        ),
    )


def test_shutdown_exception_still_stops_other_components(
    desktop_environment,
):

    desktop.stop_process.side_effect = [
        RuntimeError("Simulated shutdown exception."),
        True,
        True,
    ]

    assert desktop.main() == 2

    assert desktop.stop_process.call_count == 3


def test_final_status_exception_returns_failure(
    desktop_environment,
):

    desktop.update_status.side_effect = RuntimeError(
        "Simulated status publication failure."
    )

    assert desktop.main() == 2

    assert desktop.stop_process.call_count == 3


def test_desktop_starts_process_tracker(
    desktop_environment,
):

    tracker = desktop_environment["process_tracker"]

    assert desktop.main() == 0

    desktop.ComponentProcessTracker.assert_called_once_with()

    tracker.start.assert_called_once_with()
    tracker.cleanup.assert_called_once_with()


def test_desktop_registers_all_components(
    desktop_environment,
):

    tracker = desktop_environment["process_tracker"]
    processes = desktop_environment["processes"]

    assert desktop.main() == 0

    assert tracker.register.call_args_list == [
        call(
            processes["dashboard.server"],
            "Security dashboard",
        ),
        call(
            processes["app.monitor_launcher"],
            "Windows monitor",
        ),
        call(
            processes["app.network_monitor_launcher"],
            "Network monitor",
        ),
    ]


@pytest.mark.parametrize(
    "enabled,allowed",
    [
        (True, True),
        (True, False),
        (False, True),
        (False, False),
    ],
)
def test_tracker_respects_monitor_configuration(
    desktop_environment,
    enabled,
    allowed,
):

    environment = desktop_environment
    tracker = environment["process_tracker"]

    environment["config"][
        "network_monitoring"
    ]["enabled"] = enabled

    desktop.check_security_log_access.return_value = {
        "allowed": allowed,
    }

    assert desktop.main() == 0

    assert tracker.register.call_count == (
        1 + int(enabled) + int(allowed)
    )


def test_tracker_cleanup_on_dashboard_failure(
    desktop_environment,
):

    tracker = desktop_environment["process_tracker"]

    desktop.wait_for_dashboard.side_effect = RuntimeError(
        "Simulated dashboard startup failure."
    )

    assert desktop.main() == 1

    tracker.register.assert_called_once_with(
        desktop_environment["processes"]["dashboard.server"],
        "Security dashboard",
    )

    tracker.cleanup.assert_called_once_with()


def test_tracker_cleanup_on_webview_failure(
    desktop_environment,
):

    tracker = desktop_environment["process_tracker"]

    desktop_environment["webview"].start.side_effect = (
        RuntimeError("Simulated webview failure.")
    )

    assert desktop.main() == 1

    tracker.cleanup.assert_called_once_with()


def test_tracker_cleanup_failure_returns_exit_code_two(
    desktop_environment,
):

    tracker = desktop_environment["process_tracker"]

    tracker.cleanup.return_value = False

    assert desktop.main() == 2

    assert desktop.stop_process.call_count == 3

    controller = (
        desktop.start_process.call_args_list[0]
        .kwargs["shutdown_controller"]
    )

    assert controller.path.is_file()


def test_tracker_cleanup_exception_returns_exit_code_two(
    desktop_environment,
):

    tracker = desktop_environment["process_tracker"]

    tracker.cleanup.side_effect = RuntimeError(
        "Simulated descendant cleanup failure."
    )

    assert desktop.main() == 2

    assert desktop.stop_process.call_count == 3

    controller = (
        desktop.start_process.call_args_list[0]
        .kwargs["shutdown_controller"]
    )

    assert controller.path.is_file()


def test_tracker_start_failure_prevents_component_launch(
    desktop_environment,
):

    tracker = desktop_environment["process_tracker"]

    tracker.start.side_effect = RuntimeError(
        "Simulated tracker startup failure."
    )

    assert desktop.main() == 1

    desktop.start_process.assert_not_called()

    tracker.cleanup.assert_called_once_with()


def test_tracker_cleanup_preserves_startup_failure(
    desktop_environment,
):

    tracker = desktop_environment["process_tracker"]

    tracker.cleanup.return_value = False

    desktop.wait_for_dashboard.side_effect = RuntimeError(
        "Simulated startup failure."
    )

    assert desktop.main() == 1

    tracker.cleanup.assert_called_once_with()


def test_tracker_registers_exited_optional_component(
    desktop_environment,
):

    tracker = desktop_environment["process_tracker"]

    network = desktop_environment["processes"][
        "app.network_monitor_launcher"
    ]

    network.poll.return_value = 1

    assert desktop.main() == 0

    assert call(
        network,
        "Network monitor",
    ) in tracker.register.call_args_list

    tracker.cleanup.assert_called_once_with()


def test_tracker_cleanup_follows_direct_component_shutdown(
    desktop_environment,
):

    tracker = desktop_environment["process_tracker"]

    def cleanup():

        assert desktop.stop_process.call_count == 3

        return True

    tracker.cleanup.side_effect = cleanup

    assert desktop.main() == 0

    tracker.cleanup.assert_called_once_with()
