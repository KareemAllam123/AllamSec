"""Regression tests for desktop shutdown result reporting."""

from unittest.mock import Mock, call

import pytest

import start_allamsec as desktop


@pytest.fixture
def shutdown_environment(monkeypatch):

    controller = Mock()

    components = (
        (Mock(name="network"), "Network monitor"),
        (Mock(name="authentication"), "Windows monitor"),
        (Mock(name="dashboard"), "Security dashboard"),
    )

    for process, _ in components:
        process.poll.return_value = 0

    cooperative = Mock()
    stop = Mock(return_value=True)

    monkeypatch.setattr(
        desktop,
        "request_cooperative_shutdown",
        cooperative,
    )

    monkeypatch.setattr(
        desktop,
        "stop_process",
        stop,
    )

    return controller, components, cooperative, stop


def test_successful_shutdown(shutdown_environment):

    controller, components, cooperative, stop = (
        shutdown_environment
    )

    assert desktop.shutdown_components(
        controller,
        components,
    ) is True

    cooperative.assert_called_once_with(
        controller,
        components,
    )

    assert stop.call_args_list == [
        call(process, name)
        for process, name in components
    ]

    controller.cleanup.assert_called_once_with()


@pytest.mark.parametrize("failed_index", [0, 1, 2])
def test_component_failure_retains_marker(
    shutdown_environment,
    failed_index,
):

    controller, components, _, stop = (
        shutdown_environment
    )

    results = [True, True, True]
    results[failed_index] = False

    stop.side_effect = results

    assert desktop.shutdown_components(
        controller,
        components,
    ) is False

    assert stop.call_count == 3

    controller.cleanup.assert_not_called()


@pytest.mark.parametrize("failed_index", [0, 1, 2])
def test_component_exception_does_not_skip_others(
    shutdown_environment,
    failed_index,
):

    controller, components, _, stop = (
        shutdown_environment
    )

    results = [True, True, True]
    results[failed_index] = RuntimeError(
        "Simulated component shutdown failure."
    )

    stop.side_effect = results

    assert desktop.shutdown_components(
        controller,
        components,
    ) is False

    assert stop.call_count == 3

    controller.cleanup.assert_not_called()


def test_cooperative_failure_uses_fallback(
    shutdown_environment,
):

    controller, components, cooperative, stop = (
        shutdown_environment
    )

    cooperative.side_effect = OSError(
        "Simulated cooperative shutdown failure."
    )

    assert desktop.shutdown_components(
        controller,
        components,
    ) is True

    assert stop.call_count == 3

    controller.cleanup.assert_called_once_with()


def test_active_component_prevents_cleanup(
    shutdown_environment,
):

    controller, components, _, _ = (
        shutdown_environment
    )

    components[0][0].poll.return_value = None

    assert desktop.shutdown_components(
        controller,
        components,
    ) is False

    controller.cleanup.assert_not_called()


def test_polling_failure_prevents_cleanup(
    shutdown_environment,
):

    controller, components, _, _ = (
        shutdown_environment
    )

    components[0][0].poll.side_effect = OSError(
        "Unable to determine process state."
    )

    assert desktop.shutdown_components(
        controller,
        components,
    ) is False

    controller.cleanup.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        OSError("Marker permission failure."),
        RuntimeError("Marker cleanup failure."),
    ],
)
def test_marker_cleanup_failure(
    shutdown_environment,
    error,
):

    controller, components, _, _ = (
        shutdown_environment
    )

    controller.cleanup.side_effect = error

    assert desktop.shutdown_components(
        controller,
        components,
    ) is False


def test_missing_controller(shutdown_environment):

    _, components, _, stop = shutdown_environment

    assert desktop.shutdown_components(
        None,
        components,
    ) is True

    assert stop.call_count == 3


def test_no_components(shutdown_environment):

    controller, _, _, stop = shutdown_environment

    assert desktop.shutdown_components(
        controller,
        (),
    ) is True

    stop.assert_not_called()
    controller.cleanup.assert_called_once_with()


def test_invalid_stop_result_is_not_success(
    shutdown_environment,
):

    controller, components, _, stop = (
        shutdown_environment
    )

    stop.return_value = None

    assert desktop.shutdown_components(
        controller,
        components,
    ) is False

    controller.cleanup.assert_not_called()


def test_cleanup_without_controller():

    assert desktop.cleanup_shutdown_controller(
        None,
        (),
    ) is True


def test_all_missing_processes(
    shutdown_environment,
):

    controller, _, _, _ = shutdown_environment

    assert desktop.shutdown_components(
        controller,
        (
            (None, "Network monitor"),
            (None, "Windows monitor"),
            (None, "Security dashboard"),
        ),
    ) is True

    controller.cleanup.assert_called_once_with()


def test_descendant_cleanup_before_marker_removal(
    shutdown_environment,
):

    controller, components, _, stop = (
        shutdown_environment
    )

    tracker = Mock()

    def cleanup():

        assert stop.call_count == 3

        controller.cleanup.assert_not_called()

        return True

    tracker.cleanup.side_effect = cleanup

    assert desktop.shutdown_components(
        controller,
        components,
        process_tracker=tracker,
    ) is True

    tracker.cleanup.assert_called_once_with()

    controller.cleanup.assert_called_once_with()


@pytest.mark.parametrize(
    "result",
    [False, None],
)
def test_descendant_cleanup_failure_retains_marker(
    shutdown_environment,
    result,
):

    controller, components, _, stop = (
        shutdown_environment
    )

    tracker = Mock()
    tracker.cleanup.return_value = result

    assert desktop.shutdown_components(
        controller,
        components,
        process_tracker=tracker,
    ) is False

    assert stop.call_count == 3

    controller.cleanup.assert_not_called()


def test_descendant_cleanup_exception_retains_marker(
    shutdown_environment,
):

    controller, components, _, stop = (
        shutdown_environment
    )

    tracker = Mock()

    tracker.cleanup.side_effect = RuntimeError(
        "Simulated descendant cleanup exception."
    )

    assert desktop.shutdown_components(
        controller,
        components,
        process_tracker=tracker,
    ) is False

    assert stop.call_count == 3

    controller.cleanup.assert_not_called()


def test_descendant_cleanup_runs_after_direct_failure(
    shutdown_environment,
):

    controller, components, _, stop = (
        shutdown_environment
    )

    tracker = Mock()
    tracker.cleanup.return_value = True

    stop.side_effect = [
        False,
        True,
        True,
    ]

    assert desktop.shutdown_components(
        controller,
        components,
        process_tracker=tracker,
    ) is False

    assert stop.call_count == 3

    tracker.cleanup.assert_called_once_with()

    controller.cleanup.assert_not_called()


def test_descendant_cleanup_without_shutdown_controller(
    shutdown_environment,
):

    _, components, _, stop = shutdown_environment

    tracker = Mock()
    tracker.cleanup.return_value = True

    assert desktop.shutdown_components(
        None,
        components,
        process_tracker=tracker,
    ) is True

    assert stop.call_count == 3

    tracker.cleanup.assert_called_once_with()
