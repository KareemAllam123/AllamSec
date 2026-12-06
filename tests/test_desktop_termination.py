"""Tests for bounded desktop termination fallback."""

import subprocess

from unittest.mock import Mock, call

import pytest

import start_allamsec as desktop


@pytest.fixture
def process():
    process = Mock()
    process.poll.return_value = None
    process.wait.return_value = 0
    return process


def timeout(seconds):
    return subprocess.TimeoutExpired(
        cmd="test-component",
        timeout=seconds,
    )


def test_missing_process():
    assert desktop.stop_process(
        None,
        "Missing component",
    ) is True


@pytest.mark.parametrize("exit_code", [0, 1, 2, -1])
def test_already_exited_process(process, exit_code):
    process.poll.return_value = exit_code

    assert desktop.stop_process(
        process,
        "Exited component",
    ) is True

    process.terminate.assert_not_called()
    process.kill.assert_not_called()
    process.wait.assert_not_called()


def test_normal_termination(process):
    assert desktop.stop_process(
        process,
        "Component",
    ) is True

    process.terminate.assert_called_once_with()
    process.wait.assert_called_once_with(timeout=10)
    process.kill.assert_not_called()


def test_termination_timeout_then_kill(process):
    process.wait.side_effect = [
        timeout(10),
        0,
    ]

    assert desktop.stop_process(
        process,
        "Component",
    ) is True

    process.terminate.assert_called_once_with()
    process.kill.assert_called_once_with()

    assert process.wait.call_args_list == [
        call(timeout=10),
        call(timeout=5),
    ]


def test_both_waits_timeout(process, caplog):
    process.wait.side_effect = [
        timeout(10),
        timeout(5),
    ]

    assert desktop.stop_process(
        process,
        "Component",
    ) is False

    assert process.wait.call_args_list == [
        call(timeout=10),
        call(timeout=5),
    ]

    assert "remains active" in caplog.text


def test_process_exits_before_kill(process):
    process.poll.side_effect = [
        None,
        0,
    ]

    process.wait.side_effect = timeout(10)

    assert desktop.stop_process(
        process,
        "Component",
    ) is True

    process.kill.assert_not_called()


def test_process_exits_after_final_timeout(process):
    process.poll.side_effect = [
        None,
        None,
        0,
    ]

    process.wait.side_effect = [
        timeout(10),
        timeout(5),
    ]

    assert desktop.stop_process(
        process,
        "Component",
    ) is True


@pytest.mark.parametrize(
    "exception_type",
    [
        OSError,
        PermissionError,
        ProcessLookupError,
    ],
)
def test_terminate_error_then_exit(
    process,
    exception_type,
):
    process.terminate.side_effect = exception_type(
        "Simulated termination error."
    )

    assert desktop.stop_process(
        process,
        "Component",
    ) is True

    process.wait.assert_called_once_with(timeout=10)
    process.kill.assert_not_called()


def test_terminate_error_then_kill(process):
    process.terminate.side_effect = PermissionError(
        "Simulated permission error."
    )

    process.wait.side_effect = [
        timeout(10),
        0,
    ]

    assert desktop.stop_process(
        process,
        "Component",
    ) is True

    process.kill.assert_called_once_with()


def test_kill_error_then_exit(process):
    process.kill.side_effect = ProcessLookupError(
        "Process already exited."
    )

    process.wait.side_effect = [
        timeout(10),
        0,
    ]

    assert desktop.stop_process(
        process,
        "Component",
    ) is True


def test_kill_error_and_process_remains_active(
    process,
):
    process.kill.side_effect = PermissionError(
        "Simulated permission error."
    )

    process.wait.side_effect = [
        timeout(10),
        timeout(5),
    ]

    assert desktop.stop_process(
        process,
        "Component",
    ) is False


def test_first_wait_os_error(process):
    process.wait.side_effect = [
        OSError("Simulated wait error."),
        0,
    ]

    assert desktop.stop_process(
        process,
        "Component",
    ) is True

    process.kill.assert_called_once_with()


def test_both_waits_os_error(process):
    process.wait.side_effect = [
        OSError("First wait error."),
        OSError("Second wait error."),
    ]

    assert desktop.stop_process(
        process,
        "Component",
    ) is False


def test_initial_poll_failure(process):
    process.poll.side_effect = OSError(
        "Simulated process inspection failure."
    )

    assert desktop.stop_process(
        process,
        "Component",
    ) is False

    process.terminate.assert_not_called()
    process.kill.assert_not_called()


def test_poll_failure_before_kill(process):
    process.poll.side_effect = [
        None,
        OSError("Simulated inspection failure."),
    ]

    process.wait.side_effect = timeout(10)

    assert desktop.stop_process(
        process,
        "Component",
    ) is False

    process.kill.assert_not_called()


def test_all_waits_have_explicit_timeouts(process):
    process.wait.side_effect = [
        timeout(10),
        timeout(5),
    ]

    desktop.stop_process(
        process,
        "Component",
    )

    for entry in process.wait.call_args_list:
        assert "timeout" in entry.kwargs
        assert 0 < entry.kwargs["timeout"] <= 10


def test_failed_component_does_not_prevent_next(
    process,
):
    process.wait.side_effect = [
        timeout(10),
        timeout(5),
    ]

    second = Mock()
    second.poll.return_value = None
    second.wait.return_value = 0

    assert desktop.stop_process(
        process,
        "First component",
    ) is False

    assert desktop.stop_process(
        second,
        "Second component",
    ) is True

    second.terminate.assert_called_once_with()
