"""Tests for the dedicated network monitoring launcher."""

import pytest

from unittest.mock import patch

from app.network_monitor_launcher import main


@pytest.mark.parametrize("exit_code", [0, 1, 2])
def test_preserves_engine_exit_code(exit_code):
    with patch(
        "app.network_monitor_launcher.run_network_monitor",
        return_value=exit_code,
    ) as engine:

        assert main() == exit_code

        engine.assert_called_once_with()


def test_keyboard_interrupt_returns_success():
    with patch(
        "app.network_monitor_launcher.run_network_monitor",
        side_effect=KeyboardInterrupt,
    ):

        assert main() == 0


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("Startup failed"),
        OSError("Unable to access database"),
        ValueError("Invalid configuration"),
        PermissionError("Access denied"),
    ],
)
def test_unexpected_failure_returns_error(error):
    with patch(
        "app.network_monitor_launcher.run_network_monitor",
        side_effect=error,
    ):

        assert main() == 1


@pytest.mark.parametrize("exit_code", [0, 2])
def test_argparse_exit_is_preserved(exit_code):
    with patch(
        "app.network_monitor_launcher.run_network_monitor",
        side_effect=SystemExit(exit_code),
    ):

        with pytest.raises(SystemExit) as error:
            main()

        assert error.value.code == exit_code


def test_unexpected_failure_is_logged(caplog):
    with patch(
        "app.network_monitor_launcher.run_network_monitor",
        side_effect=RuntimeError("Test failure"),
    ):

        assert main() == 1

    assert (
        "Unable to launch AllamSec network monitoring."
        in caplog.text
    )
