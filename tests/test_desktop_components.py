"""Tests for AllamSec desktop component management."""

import sys

from unittest.mock import Mock, patch

import pytest

import start_allamsec as desktop


COMPONENTS = [
    (
        "dashboard.server",
        "--dashboard",
        "dashboard.log",
    ),
    (
        "app.monitor_launcher",
        "--monitor",
        "monitor.log",
    ),
    (
        "app.network_monitor_launcher",
        "--network-monitor",
        "network-monitor.log",
    ),
]


@pytest.mark.parametrize(
    "module,mode,log_name",
    COMPONENTS,
)
@pytest.mark.parametrize(
    "frozen",
    [False, True],
)
def test_component_process_command(
    module,
    mode,
    log_name,
    frozen,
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

    process = Mock()

    with patch.object(
        desktop.subprocess,
        "Popen",
        return_value=process,
    ) as popen:

        result = desktop.start_process(
            module,
            "test-desktop-session",
        )

    assert result is process

    args, kwargs = popen.call_args

    expected = (
        [sys.executable, mode]
        if frozen
        else [sys.executable, "-m", module]
    )

    assert args[0] == expected

    assert kwargs["cwd"] == tmp_path

    assert (
        kwargs["env"]["ALLAMSEC_SESSION_ID"]
        == "test-desktop-session"
    )

    assert (
        kwargs["stdin"]
        == desktop.subprocess.DEVNULL
    )

    assert (
        kwargs["stderr"]
        == desktop.subprocess.STDOUT
    )

    assert (
        tmp_path / "logs" / log_name
    ).is_file()


def test_unsupported_component_rejected():
    with patch.object(
        desktop.subprocess,
        "Popen",
    ) as popen:

        with pytest.raises(
            ValueError,
            match="Unsupported component",
        ):
            desktop.start_process(
                "unknown.component",
                "test-session",
            )

        popen.assert_not_called()


@pytest.mark.parametrize(
    "exit_code",
    [0, 1, 2],
)
def test_frozen_network_monitor_routing(
    exit_code,
    monkeypatch,
):
    monkeypatch.setattr(
        desktop,
        "IS_FROZEN",
        True,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "AllamSec.exe",
            "--network-monitor",
            "--cycles",
            "3",
        ],
    )

    with (
        patch.object(
            desktop,
            "configure_runtime_streams",
        ) as streams,
        patch(
            "app.network_monitor_launcher.main",
            return_value=exit_code,
        ) as network_main,
        patch.object(
            desktop,
            "main",
        ) as desktop_main,
    ):

        assert desktop.run_component() == exit_code

        streams.assert_called_once_with(
            "network-monitor"
        )

        network_main.assert_called_once_with()

        desktop_main.assert_not_called()

        assert sys.argv == [
            "AllamSec.exe",
            "--cycles",
            "3",
        ]


def test_stop_missing_process():
    desktop.stop_process(
        None,
        "Network monitor",
    )


def test_stop_already_exited_process():
    process = Mock()
    process.poll.return_value = 0

    desktop.stop_process(
        process,
        "Network monitor",
    )

    process.terminate.assert_not_called()
    process.kill.assert_not_called()


def test_stop_running_process():
    process = Mock()
    process.poll.return_value = None

    desktop.stop_process(
        process,
        "Network monitor",
    )

    process.terminate.assert_called_once_with()

    process.wait.assert_called_once_with(
        timeout=10,
    )

    process.kill.assert_not_called()


def test_stop_process_timeout():
    from unittest.mock import Mock, call
    import subprocess
    import start_allamsec as desktop

    process = Mock()
    process.poll.return_value = None

    process.wait.side_effect = [
        subprocess.TimeoutExpired(
            cmd="component",
            timeout=10,
        ),
        0,
    ]

    assert desktop.stop_process(
        process,
        "Test component",
    ) is True

    process.terminate.assert_called_once_with()
    process.kill.assert_called_once_with()

    assert process.wait.call_args_list == [
        call(timeout=10),
        call(timeout=5),
    ]
