"""Regression tests for trusted Windows executable resolution."""

import subprocess
from unittest.mock import patch

import pytest

from app import windows_system
from app import windows_permissions
from app import windows_event_collector
from app import restricted_event_reader


@pytest.fixture
def trusted_executable(tmp_path):
    directory = tmp_path / "System32"
    directory.mkdir()

    executable = directory / "wevtutil.exe"
    executable.touch()

    return executable


def test_resolver_returns_absolute_path(trusted_executable):
    with patch.object(
        windows_system,
        "get_windows_system_directory",
        return_value=trusted_executable.parent,
    ):
        result = windows_system.resolve_wevtutil()

    assert result == str(trusted_executable)
    assert trusted_executable.is_absolute()


def test_missing_executable_rejected(tmp_path):
    with patch.object(
        windows_system,
        "get_windows_system_directory",
        return_value=tmp_path,
    ):
        with pytest.raises(FileNotFoundError):
            windows_system.resolve_wevtutil()


def test_relative_directory_rejected():
    from pathlib import Path

    with patch.object(
        windows_system,
        "get_windows_system_directory",
        return_value=Path("relative-directory"),
    ):
        with pytest.raises(OSError):
            windows_system.resolve_wevtutil()


def test_working_directory_executable_ignored(
    tmp_path,
    trusted_executable,
    monkeypatch,
):
    untrusted = tmp_path / "wevtutil.exe"
    untrusted.touch()

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))

    with patch.object(
        windows_system,
        "get_windows_system_directory",
        return_value=trusted_executable.parent,
    ):
        result = windows_system.resolve_wevtutil()

    assert result == str(trusted_executable)
    assert result != str(untrusted)


@pytest.mark.parametrize(
    "module, function_name, arguments",
    [
        (
            restricted_event_reader,
            "read_authentication_events",
            (),
        ),
        (
            windows_event_collector,
            "collect_windows_events",
            (),
        ),
        (
            windows_event_collector,
            "collect_windows_events_since",
            (100, 500),
        ),
        (
            windows_permissions,
            "check_security_log_access",
            (),
        ),
    ],
)
def test_components_use_trusted_executable(
    module,
    function_name,
    arguments,
    trusted_executable,
):
    result = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout="",
        stderr="",
    )

    with patch.object(
        module,
        "resolve_wevtutil",
        return_value=str(trusted_executable),
    ):
        with patch.object(
            module.subprocess,
            "run",
            return_value=result,
        ) as run:
            getattr(module, function_name)(*arguments)

    run.assert_called_once()

    command = run.call_args.args[0]
    options = run.call_args.kwargs

    assert command[0] == str(trusted_executable)
    assert command[1] == "qe"
    assert command[2] == "Security"
    assert options["shell"] is False
    assert options["timeout"] > 0
    assert options["creationflags"] == (
        subprocess.CREATE_NO_WINDOW
    )


@pytest.mark.parametrize(
    "module, function_name",
    [
        (
            restricted_event_reader,
            "read_authentication_events",
        ),
        (
            windows_event_collector,
            "collect_windows_events",
        ),
        (
            windows_event_collector,
            "collect_windows_events_since",
        ),
    ],
)
def test_resolution_failure_prevents_execution(
    module,
    function_name,
):
    with patch.object(
        module,
        "resolve_wevtutil",
        side_effect=FileNotFoundError(
            "Utility missing"
        ),
    ):
        with patch.object(
            module.subprocess,
            "run",
        ) as run:
            with pytest.raises(RuntimeError):
                getattr(module, function_name)()

            run.assert_not_called()


def test_permission_checker_missing_utility():
    with patch.object(
        windows_permissions,
        "resolve_wevtutil",
        side_effect=FileNotFoundError(),
    ):
        with patch.object(
            windows_permissions.subprocess,
            "run",
        ) as run:
            result = (
                windows_permissions.check_security_log_access()
            )

    assert result["allowed"] is False
    assert result["reason"] == "utility_missing"
    run.assert_not_called()


def test_permission_checker_resolution_error():
    with patch.object(
        windows_permissions,
        "resolve_wevtutil",
        side_effect=OSError("Resolution failed"),
    ):
        with patch.object(
            windows_permissions.subprocess,
            "run",
        ) as run:
            result = (
                windows_permissions.check_security_log_access()
            )

    assert result["allowed"] is False
    assert result["reason"] == "system_error"
    run.assert_not_called()


def test_oversized_checkpoint_rejected():
    with patch.object(
        windows_event_collector,
        "resolve_wevtutil",
    ) as resolve:
        with patch.object(
            windows_event_collector.subprocess,
            "run",
        ) as run:
            with pytest.raises(ValueError):
                windows_event_collector.collect_windows_events_since(
                    last_record_id=2 ** 64,
                )

    resolve.assert_not_called()
    run.assert_not_called()
