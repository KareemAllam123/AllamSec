"""Tests for console-free runtime logging."""

import sys

import pytest

from app import runtime_logging


def test_existing_streams_are_preserved(
    monkeypatch,
    tmp_path,
):
    monkeypatch.setattr(
        runtime_logging,
        "LOG_DIR",
        tmp_path,
    )

    stdout = sys.stdout
    stderr = sys.stderr

    runtime_logging.configure_runtime_streams()

    assert sys.stdout is stdout
    assert sys.stderr is stderr
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "component",
    ["desktop", "dashboard", "monitor", "network-monitor"],
)
def test_missing_streams_are_restored(
    monkeypatch,
    tmp_path,
    component,
):
    monkeypatch.setattr(
        runtime_logging,
        "LOG_DIR",
        tmp_path,
    )

    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", None)
        patch.setattr(sys, "stderr", None)

        runtime_logging.configure_runtime_streams(
            component
        )

        stdout = sys.stdout
        stderr = sys.stderr

        try:
            assert stdout is not None
            assert stderr is not None

            print("Test standard output")
            print(
                "Test standard error",
                file=stderr,
            )

            stdout.flush()
            stderr.flush()

        finally:
            stdout.close()
            stderr.close()

    log_path = tmp_path / f"{component}.log"

    assert log_path.is_file()

    content = log_path.read_text(
        encoding="utf-8"
    )

    assert "Test standard output" in content
    assert "Test standard error" in content


@pytest.mark.parametrize(
    "component",
    [
        "",
        "unknown",
        "../invalid",
        None,
    ],
)
def test_invalid_components_are_rejected(component):
    with pytest.raises(ValueError):
        runtime_logging.configure_runtime_streams(
            component
        )


def test_configuration_is_idempotent(
    monkeypatch,
    tmp_path,
):
    monkeypatch.setattr(
        runtime_logging,
        "LOG_DIR",
        tmp_path,
    )

    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", None)
        patch.setattr(sys, "stderr", None)

        runtime_logging.configure_runtime_streams()

        stdout = sys.stdout
        stderr = sys.stderr

        try:
            runtime_logging.configure_runtime_streams()

            assert sys.stdout is stdout
            assert sys.stderr is stderr

        finally:
            stdout.close()
            stderr.close()


@pytest.mark.parametrize(
    "flag, component, module_name",
    [
        (
            "--dashboard",
            "dashboard",
            "dashboard.server",
        ),
        (
            "--monitor",
            "monitor",
            "app.monitor_launcher",
        ),
        (
            "--network-monitor",
            "network-monitor",
            "app.network_monitor_launcher",
        ),
    ],
)
def test_frozen_routing_with_real_runtime_logging(
    monkeypatch,
    tmp_path,
    flag,
    component,
    module_name,
):
    """Verify actual logging initialization during frozen routing."""

    import importlib

    from unittest.mock import Mock

    import start_allamsec as desktop

    module = importlib.import_module(module_name)

    entry_point = Mock(return_value=0)

    monkeypatch.setattr(
        module,
        "main",
        entry_point,
    )

    monkeypatch.setattr(
        desktop,
        "IS_FROZEN",
        True,
    )

    monkeypatch.setattr(
        desktop,
        "configure_runtime_streams",
        runtime_logging.configure_runtime_streams,
    )

    monkeypatch.setattr(
        runtime_logging,
        "LOG_DIR",
        tmp_path,
    )

    arguments = [
        "AllamSec.exe",
        flag,
        "--test-argument",
    ]

    with monkeypatch.context() as patch:

        patch.setattr(sys, "argv", arguments)
        patch.setattr(sys, "stdout", None)
        patch.setattr(sys, "stderr", None)

        try:
            result = desktop.run_component()

            assert result == 0

            entry_point.assert_called_once_with()

            assert sys.argv == [
                "AllamSec.exe",
                "--test-argument",
            ]

            assert sys.stdout is not None
            assert sys.stderr is not None

            print("Frozen runtime output")

            print(
                "Frozen runtime error output",
                file=sys.stderr,
            )

        finally:
            if sys.stdout is not None:
                sys.stdout.close()

            if sys.stderr is not None:
                sys.stderr.close()

    log_path = tmp_path / f"{component}.log"

    assert log_path.is_file()

    content = log_path.read_text(
        encoding="utf-8",
    )

    assert "Frozen runtime output" in content
    assert "Frozen runtime error output" in content


@pytest.mark.parametrize(
    "missing_stream",
    ["stdout", "stderr"],
)
def test_network_logging_restores_only_missing_stream(
    monkeypatch,
    tmp_path,
    missing_stream,
):
    monkeypatch.setattr(
        runtime_logging,
        "LOG_DIR",
        tmp_path,
    )

    preserved_stream = (
        "stderr"
        if missing_stream == "stdout"
        else "stdout"
    )

    original = getattr(
        sys,
        preserved_stream,
    )

    with monkeypatch.context() as patch:

        patch.setattr(
            sys,
            missing_stream,
            None,
        )

        runtime_logging.configure_runtime_streams(
            "network-monitor",
        )

        restored = getattr(
            sys,
            missing_stream,
        )

        try:
            assert restored is not None

            assert getattr(
                sys,
                preserved_stream,
            ) is original

            restored.write(
                "Network runtime logging test\n"
            )

            restored.flush()

        finally:
            restored.close()

    log_path = tmp_path / "network-monitor.log"

    assert log_path.is_file()

    assert (
        "Network runtime logging test"
        in log_path.read_text(encoding="utf-8")
    )


def test_network_logging_preserves_existing_content(
    monkeypatch,
    tmp_path,
):
    monkeypatch.setattr(
        runtime_logging,
        "LOG_DIR",
        tmp_path,
    )

    log_path = tmp_path / "network-monitor.log"

    log_path.write_text(
        "Previous monitoring session\n",
        encoding="utf-8",
    )

    with monkeypatch.context() as patch:

        patch.setattr(sys, "stdout", None)
        patch.setattr(sys, "stderr", None)

        runtime_logging.configure_runtime_streams(
            "network-monitor",
        )

        try:
            print("New monitoring session")

        finally:
            sys.stdout.close()
            sys.stderr.close()

    content = log_path.read_text(
        encoding="utf-8",
    )

    assert "Previous monitoring session" in content
    assert "New monitoring session" in content
