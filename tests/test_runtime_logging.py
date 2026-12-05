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


@pytest.fixture
def frozen_logging(monkeypatch, tmp_path):
    """Simulate direct frozen execution."""

    monkeypatch.setattr(
        runtime_logging, "IS_FROZEN", True
    )

    monkeypatch.setattr(
        runtime_logging, "LOG_DIR", tmp_path
    )

    monkeypatch.delenv(
        runtime_logging.PARENT_LOG_ENV,
        raising=False,
    )

    return tmp_path


@pytest.mark.parametrize(
    "component",
    ["desktop", "dashboard", "monitor", "network-monitor"],
)
def test_frozen_console_output_is_mirrored(
    monkeypatch,
    frozen_logging,
    component,
):
    import io

    console_out = io.StringIO()
    console_err = io.StringIO()

    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", console_out)
        patch.setattr(sys, "stderr", console_err)

        runtime_logging.configure_runtime_streams(component)

        try:
            print("Standard output message")
            print("Standard error message", file=sys.stderr)

            sys.stdout.flush()
            sys.stderr.flush()

        finally:
            sys.stdout.close()
            sys.stderr.close()

    content = (
        frozen_logging / f"{component}.log"
    ).read_text(encoding="utf-8")

    assert content.count("Standard output message") == 1
    assert content.count("Standard error message") == 1

    assert console_out.getvalue() == "Standard output message\n"
    assert console_err.getvalue() == "Standard error message\n"

    assert not console_out.closed
    assert not console_err.closed


@pytest.mark.parametrize(
    "component",
    ["desktop", "dashboard", "monitor", "network-monitor"],
)
def test_parent_managed_logging_is_not_duplicated(
    monkeypatch,
    frozen_logging,
    component,
):
    import io

    log_path = frozen_logging / f"{component}.log"

    monkeypatch.setenv(
        runtime_logging.PARENT_LOG_ENV,
        component,
    )

    with log_path.open(
        "a", encoding="utf-8"
    ) as parent_log:

        with monkeypatch.context() as patch:
            patch.setattr(sys, "stdout", parent_log)
            patch.setattr(sys, "stderr", parent_log)

            runtime_logging.configure_runtime_streams(component)

            assert sys.stdout is parent_log
            assert sys.stderr is parent_log

            print("Parent-managed message")
            sys.stdout.flush()

    content = log_path.read_text(encoding="utf-8")

    assert content.count("Parent-managed message") == 1


@pytest.mark.parametrize(
    "missing_stream",
    ["stdout", "stderr"],
)
@pytest.mark.parametrize(
    "component",
    ["dashboard", "network-monitor"],
)
def test_frozen_partial_stream_availability(
    monkeypatch,
    frozen_logging,
    component,
    missing_stream,
):
    import io

    console = io.StringIO()

    existing_stream = (
        "stderr"
        if missing_stream == "stdout"
        else "stdout"
    )

    with monkeypatch.context() as patch:
        patch.setattr(sys, missing_stream, None)
        patch.setattr(sys, existing_stream, console)

        runtime_logging.configure_runtime_streams(component)

        try:
            getattr(sys, missing_stream).write(
                "Restored stream message\n"
            )

            getattr(sys, existing_stream).write(
                "Mirrored stream message\n"
            )

            sys.stdout.flush()
            sys.stderr.flush()

        finally:
            sys.stdout.close()
            sys.stderr.close()

    content = (
        frozen_logging / f"{component}.log"
    ).read_text(encoding="utf-8")

    assert content.count("Restored stream message") == 1
    assert content.count("Mirrored stream message") == 1

    assert console.getvalue() == "Mirrored stream message\n"


@pytest.mark.parametrize(
    "component",
    ["dashboard", "network-monitor"],
)
def test_frozen_mirroring_is_idempotent(
    monkeypatch,
    frozen_logging,
    component,
):
    import io

    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", io.StringIO())
        patch.setattr(sys, "stderr", io.StringIO())

        runtime_logging.configure_runtime_streams(component)

        stdout = sys.stdout
        stderr = sys.stderr

        try:
            runtime_logging.configure_runtime_streams(component)

            assert sys.stdout is stdout
            assert sys.stderr is stderr

            print("Single mirrored message")

        finally:
            stdout.close()
            stderr.close()

    content = (
        frozen_logging / f"{component}.log"
    ).read_text(encoding="utf-8")

    assert content.count("Single mirrored message") == 1


@pytest.mark.parametrize(
    "component",
    ["dashboard", "network-monitor"],
)
def test_frozen_mirroring_preserves_previous_logs(
    monkeypatch,
    frozen_logging,
    component,
):
    import io

    log_path = frozen_logging / f"{component}.log"

    log_path.write_text(
        "Previous session\n",
        encoding="utf-8",
    )

    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", io.StringIO())
        patch.setattr(sys, "stderr", io.StringIO())

        runtime_logging.configure_runtime_streams(component)

        try:
            print("New session")

        finally:
            sys.stdout.close()
            sys.stderr.close()

    content = log_path.read_text(encoding="utf-8")

    assert content.count("Previous session") == 1
    assert content.count("New session") == 1


def test_unrelated_parent_marker_does_not_disable_mirroring(
    monkeypatch,
    frozen_logging,
):
    import io

    monkeypatch.setenv(
        runtime_logging.PARENT_LOG_ENV,
        "dashboard",
    )

    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", io.StringIO())
        patch.setattr(sys, "stderr", io.StringIO())

        runtime_logging.configure_runtime_streams(
            "network-monitor"
        )

        try:
            print("Independent network component")

        finally:
            sys.stdout.close()
            sys.stderr.close()

    content = (
        frozen_logging / "network-monitor.log"
    ).read_text(encoding="utf-8")

    assert "Independent network component" in content


@pytest.mark.parametrize(
    "component",
    ["dashboard", "network-monitor"],
)
def test_parent_managed_missing_streams_are_restored(
    monkeypatch,
    frozen_logging,
    component,
):
    monkeypatch.setenv(
        runtime_logging.PARENT_LOG_ENV,
        component,
    )

    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", None)
        patch.setattr(sys, "stderr", None)

        runtime_logging.configure_runtime_streams(component)

        try:
            print("Restored parent-managed output")
            print(
                "Restored parent-managed error",
                file=sys.stderr,
            )

        finally:
            sys.stdout.close()
            sys.stderr.close()

    content = (
        frozen_logging / f"{component}.log"
    ).read_text(encoding="utf-8")

    assert content.count("Restored parent-managed output") == 1
    assert content.count("Restored parent-managed error") == 1


@pytest.mark.parametrize(
    "component",
    ["dashboard", "network-monitor"],
)
def test_python_logging_reaches_frozen_runtime_file(
    monkeypatch,
    frozen_logging,
    component,
):
    import io
    import logging

    console = io.StringIO()

    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdout", io.StringIO())
        patch.setattr(sys, "stderr", console)

        runtime_logging.configure_runtime_streams(component)

        handler = logging.StreamHandler(sys.stderr)

        logger = logging.Logger(
            "runtime-verification",
            level=logging.INFO,
        )

        logger.addHandler(handler)

        try:
            logger.info("Frozen logging handler message")
            handler.flush()

        finally:
            logger.removeHandler(handler)
            handler.close()

            sys.stdout.close()
            sys.stderr.close()

    content = (
        frozen_logging / f"{component}.log"
    ).read_text(encoding="utf-8")

    assert content.count("Frozen logging handler message") == 1

    assert console.getvalue().count(
        "Frozen logging handler message"
    ) == 1


@pytest.mark.parametrize(
    "frozen",
    [False, True],
)
@pytest.mark.parametrize(
    "module, component",
    [
        ("dashboard.server", "dashboard"),
        ("app.monitor_launcher", "monitor"),
        (
            "app.network_monitor_launcher",
            "network-monitor",
        ),
    ],
)
def test_desktop_launcher_parent_logging_marker(
    monkeypatch,
    tmp_path,
    frozen,
    module,
    component,
):
    """Verify parent-managed logging for every component."""

    import os

    from unittest.mock import Mock

    import start_allamsec as desktop

    monkeypatch.setattr(
        desktop,
        "IS_FROZEN",
        frozen,
    )

    monkeypatch.setattr(
        desktop,
        "LOG_DIR",
        tmp_path,
    )

    monkeypatch.setenv(
        runtime_logging.PARENT_LOG_ENV,
        "unrelated-component",
    )

    original_environment = os.environ.copy()

    process = Mock()

    captured = {}

    def fake_popen(command, **kwargs):
        captured["command"] = command
        captured["environment"] = kwargs["env"]
        captured["log_path"] = kwargs["stdout"].name

        assert (
            kwargs["stderr"]
            == desktop.subprocess.STDOUT
        )

        kwargs["stdout"].write(
            "Parent-managed test message\n"
        )

        kwargs["stdout"].flush()

        return process

    monkeypatch.setattr(
        desktop.subprocess,
        "Popen",
        fake_popen,
    )

    session_id = "a" * 32

    result = desktop.start_process(
        module,
        session_id,
    )

    assert result is process

    environment = captured["environment"]

    assert (
        environment[runtime_logging.PARENT_LOG_ENV]
        == component
    )

    assert (
        environment["ALLAMSEC_SESSION_ID"]
        == session_id
    )

    assert dict(os.environ) == original_environment

    if frozen:
        assert captured["command"] == [
            sys.executable,
            f"--{component}",
        ]

    else:
        assert captured["command"] == [
            sys.executable,
            "-m",
            module,
        ]

    log_path = tmp_path / f"{component}.log"

    assert log_path.is_file()

    assert (
        log_path.read_text(encoding="utf-8")
        .count("Parent-managed test message")
        == 1
    )

    from pathlib import Path

    assert (
        Path(captured["log_path"]).resolve()
        == log_path.resolve()
    )
