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
    ["desktop", "dashboard", "monitor"],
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
