"""Cooperative shutdown tests for Windows authentication monitoring."""

import threading
import uuid

from unittest.mock import Mock

import pytest

from app import windows_monitor as monitor
from app import monitoring_status as health
from app.shutdown_control import ShutdownController, ShutdownSignal


@pytest.fixture
def runtime(monkeypatch, tmp_path):
    session = str(uuid.uuid4())

    monkeypatch.setenv(
        "ALLAMSEC_SESSION_ID",
        session,
    )

    monkeypatch.setattr(
        health,
        "STATUS_PATH",
        tmp_path / "monitoring_status.json",
    )

    health.initialize_status(
        session,
        {
            "allowed": True,
            "reason": "access_granted",
            "message": "Test permission granted.",
        },
    )

    checkpoint = tmp_path / "checkpoint.json"

    ingest = Mock(return_value={
        "collected_events": 1,
        "saved_events": 1,
        "remote_events": 1,
        "saved_alerts": 0,
    })

    recovery = Mock(return_value={
        "recovered_alerts": 0,
    })

    monkeypatch.setattr(
        monitor,
        "ingest_windows_events",
        ingest,
    )

    monkeypatch.setattr(
        monitor,
        "recover_windows_detection",
        recovery,
    )

    return {
        "checkpoint": checkpoint,
        "ingest": ingest,
        "recovery": recovery,
    }


def make_event(record_id):
    return {
        "windows_record_id": record_id,
    }


def test_shutdown_before_batch(runtime):
    signal = ShutdownSignal()
    signal.request_stop()

    collector = Mock()

    result = monitor.process_windows_batch(
        checkpoint_path=runtime["checkpoint"],
        collector=collector,
        shutdown_signal=signal,
    )

    assert result["batches"] == 0
    assert result["saved_events"] == 0

    collector.assert_not_called()
    runtime["ingest"].assert_not_called()

    assert not runtime["checkpoint"].exists()


def test_shutdown_during_collection(runtime):
    signal = ShutdownSignal()

    def collector(**kwargs):
        signal.request_stop()
        return [make_event(100)], 0

    collector = Mock(side_effect=collector)

    result = monitor.process_windows_batch(
        checkpoint_path=runtime["checkpoint"],
        max_events=1,
        collector=collector,
        shutdown_signal=signal,
    )

    assert result["batches"] == 1
    assert result["checkpoint"] == 100
    assert result["saved_events"] == 1

    assert monitor.load_checkpoint(
        runtime["checkpoint"]
    ) == 100

    collector.assert_called_once()

    runtime["ingest"].assert_called_once()
    runtime["recovery"].assert_called_once()


def test_shutdown_during_ingestion(runtime):
    signal = ShutdownSignal()

    original_result = runtime["ingest"].return_value

    def ingest(*args, **kwargs):
        signal.request_stop()
        return original_result

    runtime["ingest"].side_effect = ingest

    collector = Mock(
        return_value=([make_event(200)], 0)
    )

    result = monitor.process_windows_batch(
        checkpoint_path=runtime["checkpoint"],
        max_events=1,
        collector=collector,
        shutdown_signal=signal,
    )

    assert result["batches"] == 1
    assert result["checkpoint"] == 200

    collector.assert_called_once()
    runtime["recovery"].assert_called_once()

    assert monitor.load_checkpoint(
        runtime["checkpoint"]
    ) == 200


def test_shutdown_during_recovery(runtime):
    signal = ShutdownSignal()

    def recover(*args, **kwargs):
        signal.request_stop()
        return {"recovered_alerts": 0}

    runtime["recovery"].side_effect = recover

    collector = Mock(
        return_value=([make_event(300)], 0)
    )

    result = monitor.process_windows_batch(
        checkpoint_path=runtime["checkpoint"],
        max_events=1,
        collector=collector,
        shutdown_signal=signal,
    )

    assert result["batches"] == 1

    assert monitor.load_checkpoint(
        runtime["checkpoint"]
    ) == 300

    collector.assert_called_once()


def test_shutdown_does_not_advance_failed_checkpoint(
    runtime,
):
    signal = ShutdownSignal()

    monitor.save_checkpoint(
        400,
        path=runtime["checkpoint"],
    )

    def ingest(*args, **kwargs):
        signal.request_stop()
        raise RuntimeError("Simulated ingestion failure.")

    runtime["ingest"].side_effect = ingest

    collector = Mock(
        return_value=([make_event(401)], 0)
    )

    with pytest.raises(RuntimeError):
        monitor.process_windows_batch(
            checkpoint_path=runtime["checkpoint"],
            max_events=1,
            collector=collector,
            shutdown_signal=signal,
        )

    assert monitor.load_checkpoint(
        runtime["checkpoint"]
    ) == 400

    runtime["recovery"].assert_not_called()


def test_shutdown_before_monitor_starts(runtime):
    signal = ShutdownSignal()
    signal.request_stop()

    collector = Mock()

    monitor.monitor_windows(
        checkpoint_path=runtime["checkpoint"],
        collector=collector,
        shutdown_signal=signal,
    )

    status = health.read_status()

    assert status["collector_status"] == "inactive"
    assert status["completed_cycles"] == 0
    assert status["collection_errors"] == 0

    collector.assert_not_called()


def test_shutdown_after_successful_collection(runtime):
    signal = ShutdownSignal()

    def collector(**kwargs):
        signal.request_stop()
        return [make_event(500)], 0

    monitor.monitor_windows(
        checkpoint_path=runtime["checkpoint"],
        collector=collector,
        shutdown_signal=signal,
    )

    status = health.read_status()

    assert status["collector_status"] == "inactive"
    assert status["completed_cycles"] == 1
    assert status["collection_errors"] == 0
    assert status["total_saved_events"] == 1

    assert monitor.load_checkpoint(
        runtime["checkpoint"]
    ) == 500


def test_shutdown_interrupts_monitoring_interval(
    runtime,
    tmp_path,
    monkeypatch,
):
    controller = ShutdownController(
        str(uuid.uuid4()),
        root=tmp_path / "shutdown",
    )

    signal = ShutdownSignal.from_environment(
        controller.environment(),
        root=tmp_path / "shutdown",
    )

    waiting = threading.Event()
    errors = []

    original_wait = signal.wait

    def wait(timeout):
        waiting.set()
        return original_wait(timeout)

    monkeypatch.setattr(signal, "wait", wait)

    collector = Mock(return_value=([], 0))

    def run():
        try:
            monitor.monitor_windows(
                interval=60,
                checkpoint_path=runtime["checkpoint"],
                collector=collector,
                shutdown_signal=signal,
            )
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(
        target=run,
        daemon=True,
    )

    worker.start()

    try:
        assert waiting.wait(10)

        controller.request_stop()

        worker.join(timeout=5)

        assert not worker.is_alive()
        assert not errors

        status = health.read_status()

        assert status["collector_status"] == "inactive"
        assert status["completed_cycles"] == 1
        assert status["collection_errors"] == 0

        collector.assert_called_once()

    finally:
        signal.request_stop()
        worker.join(timeout=10)

        if not worker.is_alive():
            controller.cleanup()


def test_standalone_monitor_unchanged(runtime):
    collector = Mock(
        return_value=([make_event(600)], 0)
    )

    monitor.monitor_windows(
        max_cycles=1,
        checkpoint_path=runtime["checkpoint"],
        collector=collector,
    )

    status = health.read_status()

    assert status["collector_status"] == "inactive"
    assert status["completed_cycles"] == 1
    assert status["collection_errors"] == 0

    assert monitor.load_checkpoint(
        runtime["checkpoint"]
    ) == 600


def test_resume_from_saved_checkpoint(runtime):
    signal = ShutdownSignal()

    def first_collector(**kwargs):
        signal.request_stop()
        return [make_event(700)], 0

    monitor.process_windows_batch(
        checkpoint_path=runtime["checkpoint"],
        max_events=1,
        collector=first_collector,
        shutdown_signal=signal,
    )

    second_collector = Mock(
        return_value=([make_event(701)], 0)
    )

    result = monitor.process_windows_batch(
        checkpoint_path=runtime["checkpoint"],
        max_events=500,
        collector=second_collector,
    )

    second_collector.assert_called_once_with(
        last_record_id=700,
        batch_size=500,
    )

    assert result["checkpoint"] == 701

    assert monitor.load_checkpoint(
        runtime["checkpoint"]
    ) == 701


def test_shutdown_with_malformed_events(runtime):
    signal = ShutdownSignal()

    def collector(**kwargs):
        signal.request_stop()
        return [], 1

    with pytest.raises(RuntimeError):
        monitor.process_windows_batch(
            checkpoint_path=runtime["checkpoint"],
            collector=collector,
            shutdown_signal=signal,
        )

    assert not runtime["checkpoint"].exists()

    runtime["ingest"].assert_not_called()


def test_shutdown_during_empty_collection(runtime):
    signal = ShutdownSignal()

    def collector(**kwargs):
        signal.request_stop()
        return [], 0

    monitor.monitor_windows(
        checkpoint_path=runtime["checkpoint"],
        collector=collector,
        shutdown_signal=signal,
    )

    status = health.read_status()

    assert status["collector_status"] == "inactive"
    assert status["completed_cycles"] == 0
    assert status["collection_errors"] == 0
