"""Network monitor cooperative shutdown integration tests."""

import sqlite3
import threading

from app.monitor_lock import MonitorLock
from app.network_monitor import NetworkMonitor
from app.network_monitoring_status import (
    read_network_status,
)
from database.network_db_manager import (
    get_network_database_summary,
)


def make_monitor(tmp_path, signal=None, collector=None):
    return NetworkMonitor(
        db_path=tmp_path / "shutdown-test.db",
        interval_seconds=60,
        collector=(
            collector
            if collector is not None
            else lambda: ([], 0)
        ),
        enricher=lambda records: records,
        shutdown_signal=signal,
    )


def verify_stopped(monitor, expected_cycles):
    status = read_network_status(monitor.db_path)

    assert status["collector_status"] == "stopped"
    assert status["completed_cycles"] == expected_cycles
    assert status["failed_cycles"] == 0
    assert not monitor.running

    with MonitorLock(monitor.db_path) as lock:
        assert lock.acquired


def test_external_stop_before_collection(tmp_path):
    signal = threading.Event()
    signal.set()

    monitor = make_monitor(tmp_path, signal)

    stats = monitor.run(max_cycles=5)

    assert stats["attempted_cycles"] == 0
    assert stats["completed_cycles"] == 0
    assert stats["stop_requested"]

    verify_stopped(monitor, 0)


def test_external_stop_during_collection(tmp_path):
    signal = threading.Event()

    def collector():
        signal.set()
        return [], 0

    monitor = make_monitor(
        tmp_path,
        signal,
        collector,
    )

    stats = monitor.run(max_cycles=5)

    assert stats["attempted_cycles"] == 1
    assert stats["completed_cycles"] == 1
    assert stats["failed_cycles"] == 0
    assert stats["stop_requested"]

    verify_stopped(monitor, 1)


def test_shutdown_preserves_database(tmp_path):
    signal = threading.Event()

    def collector():
        signal.set()
        return [], 0

    monitor = make_monitor(
        tmp_path,
        signal,
        collector,
    )

    monitor.run(max_cycles=5)

    summary = get_network_database_summary(
        db_path=monitor.db_path,
    )

    assert summary["total_snapshots"] == 1

    connection = sqlite3.connect(monitor.db_path)

    try:
        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

    finally:
        connection.close()


def test_external_stop_interrupts_wait(tmp_path):
    signal = threading.Event()
    waiting = threading.Event()

    monitor = make_monitor(tmp_path, signal)

    original_wait = monitor._wait_for_shutdown

    def observed_wait(timeout):
        waiting.set()
        return original_wait(timeout)

    monitor._wait_for_shutdown = observed_wait

    results = []
    errors = []

    def worker():
        try:
            results.append(monitor.run(max_cycles=5))
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(
        target=worker,
        daemon=True,
    )

    thread.start()

    try:
        assert waiting.wait(timeout=10)
        signal.set()

        thread.join(timeout=5)

        assert not thread.is_alive()
        assert not errors
        assert len(results) == 1
        assert results[0]["completed_cycles"] == 1
        assert results[0]["stop_requested"]

    finally:
        monitor.request_stop()
        thread.join(timeout=10)

    verify_stopped(monitor, 1)


def test_local_stop_with_external_signal(tmp_path):
    signal = threading.Event()

    def collector():
        monitor.request_stop()
        return [], 0

    monitor = make_monitor(
        tmp_path,
        signal,
        collector,
    )

    stats = monitor.run(max_cycles=5)

    assert stats["completed_cycles"] == 1
    assert stats["stop_requested"]
    assert not signal.is_set()

    verify_stopped(monitor, 1)


def test_external_stop_remains_effective_on_restart(tmp_path):
    signal = threading.Event()
    signal.set()

    monitor = make_monitor(tmp_path, signal)

    first = monitor.run(max_cycles=1)
    second = monitor.run(max_cycles=1)

    assert first["completed_cycles"] == 0
    assert second["completed_cycles"] == 0
    assert second["stop_requested"]

    verify_stopped(monitor, 0)


def test_standalone_monitor_unchanged(tmp_path):
    monitor = make_monitor(tmp_path)

    stats = monitor.run(max_cycles=1)

    assert stats["completed_cycles"] == 1
    assert stats["failed_cycles"] == 0
    assert not stats["stop_requested"]

    verify_stopped(monitor, 1)


def test_external_signal_not_requested(tmp_path):
    signal = threading.Event()

    monitor = make_monitor(tmp_path, signal)

    stats = monitor.run(max_cycles=1)

    assert stats["completed_cycles"] == 1
    assert stats["failed_cycles"] == 0
    assert not stats["stop_requested"]

    verify_stopped(monitor, 1)


def test_zero_duration_wait(tmp_path):
    signal = threading.Event()

    monitor = make_monitor(tmp_path, signal)

    assert monitor._wait_for_shutdown(0) is False

    signal.set()

    assert monitor._wait_for_shutdown(0) is True


def test_local_stop_does_not_modify_external_signal(tmp_path):
    signal = threading.Event()

    monitor = make_monitor(tmp_path, signal)
    monitor.request_stop()

    assert monitor._shutdown_requested()
    assert not signal.is_set()


def test_statistics_detect_external_stop(tmp_path):
    signal = threading.Event()

    monitor = make_monitor(tmp_path, signal)

    assert not monitor.get_statistics()["stop_requested"]

    signal.set()

    assert monitor.get_statistics()["stop_requested"]
