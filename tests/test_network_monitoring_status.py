"""Automated tests for persistent network monitoring health."""

import json
import os
import sqlite3
import subprocess
import sys
import time

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
import psutil

from app.monitor_lock import MonitorLock
from app.network_monitor import NetworkMonitor

from app.network_monitoring_status import (
    MAX_STATUS_BYTES,
    NetworkMonitoringStatus,
    default_network_status,
    get_network_status_path,
    get_network_monitoring_health,
    parse_timestamp,
    read_network_status,
    validate_status,
    write_network_status,
)

from database.network_db_manager import (
    get_network_database_summary,
)


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "test.db"


@pytest.fixture
def session(db_path):
    lock = MonitorLock(db_path)

    with lock:
        health = NetworkMonitoringStatus(lock, db_path)
        assert health.start(10)
        yield health


@pytest.fixture
def valid_status(session):
    return session.get_status()


# ============================================================
# DEFAULT HEALTH AND PATHS
# ============================================================


def test_default_health(db_path):
    status = read_network_status(db_path)

    assert status["collector_status"] == "inactive"
    assert status["session_id"] is None
    assert status["completed_cycles"] == 0
    assert status["failed_cycles"] == 0


def test_default_health_does_not_create_file(db_path):
    read_network_status(db_path)

    assert not get_network_status_path(db_path).exists()


def test_default_health_independent_copies():
    first = default_network_status()
    first["completed_cycles"] = 99

    assert default_network_status()["completed_cycles"] == 0


def test_status_path(db_path):
    path = get_network_status_path(db_path)

    assert path.name == "test.db.network-status.json"
    assert path.parent == db_path.resolve().parent


def test_database_isolation(db_path, session):
    other = db_path.with_name("other.db")

    assert read_network_status(other)["collector_status"] == "inactive"
    assert not get_network_status_path(other).exists()


# ============================================================
# OWNERSHIP AND SESSION MANAGEMENT
# ============================================================


def test_start_requires_lock(db_path):
    health = NetworkMonitoringStatus(
        MonitorLock(db_path),
        db_path,
    )

    with pytest.raises(RuntimeError):
        health.start(10)


def test_wrong_database_lock(db_path):
    lock = MonitorLock(db_path)

    with pytest.raises(ValueError):
        NetworkMonitoringStatus(
            lock,
            db_path.with_name("other.db"),
        )


def test_update_requires_lock(db_path):
    lock = MonitorLock(db_path)
    health = NetworkMonitoringStatus(lock, db_path)

    with lock:
        health.start(10)

    with pytest.raises(RuntimeError):
        health.update("active", "Operational.")


def test_update_requires_session(db_path):
    lock = MonitorLock(db_path)

    with lock:
        health = NetworkMonitoringStatus(lock, db_path)

        with pytest.raises(RuntimeError):
            health.update("active", "Operational.")


def test_session_initialization(session, db_path):
    status = read_network_status(db_path)

    assert status["collector_status"] == "starting"
    assert status["session_id"] == session.session_id
    assert len(status["session_id"]) == 32
    assert status["process_id"] == os.getpid()
    assert status["started_at"] is not None
    assert status["updated_at"] is not None


def test_session_copy_isolation(session):
    status = session.get_status()
    status["completed_cycles"] = 99

    assert session.get_status()["completed_cycles"] == 0


def test_session_restart(session):
    previous = session.session_id

    session.update("stopped", "Stopped.")
    session.start(10)

    assert session.session_id != previous
    assert session.get_status()["completed_cycles"] == 0


def test_update_after_shutdown_rejected(session):
    session.update("stopped", "Stopped.")

    with pytest.raises(RuntimeError):
        session.update("active", "Operational.")


# ============================================================
# STATUS VALIDATION
# ============================================================


def test_valid_status(valid_status):
    assert validate_status(valid_status) == valid_status


def test_validation_returns_copy(valid_status):
    result = validate_status(valid_status)
    result["completed_cycles"] = 100

    assert valid_status["completed_cycles"] == 0


@pytest.mark.parametrize("value", [
    None,
    [],
    "invalid",
    123,
    True,
])
def test_invalid_status_object(value):
    with pytest.raises(ValueError):
        validate_status(value)


def test_missing_status_field(valid_status):
    del valid_status["session_id"]

    with pytest.raises(ValueError):
        validate_status(valid_status)


def test_unknown_status_field(valid_status):
    valid_status["unexpected"] = True

    with pytest.raises(ValueError):
        validate_status(valid_status)


@pytest.mark.parametrize("field,value", [
    ("schema_version", 2),
    ("schema_version", True),
    ("collector_status", "invalid"),
    ("collector_status", "inactive"),
    ("collector_status", "stale"),
    ("session_id", None),
    ("session_id", "invalid"),
    ("session_id", "G" * 32),
    ("process_id", 0),
    ("process_id", -1),
    ("process_id", True),
    ("process_id", "123"),
    ("interval_seconds", 0),
    ("interval_seconds", -1),
    ("interval_seconds", 86401),
    ("interval_seconds", True),
    ("interval_seconds", "10"),
    ("interval_seconds", float("inf")),
    ("interval_seconds", float("nan")),
    ("message", ""),
    ("message", None),
    ("message", "x" * 1025),
    ("last_error", 123),
    ("last_error", "x" * 1025),
    ("last_cycle_duration_seconds", -1),
    ("last_cycle_duration_seconds", True),
    ("last_cycle_duration_seconds", float("nan")),
    ("last_cycle_duration_seconds", float("inf")),
    ("last_cycle", []),
    ("last_cycle", "invalid"),
    ("started_at", None),
    ("updated_at", None),
    ("started_at", "invalid"),
    ("updated_at", "2026-01-01T00:00:00"),
    ("last_successful_collection", "invalid"),
    ("last_failed_collection", "invalid"),
    ("last_recovery_at", "invalid"),
])
def test_invalid_status_fields(valid_status, field, value):
    valid_status[field] = value

    with pytest.raises(ValueError):
        validate_status(valid_status)


@pytest.mark.parametrize("field", [
    "attempted_cycles",
    "completed_cycles",
    "failed_cycles",
    "consecutive_errors",
    "total_observations",
    "total_invalid_records",
    "total_new_connections",
    "total_closed_connections",
    "recovery_count",
])
@pytest.mark.parametrize("value", [-1, True, 1.5, "1", None])
def test_invalid_counters(valid_status, field, value):
    valid_status[field] = value

    with pytest.raises(ValueError):
        validate_status(valid_status)


def test_inconsistent_completed_cycles(valid_status):
    valid_status["completed_cycles"] = 1

    with pytest.raises(ValueError):
        validate_status(valid_status)


def test_inconsistent_failed_cycles(valid_status):
    valid_status["failed_cycles"] = 1

    with pytest.raises(ValueError):
        validate_status(valid_status)


def test_inconsistent_consecutive_errors(valid_status):
    valid_status["consecutive_errors"] = 1

    with pytest.raises(ValueError):
        validate_status(valid_status)


def test_inconsistent_recovery_count(valid_status):
    valid_status["recovery_count"] = 1

    with pytest.raises(ValueError):
        validate_status(valid_status)


def test_invalid_timestamp_order(valid_status):
    started = parse_timestamp(valid_status["started_at"])

    valid_status["updated_at"] = (
        started - timedelta(seconds=1)
    ).isoformat()

    with pytest.raises(ValueError):
        validate_status(valid_status)


@pytest.mark.parametrize("state", ["stopped", "failed"])
def test_terminal_state_requires_timestamp(valid_status, state):
    valid_status["collector_status"] = state

    with pytest.raises(ValueError):
        validate_status(valid_status)


def test_live_state_rejects_shutdown_timestamp(valid_status):
    valid_status["stopped_at"] = valid_status["updated_at"]

    with pytest.raises(ValueError):
        validate_status(valid_status)


# ============================================================
# TIMESTAMP VALIDATION
# ============================================================


@pytest.mark.parametrize("value", [
    None,
    123,
    "",
    "invalid",
    "2026-01-01",
    "2026-01-01T12:00:00",
])
def test_invalid_timestamp(value):
    with pytest.raises(ValueError):
        parse_timestamp(value)


def test_timestamp_timezone_normalization():
    result = parse_timestamp(
        "2026-01-01T12:00:00-05:00"
    )

    assert result == datetime(
        2026, 1, 1, 17, 0,
        tzinfo=timezone.utc,
    )


# ============================================================
# PERSISTENCE AND ATOMIC WRITES
# ============================================================


def test_status_round_trip(db_path, valid_status):
    write_network_status(valid_status, db_path)

    assert read_network_status(db_path) == valid_status


@pytest.mark.parametrize("content", [
    b"",
    b"{invalid json",
    b"[]",
    b"null",
    b"123",
    b"{}",
    b"\xff\xfe\xff",
])
def test_corrupted_status(db_path, content):
    path = get_network_status_path(db_path)
    path.write_bytes(content)

    result = read_network_status(db_path)

    assert result["collector_status"] == "unknown"


def test_oversized_status_file(db_path):
    path = get_network_status_path(db_path)

    path.write_bytes(b"x" * (MAX_STATUS_BYTES + 1))

    assert read_network_status(db_path)["collector_status"] == "unknown"


def test_oversized_status_write(db_path, valid_status):
    original = read_network_status(db_path)

    valid_status["last_cycle"] = {
        "data": "x" * MAX_STATUS_BYTES,
    }

    with pytest.raises(ValueError):
        write_network_status(valid_status, db_path)

    assert read_network_status(db_path) == original


def test_atomic_replacement_failure(db_path, valid_status):
    original = read_network_status(db_path)

    changed = deepcopy(valid_status)
    changed["message"] = "Updated message."

    with patch(
        "app.network_monitoring_status.os.replace",
        side_effect=OSError("Simulated replacement failure"),
    ):
        with pytest.raises(OSError):
            write_network_status(changed, db_path)

    assert read_network_status(db_path) == original

    assert not list(
        db_path.parent.glob(".network-status-*.tmp")
    )


def test_atomic_replacement_retry(db_path, valid_status):
    original_replace = os.replace
    attempts = []

    def replace_with_retry(source, destination):
        attempts.append(1)

        if len(attempts) < 3:
            raise PermissionError("Temporary failure")

        return original_replace(source, destination)

    valid_status["message"] = "Replacement recovered."

    with patch(
        "app.network_monitoring_status.os.replace",
        side_effect=replace_with_retry,
    ):
        with patch("app.network_monitoring_status.time.sleep"):
            write_network_status(valid_status, db_path)

    assert len(attempts) == 3
    assert read_network_status(db_path) == valid_status


def test_atomic_retry_exhaustion(db_path, valid_status):
    original = read_network_status(db_path)

    valid_status["message"] = "Replacement failed."

    with patch(
        "app.network_monitoring_status.os.replace",
        side_effect=PermissionError("Unavailable"),
    ) as replace:
        with patch("app.network_monitoring_status.time.sleep"):
            with pytest.raises(PermissionError):
                write_network_status(valid_status, db_path)

    assert replace.call_count == 5
    assert read_network_status(db_path) == original

    assert not list(
        db_path.parent.glob(".network-status-*.tmp")
    )


def test_fsync_failure_preserves_previous_status(
    db_path,
    valid_status,
):
    original = read_network_status(db_path)

    valid_status["message"] = "Uncommitted update."

    with patch(
        "app.network_monitoring_status.os.fsync",
        side_effect=OSError("Simulated sync failure"),
    ):
        with pytest.raises(OSError):
            write_network_status(valid_status, db_path)

    assert read_network_status(db_path) == original

    assert not list(
        db_path.parent.glob(".network-status-*.tmp")
    )


# ============================================================
# HEALTH TRANSITIONS AND RECOVERY
# ============================================================


def test_successful_collection(session, db_path):
    session.update(
        "active",
        "Operational.",
        {
            "attempted_cycles": 1,
            "completed_cycles": 1,
            "total_observations": 150,
        },
    )

    status = read_network_status(db_path)

    assert status["collector_status"] == "active"
    assert status["completed_cycles"] == 1
    assert status["total_observations"] == 150


def test_degraded_collection(session):
    session.update(
        "degraded",
        "Incomplete collection.",
        {
            "attempted_cycles": 1,
            "completed_cycles": 1,
            "total_invalid_records": 2,
        },
    )

    status = session.get_status()

    assert status["collector_status"] == "degraded"
    assert status["total_invalid_records"] == 2


def test_collection_failure(session):
    session.update(
        "error",
        "Collection failed.",
        {
            "attempted_cycles": 1,
            "failed_cycles": 1,
            "consecutive_errors": 1,
            "last_error": "Sensitive internal error details",
        },
    )

    status = session.get_status()

    assert status["collector_status"] == "error"
    assert status["failed_cycles"] == 1
    assert status["last_error"] is not None
    assert "Sensitive" not in status["last_error"]


@pytest.mark.parametrize("state", ["active", "degraded"])
def test_error_recovery(session, state):
    session.update(
        "error",
        "Failed.",
        {
            "attempted_cycles": 1,
            "failed_cycles": 1,
            "consecutive_errors": 1,
        },
    )

    session.update(
        state,
        "Recovered.",
        {
            "attempted_cycles": 2,
            "completed_cycles": 1,
            "consecutive_errors": 0,
            "last_error": None,
        },
    )

    status = session.get_status()

    assert status["recovery_count"] == 1
    assert status["last_recovery_at"] is not None
    assert status["consecutive_errors"] == 0
    assert status["last_error"] is None


def test_recovery_not_double_counted(session):
    session.update(
        "error",
        "Failed.",
        {
            "attempted_cycles": 1,
            "failed_cycles": 1,
            "consecutive_errors": 1,
        },
    )

    session.update(
        "active",
        "Recovered.",
        {
            "attempted_cycles": 2,
            "completed_cycles": 1,
            "consecutive_errors": 0,
        },
    )

    session.update(
        "active",
        "Still operational.",
        {
            "attempted_cycles": 3,
            "completed_cycles": 2,
        },
    )

    assert session.get_status()["recovery_count"] == 1


@pytest.mark.parametrize("state", ["stopped", "failed"])
def test_terminal_health(session, db_path, state):
    session.update(state, "Session ended.")

    status = read_network_status(db_path)

    assert status["collector_status"] == state
    assert status["stopped_at"] is not None


# ============================================================
# HEARTBEAT AND STALE STATUS
# ============================================================


@pytest.mark.parametrize("age,expected", [
    (0, "active"),
    (30, "active"),
    (119, "active"),
    (120, "active"),
    (121, "stale"),
    (3600, "stale"),
])
def test_heartbeat_expiration(
    session,
    db_path,
    age,
    expected,
):
    session.update("active", "Operational.")

    updated = parse_timestamp(
        session.get_status()["updated_at"]
    )

    health = get_network_monitoring_health(
        db_path,
        now=updated + timedelta(seconds=age),
    )

    assert health["collector_status"] == expected
    assert health["is_stale"] == (expected == "stale")


def test_long_interval_heartbeat(session, db_path):
    session.start(300)
    session.update("active", "Operational.")

    updated = parse_timestamp(
        session.get_status()["updated_at"]
    )

    health = get_network_monitoring_health(
        db_path,
        now=updated + timedelta(seconds=899),
    )

    assert health["heartbeat_timeout_seconds"] == 900
    assert health["collector_status"] == "active"

    health = get_network_monitoring_health(
        db_path,
        now=updated + timedelta(seconds=901),
    )

    assert health["collector_status"] == "stale"


def test_future_heartbeat(session, db_path):
    updated = parse_timestamp(
        session.get_status()["updated_at"]
    )

    health = get_network_monitoring_health(
        db_path,
        now=updated - timedelta(seconds=60),
    )

    assert health["collector_status"] == "unknown"


def test_stale_inspection_does_not_modify_file(
    session,
    db_path,
):
    session.update("active", "Operational.")

    path = get_network_status_path(db_path)
    original = path.read_bytes()

    updated = parse_timestamp(
        session.get_status()["updated_at"]
    )

    get_network_monitoring_health(
        db_path,
        now=updated + timedelta(days=1),
    )

    assert path.read_bytes() == original


@pytest.mark.parametrize("state", ["stopped", "failed"])
def test_terminal_status_never_stale(session, db_path, state):
    session.update(state, "Ended.")

    health = get_network_monitoring_health(
        db_path,
        now=datetime.now(timezone.utc) + timedelta(days=30),
    )

    assert health["collector_status"] == state
    assert health["is_stale"] is False


def test_session_filter(session, db_path):
    result = get_network_monitoring_health(
        db_path,
        session_id=session.session_id,
    )

    assert result["session_id"] == session.session_id

    result = get_network_monitoring_health(
        db_path,
        session_id="unrelated",
    )

    assert result["collector_status"] == "inactive"


# ============================================================
# CONTINUOUS MONITOR INTEGRATION
# ============================================================


def make_monitor(db_path, collector=None):
    return NetworkMonitor(
        db_path=db_path,
        interval_seconds=1,
        collector=(
            collector
            if collector is not None
            else lambda: ([], 0)
        ),
    )


def test_monitor_normal_shutdown(db_path):
    monitor = make_monitor(db_path)

    result = monitor.run(max_cycles=1)

    status = read_network_status(db_path)

    assert result["completed_cycles"] == 1
    assert status["collector_status"] == "stopped"
    assert status["completed_cycles"] == 1
    assert not monitor.running
    assert not monitor._monitor_lock.acquired


def test_monitor_collecting_state(db_path):
    def collector():
        status = read_network_status(db_path)

        assert status["collector_status"] == "collecting"
        assert status["attempted_cycles"] == 1

        return [], 0

    monitor = make_monitor(db_path, collector)

    monitor.run(max_cycles=1, stop_on_error=True)


def test_monitor_fatal_failure(db_path):
    def collector():
        raise RuntimeError("Intentional fatal failure")

    monitor = make_monitor(db_path, collector)

    with pytest.raises(RuntimeError, match="Intentional fatal"):
        monitor.run(max_cycles=1, stop_on_error=True)

    status = read_network_status(db_path)

    assert status["collector_status"] == "failed"
    assert status["attempted_cycles"] == 1
    assert status["failed_cycles"] == 1
    assert status["completed_cycles"] == 0
    assert status["last_error"] is not None
    assert status["stopped_at"] is not None

    assert not monitor.running
    assert not monitor._monitor_lock.acquired

    with MonitorLock(db_path):
        pass


def test_monitor_automatic_recovery(db_path):
    attempts = []

    def collector():
        attempts.append(1)

        if len(attempts) == 1:
            raise RuntimeError("Temporary failure")

        return [], 0

    monitor = make_monitor(db_path, collector)

    result = monitor.run(max_cycles=2)

    status = read_network_status(db_path)

    assert result["completed_cycles"] == 1
    assert result["failed_cycles"] == 1
    assert status["recovery_count"] == 1
    assert status["consecutive_errors"] == 0
    assert status["collector_status"] == "stopped"


def test_monitor_degraded_health(db_path):
    monitor = make_monitor(
        db_path,
        lambda: {
            "records": [],
            "invalid_records": 0,
            "complete": False,
        },
    )

    states = []
    original = monitor._publish_health

    def capture(state, message):
        original(state, message)
        states.append(state)

    monitor._publish_health = capture

    monitor.run(max_cycles=1, stop_on_error=True)

    assert "degraded" in states
    assert states[-1] == "stopped"


def test_monitor_health_storage_failure(db_path):
    monitor = make_monitor(db_path)

    with patch(
        "app.network_monitoring_status.write_network_status",
        side_effect=PermissionError("Unavailable"),
    ):
        result = monitor.run(
            max_cycles=1,
            stop_on_error=True,
        )

    assert result["completed_cycles"] == 1
    assert result["failed_cycles"] == 0

    assert not get_network_status_path(db_path).exists()

    assert monitor.get_health_status()["collector_status"] == "stopped"

    summary = get_network_database_summary(db_path=db_path)

    assert summary["total_snapshots"] == 1


def test_monitor_health_storage_recovers(db_path):
    monitor = make_monitor(db_path)
    attempts = []

    def intermittent_writer(*args, **kwargs):
        attempts.append(1)

        if len(attempts) <= 2:
            raise PermissionError("Temporary failure")

        return write_network_status(*args, **kwargs)

    with patch(
        "app.network_monitoring_status.write_network_status",
        side_effect=intermittent_writer,
    ):
        result = monitor.run(
            max_cycles=1,
            stop_on_error=True,
        )

    assert result["completed_cycles"] == 1
    assert result["failed_cycles"] == 0

    status = read_network_status(db_path)

    assert status["collector_status"] == "stopped"
    assert status["completed_cycles"] == 1


def test_monitor_restart_session(db_path):
    monitor = make_monitor(db_path)

    monitor.run(max_cycles=1)
    previous = read_network_status(db_path)

    monitor.run(max_cycles=1)
    current = read_network_status(db_path)

    assert current["session_id"] != previous["session_id"]
    assert current["completed_cycles"] == 1

    summary = get_network_database_summary(db_path=db_path)

    assert summary["total_snapshots"] == 2


# ============================================================
# CROSS-PROCESS CRASH RECOVERY
# ============================================================


def test_cross_process_crash_and_restart(db_path):
    child_code = """
import sys
from app.network_monitor import NetworkMonitor

monitor = NetworkMonitor(
    db_path=sys.argv[1],
    interval_seconds=1,
    collector=lambda: ([], 0),
)

monitor.run(stop_on_error=True)
"""

    process = subprocess.Popen(
        [
            sys.executable,
            "-c",
            child_code,
            str(db_path),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    monitor_process = None
    launcher_process = None

    try:
        launcher_process = psutil.Process(process.pid)
        deadline = time.monotonic() + 30

        while time.monotonic() < deadline:
            assert process.poll() is None

            status = read_network_status(db_path)

            if (
                status["collector_status"] == "active"
                and status["completed_cycles"] >= 2
            ):
                break

            time.sleep(0.05)

        else:
            pytest.fail("Child monitor did not become operational.")

        previous_session = status["session_id"]

        monitor_pid = status["process_id"]

        allowed_pids = {process.pid}
        allowed_pids.update(
            child.pid
            for child in launcher_process.children(recursive=True)
        )

        assert monitor_pid in allowed_pids, (
            "Monitor process must belong to the launched process tree."
        )

        monitor_process = psutil.Process(monitor_pid)
        monitor_process.kill()
        monitor_process.wait(timeout=10)
        process.wait(timeout=10)

        status = read_network_status(db_path)

        assert status["collector_status"] in {
            "starting",
            "collecting",
            "active",
            "degraded",
            "error",
        }

        updated = parse_timestamp(status["updated_at"])

        health = get_network_monitoring_health(
            db_path,
            now=updated + timedelta(seconds=121),
        )

        assert health["collector_status"] == "stale"
        assert health["is_stale"] is True

        with MonitorLock(db_path):
            pass

        connection = sqlite3.connect(db_path)

        try:
            assert connection.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0] == "ok"

            assert connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchall() == []

        finally:
            connection.close()

        before = get_network_database_summary(
            db_path=db_path,
        )

        assert before["total_snapshots"] >= 2

        replacement = make_monitor(db_path)

        replacement.run(
            max_cycles=1,
            stop_on_error=True,
        )

        status = read_network_status(db_path)

        assert status["session_id"] != previous_session
        assert status["collector_status"] == "stopped"
        assert status["completed_cycles"] == 1

        after = get_network_database_summary(
            db_path=db_path,
        )

        assert (
            after["total_snapshots"]
            == before["total_snapshots"] + 1
        )

        old = get_network_monitoring_health(
            db_path,
            session_id=previous_session,
        )

        assert old["collector_status"] == "inactive"

    finally:
        cleanup_processes = []

        if launcher_process is not None:
            try:
                cleanup_processes.extend(
                    launcher_process.children(recursive=True)
                )
            except psutil.NoSuchProcess:
                pass

        if monitor_process is not None:
            cleanup_processes.append(monitor_process)

        for child in cleanup_processes:
            try:
                if child.is_running():
                    child.kill()
            except psutil.NoSuchProcess:
                pass

        _, alive = psutil.wait_procs(
            cleanup_processes,
            timeout=10,
        )

        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)

        assert not alive, 'Test child processes did not terminate.'
