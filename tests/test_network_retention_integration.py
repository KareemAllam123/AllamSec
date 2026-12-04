"""Integration tests for real network retention and database integrity."""

import sqlite3

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from app.config_manager import DEFAULT_CONFIG
from app.monitor_lock import MonitorLock
from app.network_retention import NetworkRetentionManager
from app.connection_tracker import ConnectionTracker

from database.network_db_manager import (
    save_network_snapshot,
    get_network_database_summary,
    get_network_observations,
)

from database.connection_db_manager import (
    save_tracking_result,
    get_connection_database_summary,
    restore_connection_tracker,
    get_lifecycles,
)


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "retention_integration.db"


@pytest.fixture
def now():
    return datetime.now(timezone.utc)


@pytest.fixture
def settings():
    return deepcopy(DEFAULT_CONFIG["network_monitoring"])


def make_record(timestamp, port=50000):
    return {
        "timestamp": timestamp.isoformat(),
        "address_family": "IPv4",
        "protocol": "TCP",
        "local_ip": "192.168.1.10",
        "local_port": port,
        "remote_ip": "203.0.113.10",
        "remote_port": 443,
        "local_ip_type": "PRIVATE",
        "remote_ip_type": "RESERVED",
        "status": "ESTABLISHED",
        "endpoint_type": "CONNECTION",
        "pid": 1234,
        "process_name": "retention-test.exe",
        "process_created_at": None,
        "process_resolution_status": "RESOLVED",
    }


def save_snapshot(db_path, timestamp, count=1):
    records = [
        make_record(timestamp, 50000 + index)
        for index in range(count)
    ]

    return save_network_snapshot(
        records,
        collected_at=timestamp,
        db_path=db_path,
    )


def run_cleanup(db_path, settings):
    lock = MonitorLock(db_path)

    with lock:
        manager = NetworkRetentionManager(
            lock,
            db_path=db_path,
            settings=settings,
        )

        result = manager.run_if_due()

        assert result["success"] is True

        return result


def assert_database_integrity(db_path):
    connection = sqlite3.connect(db_path)

    try:
        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchall() == [("ok",)]

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

        orphan_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM network_observations AS observation
            LEFT JOIN network_snapshots AS snapshot
                ON observation.snapshot_id = snapshot.id
            WHERE snapshot.id IS NULL
            """
        ).fetchone()[0]

        assert orphan_count == 0

    finally:
        connection.close()


def test_expired_snapshots_are_deleted(
    db_path, now, settings
):
    settings["retention_days"] = 30

    save_snapshot(
        db_path,
        now - timedelta(days=40),
        count=3,
    )

    save_snapshot(
        db_path,
        now - timedelta(days=10),
        count=2,
    )

    result = run_cleanup(db_path, settings)

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_snapshots"] == 1
    assert summary["total_observations"] == 2

    stats = result["statistics"]

    assert stats["total_deleted_snapshots"] == 1
    assert stats["total_deleted_observations"] == 3

    assert_database_integrity(db_path)


def test_snapshot_limit_is_enforced(
    db_path, now, settings
):
    settings["max_snapshots"] = 3

    for index in range(10):
        save_snapshot(
            db_path,
            now - timedelta(minutes=10 - index),
        )

    result = run_cleanup(db_path, settings)

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_snapshots"] == 3
    assert summary["total_observations"] == 3

    assert result["statistics"][
        "total_deleted_snapshots"
    ] == 7

    assert_database_integrity(db_path)


def test_observation_limit_is_enforced(
    db_path, now, settings
):
    settings["max_observations"] = 12

    for index in range(5):
        save_snapshot(
            db_path,
            now - timedelta(minutes=5 - index),
            count=5,
        )

    result = run_cleanup(db_path, settings)

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_observations"] == 10
    assert summary["total_snapshots"] == 2

    assert result["statistics"][
        "total_deleted_observations"
    ] == 15

    assert_database_integrity(db_path)


def test_combined_retention_limits(
    db_path, now, settings
):
    settings["retention_days"] = 7
    settings["max_snapshots"] = 3
    settings["max_observations"] = 10

    save_snapshot(
        db_path,
        now - timedelta(days=30),
        count=5,
    )

    for index in range(6):
        save_snapshot(
            db_path,
            now - timedelta(minutes=6 - index),
            count=4,
        )

    result = run_cleanup(db_path, settings)

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_snapshots"] == 2
    assert summary["total_observations"] == 8

    assert result["statistics"][
        "total_deleted_snapshots"
    ] == 5

    assert result["statistics"][
        "total_deleted_observations"
    ] == 21

    assert_database_integrity(db_path)


def test_cleanup_preserves_newest_observations(
    db_path, now, settings
):
    settings["max_snapshots"] = 1

    old_time = now - timedelta(hours=1)
    new_time = now - timedelta(minutes=1)

    save_network_snapshot(
        [make_record(old_time, 50001)],
        collected_at=old_time,
        db_path=db_path,
    )

    save_network_snapshot(
        [make_record(new_time, 50002)],
        collected_at=new_time,
        db_path=db_path,
    )

    run_cleanup(db_path, settings)

    observations = get_network_observations(
        db_path=db_path,
        limit=10,
    )

    assert len(observations) == 1
    assert observations[0]["local_port"] == 50002

    assert_database_integrity(db_path)


def test_cleanup_is_repeatable(
    db_path, now, settings
):
    save_snapshot(
        db_path,
        now - timedelta(days=60),
        count=5,
    )

    save_snapshot(
        db_path,
        now - timedelta(minutes=1),
        count=3,
    )

    first = run_cleanup(db_path, settings)
    second = run_cleanup(db_path, settings)

    assert first["statistics"][
        "total_deleted_observations"
    ] == 5

    assert second["statistics"][
        "total_deleted_observations"
    ] == 0

    assert second["statistics"][
        "total_deleted_snapshots"
    ] == 0

    assert_database_integrity(db_path)


def test_expired_closed_lifecycle_removed(
    db_path, now, settings
):
    tracker = ConnectionTracker(
        missing_tolerance=1,
        max_monitoring_gap=180,
    )

    old_time = now - timedelta(days=60)

    result = tracker.process_snapshot(
        [make_record(old_time)],
        collected_at=old_time,
    )

    save_tracking_result(result, db_path=db_path)

    closed_time = old_time + timedelta(seconds=10)

    result = tracker.process_snapshot(
        [],
        collected_at=closed_time,
    )

    save_tracking_result(result, db_path=db_path)

    before = get_connection_database_summary(
        db_path=db_path,
    )

    assert before["closed_lifecycles"] == 1

    result = run_cleanup(db_path, settings)

    after = get_connection_database_summary(
        db_path=db_path,
    )

    assert after["closed_lifecycles"] == 0

    assert result["statistics"][
        "total_deleted_lifecycles"
    ] == 1

    assert_database_integrity(db_path)


def test_closed_lifecycle_limit_preserves_active(
    db_path, now, settings
):
    settings["max_closed_lifecycles"] = 2

    tracker = ConnectionTracker(
        missing_tolerance=1,
        max_monitoring_gap=180,
    )

    timestamp = now - timedelta(minutes=10)

    for index in range(5):
        timestamp += timedelta(seconds=10)

        result = tracker.process_snapshot(
            [make_record(timestamp, 50000 + index)],
            collected_at=timestamp,
        )

        save_tracking_result(result, db_path=db_path)

        timestamp += timedelta(seconds=10)

        result = tracker.process_snapshot(
            [],
            collected_at=timestamp,
        )

        save_tracking_result(result, db_path=db_path)

    timestamp += timedelta(seconds=10)

    result = tracker.process_snapshot(
        [make_record(timestamp, 51000)],
        collected_at=timestamp,
    )

    save_tracking_result(result, db_path=db_path)

    active_before = tracker.get_active_lifecycles()

    result = run_cleanup(db_path, settings)

    summary = get_connection_database_summary(
        db_path=db_path,
    )

    assert summary["closed_lifecycles"] == 2
    assert summary["active_lifecycles"] == 1
    assert summary["total_lifecycles"] == 3

    assert result["statistics"][
        "total_deleted_lifecycles"
    ] == 3

    restored = restore_connection_tracker(
        db_path=db_path,
        missing_tolerance=1,
        max_monitoring_gap=180,
    )

    assert restored.get_active_lifecycles() == active_before

    assert_database_integrity(db_path)


def test_expired_active_lifecycle_is_preserved(
    db_path, now, settings
):
    tracker = ConnectionTracker()

    timestamp = now - timedelta(days=60)

    result = tracker.process_snapshot(
        [make_record(timestamp)],
        collected_at=timestamp,
    )

    save_tracking_result(result, db_path=db_path)

    active_before = tracker.get_active_lifecycles()

    run_cleanup(db_path, settings)

    restored = restore_connection_tracker(
        db_path=db_path,
    )

    assert restored.get_active_lifecycles() == active_before

    summary = get_connection_database_summary(
        db_path=db_path,
    )

    assert summary["active_lifecycles"] == 1

    assert_database_integrity(db_path)


def test_missing_lifecycle_is_preserved(
    db_path, now, settings
):
    tracker = ConnectionTracker(
        missing_tolerance=2,
        max_monitoring_gap=180,
    )

    timestamp = now - timedelta(days=60)

    result = tracker.process_snapshot(
        [make_record(timestamp)],
        collected_at=timestamp,
    )

    save_tracking_result(result, db_path=db_path)

    timestamp += timedelta(seconds=10)

    result = tracker.process_snapshot(
        [],
        collected_at=timestamp,
    )

    save_tracking_result(result, db_path=db_path)

    run_cleanup(db_path, settings)

    summary = get_connection_database_summary(
        db_path=db_path,
    )

    assert summary["missing_lifecycles"] == 1
    assert summary["closed_lifecycles"] == 0

    restored = restore_connection_tracker(
        db_path=db_path,
    )

    assert restored.get_active_lifecycles() == (
        tracker.get_active_lifecycles()
    )

    assert_database_integrity(db_path)


def test_collection_can_continue_after_cleanup(
    db_path, now, settings
):
    settings["max_snapshots"] = 2

    for index in range(5):
        save_snapshot(
            db_path,
            now - timedelta(minutes=5 - index),
        )

    run_cleanup(db_path, settings)

    save_snapshot(db_path, now, count=3)

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_snapshots"] == 3

    run_cleanup(db_path, settings)

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_snapshots"] == 2
    assert summary["total_observations"] == 4

    assert_database_integrity(db_path)


def test_empty_database_cleanup(
    db_path, settings
):
    result = run_cleanup(db_path, settings)

    stats = result["statistics"]

    assert stats["completed_cleanups"] == 1
    assert stats["total_deleted_snapshots"] == 0
    assert stats["total_deleted_observations"] == 0
    assert stats["total_deleted_lifecycles"] == 0

    assert_database_integrity(db_path)
