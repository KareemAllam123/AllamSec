"""Automated tests for the AllamSec network monitoring engine."""

import threading
from datetime import datetime, timezone

import pytest

from app.network_monitor import (
    NetworkMonitor,
    validate_interval,
    validate_max_cycles,
)

from app.monitor_lock import (
    MonitorLock,
    MonitorAlreadyRunningError,
)

from database.network_db_manager import (
    get_network_database_summary,
)

from database.connection_db_manager import (
    get_lifecycles,
    get_connection_database_summary,
)


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "network_monitor_test.db"


def make_record(**changes):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_origin": "live_network",
        "address_family": "IPv4",
        "protocol": "TCP",
        "local_ip": "192.168.1.10",
        "local_port": 50000,
        "remote_ip": "8.8.8.8",
        "remote_port": 443,
        "local_ip_type": "PRIVATE",
        "remote_ip_type": "PUBLIC",
        "status": "ESTABLISHED",
        "endpoint_type": "CONNECTION",
        "pid": 1234,
        "process_name": "test_application.exe",
        "process_created_at": "2026-01-01T00:00:00+00:00",
        "process_resolution_status": "RESOLVED",
    }

    record.update(changes)
    return record


def collector():
    return [make_record()], 0


def empty_collector():
    return [], 0


def enricher(records):
    return [dict(record) for record in records]


def create_monitor(db_path, **changes):
    settings = {
        "db_path": db_path,
        "interval_seconds": 1,
        "collector": collector,
        "enricher": enricher,
    }

    settings.update(changes)
    return NetworkMonitor(**settings)


def fail_collection():
    raise RuntimeError("Simulated collection failure")


# ---------------------------------------------------------
# Configuration validation
# ---------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [1, 5, 30, 60, 1.5, 86400],
)
def test_valid_interval(value):
    assert validate_interval(value) == float(value)


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        "30",
        [],
        0,
        -1,
        0.5,
        86401,
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_invalid_interval(value):
    with pytest.raises(ValueError):
        validate_interval(value)


@pytest.mark.parametrize(
    "value",
    [None, 1, 5, 100],
)
def test_valid_max_cycles(value):
    assert validate_max_cycles(value) == value


@pytest.mark.parametrize(
    "value",
    [0, -1, True, False, 1.5, "5", []],
)
def test_invalid_max_cycles(value):
    with pytest.raises(ValueError):
        validate_max_cycles(value)


@pytest.mark.parametrize(
    "gap",
    [1, 5, 30],
)
def test_monitoring_gap_must_exceed_interval(db_path, gap):
    with pytest.raises(ValueError):
        create_monitor(
            db_path,
            interval_seconds=30,
            max_monitoring_gap=gap,
        )


@pytest.mark.parametrize(
    "value",
    [0, -1, True, "2"],
)
def test_invalid_missing_tolerance(db_path, value):
    with pytest.raises(ValueError):
        create_monitor(
            db_path,
            missing_tolerance=value,
        )


def test_invalid_collector(db_path):
    with pytest.raises(TypeError):
        create_monitor(db_path, collector=123)


def test_invalid_enricher(db_path):
    with pytest.raises(TypeError):
        create_monitor(db_path, enricher="invalid")


@pytest.mark.parametrize(
    "value",
    [None, 0, 1, "true"],
)
def test_invalid_stop_on_error(db_path, value):
    monitor = create_monitor(db_path)

    with pytest.raises(ValueError):
        monitor.run(
            max_cycles=1,
            stop_on_error=value,
        )


# ---------------------------------------------------------
# Initial state and session statistics
# ---------------------------------------------------------


def test_initial_state(db_path):
    monitor = create_monitor(db_path)
    stats = monitor.get_statistics()

    assert not monitor.running
    assert not stats["running"]
    assert stats["attempted_cycles"] == 0
    assert stats["completed_cycles"] == 0
    assert stats["failed_cycles"] == 0
    assert stats["started_at"] is None
    assert stats["stopped_at"] is None
    assert stats["last_cycle"] is None
    assert monitor.get_tracker_summary() is None


def test_single_cycle(db_path):
    monitor = create_monitor(db_path)

    stats = monitor.run_once()

    assert stats["attempted_cycles"] == 1
    assert stats["completed_cycles"] == 1
    assert stats["failed_cycles"] == 0
    assert stats["total_observations"] == 1
    assert stats["total_new_connections"] == 1
    assert stats["started_at"] is not None
    assert stats["stopped_at"] is not None
    assert not stats["running"]


def test_session_statistics_are_independent(db_path):
    monitor = create_monitor(db_path)
    monitor.run_once()

    stats = monitor.get_statistics()

    stats["completed_cycles"] = 999
    stats["last_cycle"]["active_connections"] = 999

    current = monitor.get_statistics()

    assert current["completed_cycles"] == 1
    assert current["last_cycle"]["active_connections"] == 1


def test_statistics_reset_between_sessions(db_path):
    monitor = create_monitor(db_path)

    first = monitor.run_once()
    second = monitor.run_once()

    assert first["completed_cycles"] == 1
    assert second["completed_cycles"] == 1
    assert second["attempted_cycles"] == 1
    assert second["total_new_connections"] == 0


def test_tracker_summary_after_collection(db_path):
    monitor = create_monitor(db_path)

    monitor.run_once()

    summary = monitor.get_tracker_summary()

    assert summary["active_connections"] == 1
    assert summary["tracked_endpoints"] == 1


def test_cycle_duration_is_nonnegative(db_path):
    monitor = create_monitor(db_path)

    stats = monitor.run_once()

    assert stats["last_cycle_duration_seconds"] >= 0
    assert stats["last_cycle"]["duration_seconds"] >= 0


# ---------------------------------------------------------
# Collector return format compatibility
# ---------------------------------------------------------


def test_tuple_collector_format(db_path):
    monitor = create_monitor(
        db_path,
        collector=lambda: ([make_record()], 0),
    )

    stats = monitor.run_once()

    assert stats["completed_cycles"] == 1
    assert stats["last_cycle"]["complete"] is True


def test_dictionary_collector_format(db_path):
    monitor = create_monitor(
        db_path,
        collector=lambda: {
            "records": [make_record()],
            "invalid_records": 0,
            "complete": True,
        },
    )

    stats = monitor.run_once()

    assert stats["completed_cycles"] == 1
    assert stats["last_cycle"]["complete"] is True


def test_dictionary_default_completeness(db_path):
    monitor = create_monitor(
        db_path,
        collector=lambda: {
            "records": [make_record()],
            "invalid_records": 0,
        },
    )

    stats = monitor.run_once()

    assert stats["last_cycle"]["complete"] is True


def test_empty_collection(db_path):
    monitor = create_monitor(
        db_path,
        collector=empty_collector,
    )

    stats = monitor.run_once()

    assert stats["completed_cycles"] == 1
    assert stats["total_observations"] == 0
    assert stats["last_cycle"]["active_connections"] == 0

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_snapshots"] == 1
    assert summary["total_observations"] == 0


@pytest.mark.parametrize(
    "result",
    [
        None,
        123,
        "invalid",
        [],
        (),
        ([],),
        ([], 0, True),
        {},
        {"records": []},
        {"invalid_records": 0},
        (None, 0),
        ("invalid", 0),
        ([], -1),
        ([], True),
        ([], 1.5),
        ([], "0"),
        {
            "records": [],
            "invalid_records": 0,
            "complete": "yes",
        },
        {
            "records": [],
            "invalid_records": 0,
            "complete": 1,
        },
    ],
)
def test_invalid_collector_results(db_path, result):
    monitor = create_monitor(
        db_path,
        collector=lambda: result,
    )

    with pytest.raises(ValueError):
        monitor.run_once()

    stats = monitor.get_statistics()

    assert stats["failed_cycles"] == 1
    assert stats["completed_cycles"] == 0
    assert not monitor.running


# ---------------------------------------------------------
# Process enrichment
# ---------------------------------------------------------


def test_enricher_called(db_path):
    calls = []

    def custom_enricher(records):
        calls.append(len(records))
        return enricher(records)

    monitor = create_monitor(
        db_path,
        enricher=custom_enricher,
    )

    monitor.run_once()

    assert calls == [1]


def test_enriched_process_information_persisted(db_path):
    def custom_enricher(records):
        return [
            dict(
                record,
                process_name="resolved_application.exe",
            )
            for record in records
        ]

    monitor = create_monitor(
        db_path,
        enricher=custom_enricher,
    )

    monitor.run_once()

    rows = get_lifecycles(db_path=db_path)

    assert rows[0]["process_name"] == (
        "resolved_application.exe"
    )


@pytest.mark.parametrize(
    "result",
    [None, "invalid", {}, [], [1, 2]],
)
def test_invalid_enrichment_result(db_path, result):
    monitor = create_monitor(
        db_path,
        enricher=lambda records: result,
    )

    with pytest.raises(ValueError):
        monitor.run_once()

    assert monitor.get_statistics()["failed_cycles"] == 1


def test_enrichment_exception(db_path):
    def broken_enricher(records):
        raise RuntimeError("Enrichment failed")

    monitor = create_monitor(
        db_path,
        enricher=broken_enricher,
    )

    with pytest.raises(RuntimeError, match="Enrichment failed"):
        monitor.run_once()

    assert not monitor.running


# ---------------------------------------------------------
# Lifecycle tracking and persistence
# ---------------------------------------------------------


def test_multiple_monitoring_cycles(db_path):
    monitor = create_monitor(db_path)

    stats = monitor.run(
        max_cycles=3,
        stop_on_error=True,
    )

    assert stats["attempted_cycles"] == 3
    assert stats["completed_cycles"] == 3
    assert stats["failed_cycles"] == 0
    assert stats["total_observations"] == 3
    assert stats["total_new_connections"] == 1

    rows = get_lifecycles(db_path=db_path)

    assert len(rows) == 1
    assert rows[0]["observation_count"] == 3


def test_database_snapshot_totals(db_path):
    monitor = create_monitor(db_path)

    stats = monitor.run(
        max_cycles=2,
        stop_on_error=True,
    )

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_snapshots"] == 2

    assert (
        summary["total_observations"]
        == stats["total_observations"]
    )


def test_duplicate_observations(db_path):
    def duplicate_collector():
        record = make_record()
        return [record, dict(record)], 0

    monitor = create_monitor(
        db_path,
        collector=duplicate_collector,
    )

    stats = monitor.run_once()

    assert stats["last_cycle"]["collected_records"] == 2
    assert stats["last_cycle"]["saved_observations"] == 1
    assert stats["last_cycle"]["duplicate_observations"] == 1
    assert stats["total_new_connections"] == 1


def test_multiple_connections(db_path):
    monitor = create_monitor(
        db_path,
        collector=lambda: (
            [
                make_record(local_port=50000),
                make_record(local_port=50001),
                make_record(local_port=50002),
            ],
            0,
        ),
    )

    stats = monitor.run_once()

    assert stats["total_new_connections"] == 3
    assert stats["total_observations"] == 3


def test_missing_connection(db_path):
    create_monitor(db_path).run_once()

    monitor = create_monitor(
        db_path,
        collector=empty_collector,
    )

    stats = monitor.run_once()

    assert stats["last_cycle"]["missing_connections"] == 1
    assert stats["last_cycle"]["closed_connections"] == 0

    rows = get_lifecycles(db_path=db_path)

    assert rows[0]["lifecycle_status"] == "MISSING"


def test_closed_connection(db_path):
    create_monitor(db_path).run_once()

    monitor = create_monitor(
        db_path,
        collector=empty_collector,
    )

    monitor.run_once()
    stats = monitor.run_once()

    assert stats["last_cycle"]["closed_connections"] == 1

    rows = get_lifecycles(db_path=db_path)

    assert rows[0]["lifecycle_status"] == "CLOSED"


def test_missing_connection_recovery(db_path):
    create_monitor(db_path).run_once()

    create_monitor(
        db_path,
        collector=empty_collector,
    ).run_once()

    stats = create_monitor(db_path).run_once()

    assert stats["last_cycle"]["recovered_connections"] == 1

    rows = get_lifecycles(db_path=db_path)

    assert len(rows) == 1
    assert rows[0]["lifecycle_status"] == "ACTIVE"


def test_incomplete_collection_preserves_connection(db_path):
    create_monitor(db_path).run_once()

    monitor = create_monitor(
        db_path,
        collector=lambda: {
            "records": [],
            "invalid_records": 0,
            "complete": False,
        },
    )

    stats = monitor.run_once()

    assert stats["last_cycle"]["complete"] is False
    assert stats["last_cycle"]["missing_connections"] == 0

    rows = get_lifecycles(db_path=db_path)

    assert rows[0]["lifecycle_status"] == "ACTIVE"


def test_invalid_records_make_collection_incomplete(db_path):
    create_monitor(db_path).run_once()

    monitor = create_monitor(
        db_path,
        collector=lambda: ([], 3),
    )

    stats = monitor.run_once()

    assert stats["total_invalid_records"] == 3
    assert stats["last_cycle"]["complete"] is False
    assert stats["last_cycle"]["missing_connections"] == 0

    rows = get_lifecycles(db_path=db_path)

    assert rows[0]["lifecycle_status"] == "ACTIVE"


def test_restart_preserves_lifecycle_identity(db_path):
    first = create_monitor(db_path)
    first.run_once()

    before = get_lifecycles(db_path=db_path)[0]

    second = create_monitor(db_path)
    stats = second.run_once()

    after = get_lifecycles(db_path=db_path)

    assert len(after) == 1

    assert (
        after[0]["lifecycle_id"]
        == before["lifecycle_id"]
    )

    assert after[0]["first_seen"] == before["first_seen"]
    assert after[0]["observation_count"] == 2
    assert stats["total_new_connections"] == 0


def test_database_isolation(tmp_path):
    first_path = tmp_path / "first.db"
    second_path = tmp_path / "second.db"

    create_monitor(first_path).run_once()

    create_monitor(
        second_path,
        collector=empty_collector,
    ).run_once()

    first = get_network_database_summary(
        db_path=first_path,
    )

    second = get_network_database_summary(
        db_path=second_path,
    )

    assert first["total_observations"] == 1
    assert second["total_observations"] == 0


# ---------------------------------------------------------
# Exclusive monitoring ownership
# ---------------------------------------------------------


def test_external_lock_prevents_monitoring(db_path):
    monitor = create_monitor(db_path)

    with MonitorLock(db_path):
        with pytest.raises(MonitorAlreadyRunningError):
            monitor.run_once()

    assert not monitor.running


def test_duplicate_engine_prevention(db_path):
    duplicate = create_monitor(db_path)

    def primary_collector():
        with pytest.raises(MonitorAlreadyRunningError):
            duplicate.run_once()

        return [make_record()], 0

    primary = create_monitor(
        db_path,
        collector=primary_collector,
    )

    stats = primary.run_once()

    assert stats["completed_cycles"] == 1
    assert not duplicate.running

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_snapshots"] == 1


def test_reentrant_monitoring_prevention(db_path):
    def custom_collector():
        with pytest.raises(
            RuntimeError,
            match="already running",
        ):
            monitor.run_once()

        return [make_record()], 0

    monitor = create_monitor(
        db_path,
        collector=custom_collector,
    )

    stats = monitor.run_once()

    assert stats["completed_cycles"] == 1


def test_lock_released_after_success(db_path):
    create_monitor(db_path).run_once()

    with MonitorLock(db_path) as lock:
        assert lock.acquired


def test_lock_released_after_failure(db_path):
    monitor = create_monitor(
        db_path,
        collector=fail_collection,
    )

    with pytest.raises(RuntimeError):
        monitor.run_once()

    with MonitorLock(db_path) as lock:
        assert lock.acquired


def test_replacement_engine_after_shutdown(db_path):
    first = create_monitor(db_path)
    first.run_once()

    second = create_monitor(db_path)
    stats = second.run_once()

    assert stats["completed_cycles"] == 1
    assert stats["failed_cycles"] == 0


# ---------------------------------------------------------
# Error handling and recovery
# ---------------------------------------------------------


def test_collection_failure_statistics(db_path):
    monitor = create_monitor(
        db_path,
        collector=fail_collection,
    )

    with pytest.raises(RuntimeError):
        monitor.run_once()

    stats = monitor.get_statistics()

    assert stats["attempted_cycles"] == 1
    assert stats["completed_cycles"] == 0
    assert stats["failed_cycles"] == 1
    assert stats["consecutive_errors"] == 1
    assert stats["last_failed_collection"] is not None
    assert "Simulated collection failure" in stats["last_error"]
    assert stats["stopped_at"] is not None


def test_failed_collection_does_not_persist_snapshot(db_path):
    monitor = create_monitor(
        db_path,
        collector=fail_collection,
    )

    with pytest.raises(RuntimeError):
        monitor.run_once()

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_snapshots"] == 0
    assert summary["total_observations"] == 0


def test_recovery_after_collection_failure(db_path):
    calls = []

    def unstable_collector():
        calls.append(1)

        if len(calls) == 1:
            raise RuntimeError("Temporary failure")

        return [make_record()], 0

    monitor = create_monitor(
        db_path,
        collector=unstable_collector,
    )

    stats = monitor.run(
        max_cycles=2,
        stop_on_error=False,
    )

    assert stats["attempted_cycles"] == 2
    assert stats["failed_cycles"] == 1
    assert stats["completed_cycles"] == 1
    assert stats["consecutive_errors"] == 0
    assert stats["last_error"] is None
    assert stats["last_failed_collection"] is not None
    assert stats["last_successful_collection"] is not None


def test_consecutive_collection_failures(db_path):
    monitor = create_monitor(
        db_path,
        collector=fail_collection,
    )

    stats = monitor.run(
        max_cycles=2,
        stop_on_error=False,
    )

    assert stats["attempted_cycles"] == 2
    assert stats["completed_cycles"] == 0
    assert stats["failed_cycles"] == 2
    assert stats["consecutive_errors"] == 2


def test_monitor_can_restart_after_failure(db_path):
    monitor = create_monitor(
        db_path,
        collector=fail_collection,
    )

    with pytest.raises(RuntimeError):
        monitor.run_once()

    monitor.collector = collector

    stats = monitor.run_once()

    assert stats["completed_cycles"] == 1
    assert stats["failed_cycles"] == 0


def test_invalid_record_does_not_persist_snapshot(db_path):
    monitor = create_monitor(
        db_path,
        collector=lambda: (
            [make_record(local_port=-1)],
            0,
        ),
    )

    with pytest.raises(ValueError):
        monitor.run_once()

    summary = get_network_database_summary(
        db_path=db_path,
    )

    assert summary["total_snapshots"] == 0


def test_failed_cycle_preserves_existing_state(db_path):
    create_monitor(db_path).run_once()

    before = get_lifecycles(db_path=db_path)

    monitor = create_monitor(
        db_path,
        collector=lambda: (
            [make_record(remote_port=-1)],
            0,
        ),
    )

    with pytest.raises(ValueError):
        monitor.run_once()

    after = get_lifecycles(db_path=db_path)

    assert before == after


# ---------------------------------------------------------
# Cooperative shutdown
# ---------------------------------------------------------


def test_stop_requested_during_collection(db_path):
    def stopping_collector():
        monitor.request_stop()
        return [make_record()], 0

    monitor = create_monitor(
        db_path,
        collector=stopping_collector,
    )

    stats = monitor.run(max_cycles=5)

    assert stats["attempted_cycles"] == 1
    assert stats["completed_cycles"] == 1
    assert stats["stop_requested"]
    assert not monitor.running


def test_keyboard_interrupt_shutdown(db_path):
    def interrupted_collector():
        raise KeyboardInterrupt()

    monitor = create_monitor(
        db_path,
        collector=interrupted_collector,
    )

    stats = monitor.run(max_cycles=5)

    assert stats["attempted_cycles"] == 1
    assert stats["completed_cycles"] == 0
    assert stats["stop_requested"]
    assert not monitor.running

    with MonitorLock(db_path) as lock:
        assert lock.acquired


def test_stop_request_interrupts_wait(db_path):
    waiting = threading.Event()
    errors = []
    results = []

    monitor = create_monitor(
        db_path,
        interval_seconds=60,
    )

    original_wait = monitor._stop_event.wait

    def observed_wait(timeout):
        waiting.set()
        return original_wait(timeout)

    monitor._stop_event.wait = observed_wait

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
        assert monitor.running

        monitor.request_stop()

    finally:
        monitor.request_stop()
        thread.join(timeout=10)

    assert not thread.is_alive()
    assert not errors
    assert len(results) == 1
    assert results[0]["completed_cycles"] == 1
    assert results[0]["stop_requested"]
    assert not monitor.running


def test_restart_after_stop_request(db_path):
    def stopping_collector():
        monitor.request_stop()
        return [make_record()], 0

    monitor = create_monitor(
        db_path,
        collector=stopping_collector,
    )

    first = monitor.run(max_cycles=5)

    assert first["stop_requested"]

    monitor.collector = collector

    second = monitor.run_once()

    assert second["completed_cycles"] == 1
    assert not second["stop_requested"]


def test_collect_cycle_requires_ownership(db_path):
    monitor = create_monitor(db_path)

    with pytest.raises(
        RuntimeError,
        match="ownership",
    ):
        monitor._collect_cycle()
