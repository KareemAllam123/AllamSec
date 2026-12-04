"""Tests for automatic network retention and persistent health."""

import json
import sqlite3

from copy import deepcopy
from unittest.mock import patch

import pytest

from app.config_manager import DEFAULT_CONFIG
from app.monitor_lock import MonitorLock
from app.network_monitor import NetworkMonitor

from app.network_retention import (
    NetworkRetentionManager,
    default_retention_statistics,
    DEFAULT_RETRY_SECONDS,
)

from app.network_monitoring_status import (
    NetworkMonitoringStatus,
    default_network_status,
    get_network_monitoring_health,
    get_network_status_path,
    read_network_status,
    validate_retention_statistics,
)

from database.network_db_manager import (
    get_network_database_summary,
)


class FakeClock:
    """Deterministic monotonic clock for scheduling tests."""

    def __init__(self):
        self.value = 1000.0

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "retention_test.db"


@pytest.fixture
def settings():
    return deepcopy(DEFAULT_CONFIG["network_monitoring"])


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def manager(db_path, settings, clock):
    lock = MonitorLock(db_path)

    with lock:
        yield NetworkRetentionManager(
            lock,
            db_path=db_path,
            settings=settings,
            clock=clock,
        )


def test_default_statistics():
    stats = default_retention_statistics()

    assert stats["cleanup_status"] == "idle"
    assert stats["attempted_cleanups"] == 0
    assert stats["completed_cleanups"] == 0
    assert stats["failed_cleanups"] == 0
    assert stats["last_error"] is None


def test_default_statistics_are_independent():
    first = default_retention_statistics()
    second = default_retention_statistics()

    first["attempted_cleanups"] = 99

    assert second["attempted_cleanups"] == 0


def test_default_health_includes_retention():
    health = default_network_status()

    assert health["retention"] == default_retention_statistics()


def test_initial_cleanup_is_due(manager):
    assert manager.is_due()
    assert manager.seconds_until_cleanup() == 0


def test_successful_cleanup(manager):
    result = manager.run_if_due()

    assert result["success"] is True

    stats = manager.get_statistics()

    assert stats["cleanup_status"] == "success"
    assert stats["attempted_cleanups"] == 1
    assert stats["completed_cleanups"] == 1
    assert stats["failed_cleanups"] == 0
    assert stats["consecutive_errors"] == 0
    assert stats["last_success_at"] is not None
    assert stats["last_error"] is None


def test_successful_cleanup_schedules_next_run(manager, settings):
    manager.run_if_due()

    assert not manager.is_due()

    assert manager.seconds_until_cleanup() == (
        settings["cleanup_interval_seconds"]
    )


def test_cleanup_not_repeated_before_due(manager):
    manager.run_if_due()

    assert manager.run_if_due() is None
    assert manager.get_statistics()["attempted_cleanups"] == 1


def test_cleanup_at_exact_schedule_boundary(
    manager, settings, clock
):
    manager.run_if_due()

    clock.advance(
        settings["cleanup_interval_seconds"] - 1
    )

    assert not manager.is_due()

    clock.advance(1)

    assert manager.is_due()
    assert manager.run_if_due()["success"]

    assert manager.get_statistics()["completed_cleanups"] == 2


def test_statistics_are_independent(manager):
    manager.run_if_due()

    stats = manager.get_statistics()
    stats["completed_cleanups"] = 999

    assert manager.get_statistics()["completed_cleanups"] == 1


def test_settings_are_independent(manager):
    settings = manager.get_settings()

    original = settings["retention_days"]

    settings["retention_days"] = 999

    assert manager.get_settings()["retention_days"] == original


def test_cleanup_requires_lock(db_path, settings):
    lock = MonitorLock(db_path)

    manager = NetworkRetentionManager(
        lock,
        db_path=db_path,
        settings=settings,
    )

    with pytest.raises(RuntimeError):
        manager.run_cleanup()

    with pytest.raises(RuntimeError):
        manager.run_if_due()


def test_mismatched_lock_rejected(db_path):
    lock = MonitorLock(db_path)

    with pytest.raises(ValueError):
        NetworkRetentionManager(
            lock,
            db_path=db_path.parent / "other.db",
        )


def test_invalid_clock_rejected(db_path):
    with pytest.raises(ValueError):
        NetworkRetentionManager(
            MonitorLock(db_path),
            db_path=db_path,
            clock=123,
        )


def test_cleanup_failure(manager):
    with patch(
        "app.network_retention.cleanup_network_history",
        side_effect=sqlite3.OperationalError("Test failure"),
    ):
        result = manager.run_if_due()

    assert result["success"] is False

    stats = manager.get_statistics()

    assert stats["cleanup_status"] == "error"
    assert stats["attempted_cleanups"] == 1
    assert stats["failed_cleanups"] == 1
    assert stats["completed_cleanups"] == 0
    assert stats["consecutive_errors"] == 1
    assert stats["last_failure_at"] is not None
    assert stats["last_error"] is not None


def test_failure_retry_schedule(manager, settings):
    with patch(
        "app.network_retention.cleanup_network_history",
        side_effect=sqlite3.OperationalError("Test failure"),
    ):
        manager.run_if_due()

    assert manager.seconds_until_cleanup() == min(
        DEFAULT_RETRY_SECONDS,
        settings["cleanup_interval_seconds"],
    )


def test_failure_does_not_retry_immediately(manager):
    with patch(
        "app.network_retention.cleanup_network_history",
        side_effect=sqlite3.OperationalError("Test failure"),
    ) as cleanup:

        manager.run_if_due()

        assert manager.run_if_due() is None

        cleanup.assert_called_once()


def test_recovery_after_scheduled_retry(manager, clock):
    with patch(
        "app.network_retention.cleanup_network_history",
        side_effect=sqlite3.OperationalError("Test failure"),
    ):
        manager.run_if_due()

    clock.advance(manager.seconds_until_cleanup())

    result = manager.run_if_due()

    assert result["success"] is True

    stats = manager.get_statistics()

    assert stats["cleanup_status"] == "success"
    assert stats["attempted_cleanups"] == 2
    assert stats["completed_cleanups"] == 1
    assert stats["failed_cleanups"] == 1
    assert stats["consecutive_errors"] == 0
    assert stats["last_error"] is None

    assert stats["last_failure_at"] is not None
    assert stats["last_success_at"] is not None


def test_multiple_consecutive_failures(manager, clock):
    with patch(
        "app.network_retention.cleanup_network_history",
        side_effect=sqlite3.OperationalError("Test failure"),
    ):
        for _ in range(3):
            manager.run_if_due()

            clock.advance(
                manager.seconds_until_cleanup()
            )

    stats = manager.get_statistics()

    assert stats["failed_cleanups"] == 3
    assert stats["consecutive_errors"] == 3
    assert stats["attempted_cleanups"] == 3


def test_lifecycle_cleanup_failure(manager):
    with patch(
        "app.network_retention.cleanup_connection_history",
        side_effect=sqlite3.OperationalError("Test failure"),
    ):
        result = manager.run_if_due()

    assert result["success"] is False
    assert result["network_cleanup"] is not None
    assert result["lifecycle_cleanup"] is None

    stats = manager.get_statistics()

    assert stats["last_network_cleanup"] is not None
    assert stats["failed_cleanups"] == 1


def test_cleanup_receives_configured_limits(manager, settings):
    with patch(
        "app.network_retention.cleanup_network_history",
        return_value={
            "deleted_snapshots": 4,
            "deleted_observations": 20,
        },
    ) as network_cleanup:

        with patch(
            "app.network_retention.cleanup_connection_history",
            return_value={
                "deleted_lifecycles": 3,
            },
        ) as lifecycle_cleanup:

            manager.run_if_due()

    network_args = network_cleanup.call_args.kwargs
    lifecycle_args = lifecycle_cleanup.call_args.kwargs

    assert network_args["retention_days"] == settings["retention_days"]
    assert network_args["max_observations"] == settings["max_observations"]
    assert network_args["max_snapshots"] == settings["max_snapshots"]

    assert lifecycle_args["max_closed_lifecycles"] == (
        settings["max_closed_lifecycles"]
    )

    assert network_args["now"] == lifecycle_args["now"]

    stats = manager.get_statistics()

    assert stats["total_deleted_snapshots"] == 4
    assert stats["total_deleted_observations"] == 20
    assert stats["total_deleted_lifecycles"] == 3


def test_partial_cleanup_deletion_totals_preserved(manager):
    with patch(
        "app.network_retention.cleanup_network_history",
        return_value={
            "deleted_snapshots": 5,
            "deleted_observations": 50,
        },
    ):
        with patch(
            "app.network_retention.cleanup_connection_history",
            side_effect=sqlite3.OperationalError("Test failure"),
        ):
            manager.run_if_due()

    stats = manager.get_statistics()

    assert stats["cleanup_status"] == "error"
    assert stats["total_deleted_snapshots"] == 5
    assert stats["total_deleted_observations"] == 50
    assert stats["total_deleted_lifecycles"] == 0


@pytest.mark.parametrize(
    "field",
    [
        "attempted_cleanups",
        "completed_cleanups",
        "failed_cleanups",
        "consecutive_errors",
        "total_deleted_snapshots",
        "total_deleted_observations",
        "total_deleted_lifecycles",
    ],
)
@pytest.mark.parametrize("value", [-1, True, 1.5, "1", None])
def test_invalid_retention_counters(field, value):
    stats = default_retention_statistics()

    stats[field] = value

    with pytest.raises(ValueError):
        validate_retention_statistics(stats)


@pytest.mark.parametrize(
    "state",
    ["unknown", "stopped", "", None, 123],
)
def test_invalid_retention_state(state):
    stats = default_retention_statistics()

    stats["cleanup_status"] = state

    with pytest.raises(ValueError):
        validate_retention_statistics(stats)


@pytest.mark.parametrize(
    "duration",
    [-1, True, "1", float("nan"), float("inf")],
)
def test_invalid_retention_duration(duration):
    stats = default_retention_statistics()

    stats["last_duration_seconds"] = duration

    with pytest.raises(ValueError):
        validate_retention_statistics(stats)


@pytest.mark.parametrize(
    "field",
    [
        "last_attempt_at",
        "last_success_at",
        "last_failure_at",
    ],
)
@pytest.mark.parametrize(
    "value",
    ["invalid", "2026-12-01T10:00:00", 123],
)
def test_invalid_retention_timestamps(field, value):
    stats = default_retention_statistics()

    stats[field] = value

    with pytest.raises(ValueError):
        validate_retention_statistics(stats)


def test_missing_retention_field():
    stats = default_retention_statistics()

    del stats["cleanup_status"]

    with pytest.raises(ValueError):
        validate_retention_statistics(stats)


def test_unexpected_retention_field():
    stats = default_retention_statistics()

    stats["unexpected"] = 1

    with pytest.raises(ValueError):
        validate_retention_statistics(stats)


def test_invalid_retention_counter_relationship():
    stats = default_retention_statistics()

    stats["completed_cleanups"] = 1

    with pytest.raises(ValueError):
        validate_retention_statistics(stats)


def test_invalid_cleanup_result():
    stats = default_retention_statistics()

    stats["last_network_cleanup"] = []

    with pytest.raises(ValueError):
        validate_retention_statistics(stats)


def test_invalid_nested_cleanup_result():
    stats = default_retention_statistics()

    stats["last_network_cleanup"] = {
        "deleted_snapshots": -1,
    }

    with pytest.raises(ValueError):
        validate_retention_statistics(stats)


def test_retention_validation_returns_copy():
    stats = default_retention_statistics()

    validated = validate_retention_statistics(stats)

    validated["attempted_cleanups"] = 99

    assert stats["attempted_cleanups"] == 0


def test_legacy_health_compatibility(db_path):
    lock = MonitorLock(db_path)

    with lock:
        health = NetworkMonitoringStatus(
            lock,
            db_path=db_path,
        )

        health.start(10)

        status = health.get_status()

    status.pop("retention")

    path = get_network_status_path(db_path)

    path.write_text(
        json.dumps(status),
        encoding="utf-8",
    )

    restored = read_network_status(db_path)

    assert restored["collector_status"] == "starting"
    assert restored["retention"] == default_retention_statistics()


def test_malformed_retention_health(db_path):
    lock = MonitorLock(db_path)

    with lock:
        health = NetworkMonitoringStatus(
            lock,
            db_path=db_path,
        )

        health.start(10)

        status = health.get_status()

    status["retention"]["failed_cleanups"] = -1

    path = get_network_status_path(db_path)

    path.write_text(
        json.dumps(status),
        encoding="utf-8",
    )

    restored = read_network_status(db_path)

    assert restored["collector_status"] == "unknown"


def test_monitor_without_retention(db_path):
    monitor = NetworkMonitor(
        db_path=db_path,
        interval_seconds=1,
        collector=lambda: ([], 0),
        enricher=lambda records: records,
    )

    stats = monitor.run_once()

    assert stats["completed_cycles"] == 1
    assert stats["retention"]["cleanup_status"] == "idle"


def test_monitor_with_retention(db_path, settings):
    monitor = NetworkMonitor(
        db_path=db_path,
        interval_seconds=1,
        retention_settings=settings,
        collector=lambda: ([], 0),
        enricher=lambda records: records,
    )

    stats = monitor.run_once()

    assert stats["completed_cycles"] == 1
    assert stats["retention"]["completed_cleanups"] == 1

    health = get_network_monitoring_health(db_path)

    assert health["collector_status"] == "stopped"
    assert health["retention"] == stats["retention"]


def test_monitor_retention_failure_isolated(db_path, settings):
    monitor = NetworkMonitor(
        db_path=db_path,
        interval_seconds=1,
        retention_settings=settings,
        collector=lambda: ([], 0),
        enricher=lambda records: records,
    )

    with patch(
        "app.network_retention.cleanup_network_history",
        side_effect=sqlite3.OperationalError("Test failure"),
    ):
        stats = monitor.run_once()

    assert stats["completed_cycles"] == 1
    assert stats["failed_cycles"] == 0

    health = get_network_monitoring_health(db_path)

    assert health["collector_status"] == "stopped"
    assert health["last_error"] is None
    assert health["retention"]["cleanup_status"] == "error"

    summary = get_network_database_summary(db_path=db_path)

    assert summary["total_snapshots"] == 1


def test_monitor_restart_recovers_retention(db_path, settings):
    monitor = NetworkMonitor(
        db_path=db_path,
        interval_seconds=1,
        retention_settings=settings,
        collector=lambda: ([], 0),
        enricher=lambda records: records,
    )

    with patch(
        "app.network_retention.cleanup_network_history",
        side_effect=sqlite3.OperationalError("Test failure"),
    ):
        monitor.run_once()

    first = get_network_monitoring_health(db_path)

    monitor.run_once()

    second = get_network_monitoring_health(db_path)

    assert first["session_id"] != second["session_id"]
    assert first["retention"]["cleanup_status"] == "error"
    assert second["retention"]["cleanup_status"] == "success"
    assert second["retention"]["failed_cleanups"] == 0
    assert second["retention"]["last_error"] is None


def test_retention_health_visible_during_collection(
    db_path, settings
):
    def collector():
        health = get_network_monitoring_health(db_path)

        assert health["collector_status"] == "collecting"
        assert health["retention"]["cleanup_status"] == "success"

        return [], 0

    monitor = NetworkMonitor(
        db_path=db_path,
        interval_seconds=1,
        retention_settings=settings,
        collector=collector,
        enricher=lambda records: records,
    )

    assert monitor.run_once()["completed_cycles"] == 1


def test_retention_releases_monitor_lock(db_path, settings):
    monitor = NetworkMonitor(
        db_path=db_path,
        interval_seconds=1,
        retention_settings=settings,
        collector=lambda: ([], 0),
        enricher=lambda records: records,
    )

    monitor.run_once()

    assert not monitor.running
    assert not monitor._monitor_lock.acquired

    with MonitorLock(db_path) as lock:
        assert lock.acquired
