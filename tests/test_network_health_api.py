"""Tests for the network monitoring health API."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from dashboard.web_app import create_app

from app.monitor_lock import MonitorLock

from app.network_monitoring_status import (
    NetworkMonitoringStatus,
    get_network_status_path,
    get_network_monitoring_health,
    read_network_status,
    write_network_status,
)

from app.network_retention import (
    default_retention_statistics,
)


ENDPOINT = "/api/network-monitoring-status"


@pytest.fixture
def environment(tmp_path):

    db_path = tmp_path / "network_api_test.db"

    app = create_app(db_path=db_path)

    app.config["TESTING"] = True

    return app.test_client(), db_path


def publish_status(
    db_path,
    state="active",
    statistics=None,
):

    lock = MonitorLock(db_path)

    with lock:

        manager = NetworkMonitoringStatus(
            lock,
            db_path=db_path,
        )

        manager.start(
            interval_seconds=10,
        )

        if state != "starting":

            manager.update(
                state,
                "Network monitoring test.",
                statistics=statistics,
            )

    return read_network_status(
        db_path=db_path,
    )


def test_endpoint_available(environment):

    client, db_path = environment

    response = client.get(ENDPOINT)

    assert response.status_code == 200
    assert response.is_json


def test_missing_status_returns_inactive(environment):

    client, db_path = environment

    response = client.get(ENDPOINT)

    data = response.get_json()

    assert data["collector_status"] == "inactive"
    assert data["dashboard_status"] == "online"


def test_missing_status_does_not_create_file(environment):

    client, db_path = environment

    status_path = get_network_status_path(db_path)

    assert not status_path.exists()

    client.get(ENDPOINT)

    assert not status_path.exists()


def test_cache_control(environment):

    client, db_path = environment

    response = client.get(ENDPOINT)

    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize(
    "state",
    [
        "starting",
        "collecting",
        "active",
        "degraded",
        "error",
        "stopped",
        "failed",
    ],
)
def test_collector_states(environment, state):

    client, db_path = environment

    publish_status(
        db_path,
        state=state,
    )

    response = client.get(ENDPOINT)

    assert response.status_code == 200

    assert (
        response.get_json()["collector_status"]
        == state
    )


def test_api_matches_health_reader(environment):

    client, db_path = environment

    publish_status(db_path)

    expected = get_network_monitoring_health(
        db_path=db_path,
    )

    actual = client.get(ENDPOINT).get_json()

    for key, value in expected.items():

        if key == "heartbeat_age_seconds":
            continue

        assert actual[key] == value


def test_collection_statistics(environment):

    client, db_path = environment

    publish_status(
        db_path,
        statistics={
            "attempted_cycles": 5,
            "completed_cycles": 4,
            "failed_cycles": 1,
            "consecutive_errors": 0,
            "total_observations": 650,
            "total_invalid_records": 2,
            "total_new_connections": 75,
            "total_closed_connections": 12,
        },
    )

    data = client.get(ENDPOINT).get_json()

    assert data["attempted_cycles"] == 5
    assert data["completed_cycles"] == 4
    assert data["failed_cycles"] == 1
    assert data["total_observations"] == 650
    assert data["total_invalid_records"] == 2
    assert data["total_new_connections"] == 75
    assert data["total_closed_connections"] == 12


def test_default_retention_health(environment):

    client, db_path = environment

    data = client.get(ENDPOINT).get_json()

    assert (
        data["retention"]
        == default_retention_statistics()
    )


def test_successful_retention_health(environment):

    client, db_path = environment

    retention = default_retention_statistics()

    timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    retention.update({
        "cleanup_status": "success",
        "attempted_cleanups": 1,
        "completed_cleanups": 1,
        "last_attempt_at": timestamp,
        "last_success_at": timestamp,
        "last_duration_seconds": 0.25,
        "total_deleted_snapshots": 10,
        "total_deleted_observations": 150,
        "total_deleted_lifecycles": 5,
    })

    publish_status(
        db_path,
        statistics={
            "retention": retention,
        },
    )

    data = client.get(ENDPOINT).get_json()

    assert data["retention"] == retention


def test_failed_retention_health(environment):

    client, db_path = environment

    retention = default_retention_statistics()

    timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    retention.update({
        "cleanup_status": "error",
        "attempted_cleanups": 1,
        "failed_cleanups": 1,
        "consecutive_errors": 1,
        "last_attempt_at": timestamp,
        "last_failure_at": timestamp,
        "last_duration_seconds": 0.5,
        "last_error": (
            "Network retention failed. "
            "Check monitoring logs."
        ),
    })

    publish_status(
        db_path,
        statistics={
            "retention": retention,
        },
    )

    data = client.get(ENDPOINT).get_json()

    assert data["collector_status"] == "active"
    assert data["retention"] == retention


def test_stale_heartbeat(environment):

    client, db_path = environment

    status = publish_status(db_path)

    old_time = (
        datetime.now(timezone.utc)
        - timedelta(minutes=10)
    ).isoformat()

    status["started_at"] = old_time
    status["updated_at"] = old_time

    write_network_status(
        status,
        db_path=db_path,
    )

    data = client.get(ENDPOINT).get_json()

    assert data["is_stale"] is True
    assert data["heartbeat_age_seconds"] >= 590


def test_recent_heartbeat(environment):

    client, db_path = environment

    publish_status(db_path)

    data = client.get(ENDPOINT).get_json()

    assert data["is_stale"] is False
    assert data["heartbeat_age_seconds"] >= 0


@pytest.mark.parametrize(
    "content",
    [
        "{broken json",
        "null",
        "[]",
        "{}",
        '{"schema_version": 999}',
    ],
)
def test_corrupted_status_handled(environment, content):

    client, db_path = environment

    status_path = get_network_status_path(db_path)

    status_path.write_text(
        content,
        encoding="utf-8",
    )

    response = client.get(ENDPOINT)

    assert response.status_code == 200

    assert (
        response.get_json()["collector_status"]
        == "unknown"
    )


def test_database_path_isolation(tmp_path):

    first_db = tmp_path / "first.db"
    second_db = tmp_path / "second.db"

    publish_status(first_db)

    first_client = create_app(
        db_path=first_db
    ).test_client()

    second_client = create_app(
        db_path=second_db
    ).test_client()

    first = first_client.get(ENDPOINT).get_json()
    second = second_client.get(ENDPOINT).get_json()

    assert first["collector_status"] == "active"
    assert second["collector_status"] == "inactive"


def test_api_does_not_modify_status(environment):

    client, db_path = environment

    publish_status(db_path)

    status_path = get_network_status_path(db_path)

    original = status_path.read_bytes()

    for _ in range(5):
        assert client.get(ENDPOINT).status_code == 200

    assert status_path.read_bytes() == original


def test_post_method_rejected(environment):

    client, db_path = environment

    response = client.post(ENDPOINT)

    assert response.status_code == 405


def test_existing_authentication_endpoint(environment):

    client, db_path = environment

    response = client.get(
        "/api/monitoring-status"
    )

    assert response.status_code == 200
    assert response.is_json

    assert (
        response.headers["Cache-Control"]
        == "no-store"
    )


def test_legacy_status_without_retention(environment):

    import json

    client, db_path = environment

    status = publish_status(db_path)

    legacy_status = deepcopy(status)

    legacy_status.pop("retention")

    status_path = get_network_status_path(db_path)

    status_path.write_text(
        json.dumps(legacy_status),
        encoding="utf-8",
    )

    data = client.get(ENDPOINT).get_json()

    assert data["collector_status"] == "active"

    assert (
        data["retention"]
        == default_retention_statistics()
    )
