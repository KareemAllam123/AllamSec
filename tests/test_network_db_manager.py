"""Automated tests for AllamSec network database storage."""

import sqlite3

from datetime import datetime, timedelta, timezone

import pytest

from database.db_manager import initialize_database

from database.network_db_manager import (
    DEFAULT_RETENTION_DAYS,
    DEFAULT_MAX_OBSERVATIONS,
    DEFAULT_MAX_SNAPSHOTS,
    MAX_SNAPSHOT_ENDPOINTS,
    MAX_QUERY_LIMIT,
    normalize_timestamp,
    validate_integer,
    normalize_ip,
    normalize_text,
    normalize_network_record,
    create_observation_hash,
    initialize_network_database,
    save_network_snapshot,
    get_recent_network_snapshots,
    get_network_observations,
    get_network_database_summary,
    cleanup_network_history,
)


BASE_TIME = datetime(
    2026, 12, 1, 12, 0, 0,
    tzinfo=timezone.utc,
)


@pytest.fixture
def db_path(tmp_path):
    """Create an isolated temporary database path."""

    return tmp_path / "network_test.db"


def make_record(**overrides):
    """Create a valid synthetic network observation."""

    record = {
        "timestamp": BASE_TIME.isoformat(),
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
        "process_name": "example.exe",
        "process_executable": (
            r"C:\Users\TestUser\example.exe"
        ),
        "process_created_at": BASE_TIME.isoformat(),
        "process_resolution_status": "RESOLVED",
    }

    record.update(overrides)

    return record


def save_at(db_path, timestamp, records=None, key=None):
    """Save a snapshot at a controlled timestamp."""

    if records is None:
        records = [
            make_record(
                timestamp=timestamp.isoformat()
            )
        ]

    return save_network_snapshot(
        records,
        snapshot_key=key,
        collected_at=timestamp,
        db_path=db_path,
    )


# ============================================================
# DEFAULT CONFIGURATION
# ============================================================


def test_default_storage_limits():
    assert DEFAULT_RETENTION_DAYS == 30
    assert DEFAULT_MAX_OBSERVATIONS == 500000
    assert DEFAULT_MAX_SNAPSHOTS == 200000
    assert MAX_SNAPSHOT_ENDPOINTS == 50000
    assert MAX_QUERY_LIMIT == 1000


# ============================================================
# TIMESTAMP VALIDATION
# ============================================================


def test_normalize_utc_timestamp():
    assert normalize_timestamp(BASE_TIME) == (
        "2026-12-01T12:00:00.000000+00:00"
    )


def test_normalize_timestamp_with_offset():
    result = normalize_timestamp(
        "2026-12-01T07:00:00-05:00"
    )

    assert result == (
        "2026-12-01T12:00:00.000000+00:00"
    )


@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        "invalid",
        "2026-12-01T12:00:00",
        datetime(2026, 12, 1),
    ],
)
def test_invalid_timestamp(value):
    with pytest.raises(ValueError):
        normalize_timestamp(value)


# ============================================================
# INTEGER VALIDATION
# ============================================================


@pytest.mark.parametrize("value", [0, 5, 10])
def test_valid_integer(value):
    assert validate_integer(
        value, "Test", 0, 10
    ) == value


@pytest.mark.parametrize(
    "value",
    [
        True,
        False,
        -1,
        11,
        1.5,
        "5",
        None,
    ],
)
def test_invalid_integer(value):
    with pytest.raises(ValueError):
        validate_integer(
            value, "Test", 0, 10
        )


# ============================================================
# IP ADDRESS VALIDATION
# ============================================================


@pytest.mark.parametrize(
    "address,family,expected",
    [
        ("192.168.1.1", "IPv4", "192.168.1.1"),
        ("8.8.8.8", "IPv4", "8.8.8.8"),
        ("127.0.0.1", "IPv4", "127.0.0.1"),
        ("0.0.0.0", "IPv4", "0.0.0.0"),
        ("::1", "IPv6", "::1"),
        ("::", "IPv6", "::"),
        (
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "IPv6",
            "2001:db8::1",
        ),
        (None, "IPv4", None),
    ],
)
def test_valid_ip_addresses(
    address, family, expected
):
    assert normalize_ip(
        address, family
    ) == expected


@pytest.mark.parametrize(
    "address,family",
    [
        ("999.999.999.999", "IPv4"),
        ("invalid", "IPv4"),
        ("::1", "IPv4"),
        ("192.168.1.1", "IPv6"),
        (12345, "IPv4"),
    ],
)
def test_invalid_ip_addresses(address, family):
    with pytest.raises(ValueError):
        normalize_ip(address, family)


# ============================================================
# TEXT VALIDATION
# ============================================================


def test_optional_text():
    assert normalize_text(None, "Test") is None


def test_valid_text():
    assert normalize_text(
        "example.exe", "Process"
    ) == "example.exe"


def test_text_length_boundary():
    assert normalize_text(
        "a" * 256, "Test"
    ) == "a" * 256


@pytest.mark.parametrize(
    "value",
    [123, True, [], {}, "a" * 257],
)
def test_invalid_text(value):
    with pytest.raises(ValueError):
        normalize_text(value, "Test")


# ============================================================
# NETWORK RECORD VALIDATION
# ============================================================


def test_normalize_valid_record():
    result = normalize_network_record(
        make_record()
    )

    assert result["protocol"] == "TCP"
    assert result["address_family"] == "IPv4"
    assert result["local_ip"] == "192.168.1.10"
    assert result["remote_ip"] == "8.8.8.8"
    assert result["remote_port"] == 443
    assert result["pid"] == 1234
    assert result["process_name"] == "example.exe"

    assert result["observed_at"] == (
        normalize_timestamp(BASE_TIME)
    )


def test_normalize_ipv6_record():
    record = make_record(
        address_family="IPv6",
        local_ip="::1",
        remote_ip="2001:db8::1",
    )

    result = normalize_network_record(record)

    assert result["address_family"] == "IPv6"
    assert result["local_ip"] == "::1"
    assert result["remote_ip"] == "2001:db8::1"


def test_normalize_udp_endpoint():
    record = make_record(
        protocol="UDP",
        remote_ip=None,
        remote_port=None,
        remote_ip_type="NONE",
        status="NONE",
        endpoint_type="UDP_ENDPOINT",
    )

    result = normalize_network_record(record)

    assert result["protocol"] == "UDP"
    assert result["remote_ip"] is None
    assert result["remote_port"] is None


def test_normalize_unresolved_process():
    result = normalize_network_record(
        make_record(
            pid=0,
            process_name=None,
            process_created_at=None,
            process_resolution_status="UNAVAILABLE",
        )
    )

    assert result["pid"] == 0
    assert result["process_name"] is None
    assert result["process_created_at"] is None


def test_normalize_missing_optional_fields():
    record = make_record()

    for field in (
        "local_ip_type",
        "remote_ip_type",
        "status",
        "endpoint_type",
        "process_resolution_status",
    ):
        record.pop(field)

    result = normalize_network_record(record)

    assert result["local_ip_type"] == "UNKNOWN"
    assert result["remote_ip_type"] == "UNKNOWN"
    assert result["status"] == "NONE"
    assert result["endpoint_type"] == "UNKNOWN"

    assert (
        result["process_resolution_status"]
        == "UNKNOWN"
    )


def test_normalization_does_not_modify_input():
    record = make_record()
    original = record.copy()

    normalize_network_record(record)

    assert record == original


def test_executable_path_excluded():
    result = normalize_network_record(
        make_record()
    )

    assert "process_executable" not in result
    assert "event_origin" not in result


@pytest.mark.parametrize(
    "field,value",
    [
        ("protocol", "ICMP"),
        ("protocol", "tcp"),
        ("address_family", "IPv5"),
        ("local_ip", None),
        ("local_ip", "invalid"),
        ("local_ip", "::1"),
        ("local_port", -1),
        ("local_port", 65536),
        ("local_port", True),
        ("local_port", "443"),
        ("remote_ip", "invalid"),
        ("remote_ip", "::1"),
        ("remote_ip", None),
        ("remote_port", None),
        ("remote_port", -1),
        ("remote_port", 65536),
        ("remote_port", True),
        ("pid", -1),
        ("pid", True),
        ("pid", 4294967296),
        ("pid", "1234"),
        ("timestamp", None),
        ("timestamp", "invalid"),
        ("process_created_at", "invalid"),
        ("process_name", 123),
        ("process_name", "a" * 1025),
        ("status", "a" * 257),
        ("endpoint_type", 123),
    ],
)
def test_invalid_network_record(field, value):
    with pytest.raises(ValueError):
        normalize_network_record(
            make_record(**{field: value})
        )


@pytest.mark.parametrize(
    "record",
    [None, [], "invalid", 123],
)
def test_non_dictionary_record(record):
    with pytest.raises(ValueError):
        normalize_network_record(record)


# ============================================================
# OBSERVATION IDENTITY
# ============================================================


def test_observation_hash_is_deterministic():
    record = normalize_network_record(
        make_record()
    )

    first = create_observation_hash(record)
    second = create_observation_hash(record)

    assert first == second
    assert len(first) == 64
    assert int(first, 16) >= 0


def test_observation_hash_ignores_timestamp():
    first = normalize_network_record(
        make_record()
    )

    second = normalize_network_record(
        make_record(
            timestamp=(
                BASE_TIME + timedelta(seconds=10)
            ).isoformat()
        )
    )

    assert create_observation_hash(first) == (
        create_observation_hash(second)
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("local_port", 50001),
        ("remote_port", 8443),
        ("remote_ip", "1.1.1.1"),
        ("pid", 4321),
        ("status", "TIME_WAIT"),
        (
            "process_created_at",
            "2026-12-01T13:00:00+00:00",
        ),
    ],
)
def test_observation_hash_changes_with_identity(
    field, value
):
    first = normalize_network_record(
        make_record()
    )

    second = normalize_network_record(
        make_record(**{field: value})
    )

    assert create_observation_hash(first) != (
        create_observation_hash(second)
    )


# ============================================================
# DATABASE INITIALIZATION
# ============================================================


def test_initialize_network_database(db_path):
    initialize_network_database(db_path)

    assert db_path.exists()

    with sqlite3.connect(db_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                """
            )
        }

    assert "network_snapshots" in tables
    assert "network_observations" in tables


def test_initialize_database_twice(db_path):
    initialize_network_database(db_path)
    initialize_network_database(db_path)

    summary = get_network_database_summary(
        db_path
    )

    assert summary["total_snapshots"] == 0
    assert summary["total_observations"] == 0


def test_existing_security_tables_preserved(
    db_path
):
    initialize_database(db_path)
    initialize_network_database(db_path)

    with sqlite3.connect(db_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                """
            )
        }

    assert "security_events" in tables
    assert "security_alerts" in tables
    assert "network_snapshots" in tables
    assert "network_observations" in tables


def test_network_indexes_created(db_path):
    initialize_network_database(db_path)

    with sqlite3.connect(db_path) as connection:
        indexes = {
            row[0]
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'index'
                """
            )
        }

    expected = {
        "idx_network_snapshots_time",
        "idx_network_observations_time",
        "idx_network_observations_snapshot",
        "idx_network_observations_remote_ip",
        "idx_network_observations_process",
        "idx_network_observations_protocol",
        "idx_network_observations_pid",
    }

    assert expected.issubset(indexes)


# ============================================================
# SNAPSHOT STORAGE
# ============================================================


def test_save_single_snapshot(db_path):
    result = save_network_snapshot(
        [make_record()],
        db_path=db_path,
    )

    assert result["snapshot_id"] > 0
    assert result["snapshot_key"]
    assert result["saved_observations"] == 1
    assert result["duplicate_observations"] == 0
    assert result["duplicate_snapshot"] is False


def test_save_empty_snapshot(db_path):
    result = save_network_snapshot(
        [],
        db_path=db_path,
    )

    assert result["saved_observations"] == 0

    summary = get_network_database_summary(
        db_path
    )

    assert summary["total_snapshots"] == 1
    assert summary["total_observations"] == 0


def test_save_tuple_of_records(db_path):
    result = save_network_snapshot(
        (make_record(),),
        db_path=db_path,
    )

    assert result["saved_observations"] == 1


def test_snapshot_statistics(db_path):
    records = [
        make_record(),
        make_record(
            local_port=50001,
            remote_ip=None,
            remote_port=None,
            remote_ip_type="NONE",
            status="LISTEN",
            endpoint_type="LISTENER",
        ),
        make_record(
            protocol="UDP",
            local_port=5353,
            remote_ip=None,
            remote_port=None,
            remote_ip_type="NONE",
            status="NONE",
            endpoint_type="UDP_ENDPOINT",
            pid=4321,
        ),
    ]

    save_network_snapshot(
        records,
        invalid_records=2,
        db_path=db_path,
    )

    snapshot = get_recent_network_snapshots(
        db_path=db_path
    )[0]

    assert snapshot["total_endpoints"] == 3
    assert snapshot["invalid_records"] == 2
    assert snapshot["tcp_endpoints"] == 2
    assert snapshot["udp_endpoints"] == 1
    assert snapshot["established_connections"] == 1
    assert snapshot["listening_endpoints"] == 1
    assert snapshot["public_remote_endpoints"] == 1
    assert snapshot["unique_processes"] == 2


def test_snapshot_uses_earliest_timestamp(db_path):
    later = BASE_TIME + timedelta(seconds=30)

    save_network_snapshot(
        [
            make_record(
                timestamp=later.isoformat(),
                local_port=50001,
            ),
            make_record(),
        ],
        db_path=db_path,
    )

    snapshot = get_recent_network_snapshots(
        db_path=db_path
    )[0]

    assert snapshot["collected_at"] == (
        normalize_timestamp(BASE_TIME)
    )


def test_generated_snapshot_keys_are_unique(
    db_path
):
    first = save_network_snapshot(
        [make_record()],
        db_path=db_path,
    )

    second = save_network_snapshot(
        [make_record()],
        db_path=db_path,
    )

    assert first["snapshot_key"] != (
        second["snapshot_key"]
    )


# ============================================================
# DUPLICATE PREVENTION
# ============================================================


def test_duplicate_observations_in_snapshot(
    db_path
):
    result = save_network_snapshot(
        [
            make_record(),
            make_record(),
            make_record(),
        ],
        db_path=db_path,
    )

    assert result["saved_observations"] == 1
    assert result["duplicate_observations"] == 2


def test_duplicate_snapshot_key(db_path):
    first = save_network_snapshot(
        [make_record()],
        snapshot_key="snapshot-one",
        db_path=db_path,
    )

    second = save_network_snapshot(
        [make_record()],
        snapshot_key="snapshot-one",
        db_path=db_path,
    )

    assert second["duplicate_snapshot"] is True
    assert second["saved_observations"] == 0

    assert second["snapshot_id"] == (
        first["snapshot_id"]
    )

    summary = get_network_database_summary(
        db_path
    )

    assert summary["total_snapshots"] == 1
    assert summary["total_observations"] == 1


def test_same_endpoint_in_different_snapshots(
    db_path
):
    save_network_snapshot(
        [make_record()],
        snapshot_key="first",
        db_path=db_path,
    )

    save_network_snapshot(
        [make_record()],
        snapshot_key="second",
        db_path=db_path,
    )

    summary = get_network_database_summary(
        db_path
    )

    assert summary["total_snapshots"] == 2
    assert summary["total_observations"] == 2


def test_different_process_creation_times(
    db_path
):
    result = save_network_snapshot(
        [
            make_record(),
            make_record(
                process_created_at=(
                    BASE_TIME + timedelta(hours=1)
                ).isoformat()
            ),
        ],
        db_path=db_path,
    )

    assert result["saved_observations"] == 2


# ============================================================
# INVALID SNAPSHOT INPUT
# ============================================================


@pytest.mark.parametrize(
    "records",
    [None, {}, "invalid", 123],
)
def test_invalid_snapshot_records(
    db_path, records
):
    with pytest.raises(ValueError):
        save_network_snapshot(
            records,
            db_path=db_path,
        )


@pytest.mark.parametrize(
    "value",
    [-1, True, "1", 2147483648],
)
def test_invalid_record_count(db_path, value):
    with pytest.raises(ValueError):
        save_network_snapshot(
            [],
            invalid_records=value,
            db_path=db_path,
        )


@pytest.mark.parametrize(
    "key",
    ["", "   ", "a" * 129, 123],
)
def test_invalid_snapshot_key(db_path, key):
    with pytest.raises(ValueError):
        save_network_snapshot(
            [],
            snapshot_key=key,
            db_path=db_path,
        )


def test_snapshot_endpoint_limit(db_path):
    records = [make_record()] * (
        MAX_SNAPSHOT_ENDPOINTS + 1
    )

    with pytest.raises(ValueError):
        save_network_snapshot(
            records,
            db_path=db_path,
        )


def test_invalid_snapshot_timestamp(db_path):
    with pytest.raises(ValueError):
        save_network_snapshot(
            [],
            collected_at="invalid",
            db_path=db_path,
        )


# ============================================================
# DATABASE RETRIEVAL
# ============================================================


def test_empty_database_summary(db_path):
    summary = get_network_database_summary(
        db_path
    )

    assert summary == {
        "total_snapshots": 0,
        "total_observations": 0,
        "unique_remote_ips": 0,
        "unique_applications": 0,
        "latest_snapshot": None,
    }


def test_database_summary(db_path):
    save_network_snapshot(
        [
            make_record(),
            make_record(
                local_port=50001,
                remote_ip="1.1.1.1",
            ),
            make_record(
                local_port=50002,
                process_name="browser.exe",
                pid=4321,
            ),
        ],
        db_path=db_path,
    )

    summary = get_network_database_summary(
        db_path
    )

    assert summary["total_snapshots"] == 1
    assert summary["total_observations"] == 3
    assert summary["unique_remote_ips"] == 2
    assert summary["unique_applications"] == 2
    assert summary["latest_snapshot"] is not None


def test_recent_snapshot_order(db_path):
    save_at(
        db_path,
        BASE_TIME,
        key="older",
    )

    save_at(
        db_path,
        BASE_TIME + timedelta(minutes=1),
        key="newer",
    )

    snapshots = get_recent_network_snapshots(
        db_path=db_path
    )

    assert snapshots[0]["snapshot_key"] == "newer"
    assert snapshots[1]["snapshot_key"] == "older"


def test_recent_snapshot_limit(db_path):
    for index in range(3):
        save_at(
            db_path,
            BASE_TIME + timedelta(minutes=index),
        )

    snapshots = get_recent_network_snapshots(
        limit=2,
        db_path=db_path,
    )

    assert len(snapshots) == 2


def test_observation_order(db_path):
    save_network_snapshot(
        [
            make_record(),
            make_record(
                local_port=50001,
                timestamp=(
                    BASE_TIME + timedelta(seconds=1)
                ).isoformat(),
            ),
        ],
        db_path=db_path,
    )

    records = get_network_observations(
        db_path=db_path
    )

    assert records[0]["local_port"] == 50001
    assert records[1]["local_port"] == 50000


def test_observation_pagination(db_path):
    save_network_snapshot(
        [
            make_record(local_port=50000 + index)
            for index in range(5)
        ],
        db_path=db_path,
    )

    first = get_network_observations(
        limit=2,
        offset=0,
        db_path=db_path,
    )

    second = get_network_observations(
        limit=2,
        offset=2,
        db_path=db_path,
    )

    assert len(first) == 2
    assert len(second) == 2

    assert {
        record["id"] for record in first
    }.isdisjoint({
        record["id"] for record in second
    })


def test_filter_by_protocol(db_path):
    save_network_snapshot(
        [
            make_record(),
            make_record(
                protocol="UDP",
                remote_ip=None,
                remote_port=None,
                status="NONE",
            ),
        ],
        db_path=db_path,
    )

    records = get_network_observations(
        protocol="UDP",
        db_path=db_path,
    )

    assert len(records) == 1
    assert records[0]["protocol"] == "UDP"


def test_filter_by_process_name(db_path):
    save_network_snapshot(
        [
            make_record(),
            make_record(
                local_port=50001,
                process_name="browser.exe",
            ),
        ],
        db_path=db_path,
    )

    records = get_network_observations(
        process_name="browser.exe",
        db_path=db_path,
    )

    assert len(records) == 1
    assert records[0]["process_name"] == (
        "browser.exe"
    )


def test_filter_by_remote_ip(db_path):
    save_network_snapshot(
        [
            make_record(),
            make_record(
                remote_ip="1.1.1.1",
            ),
        ],
        db_path=db_path,
    )

    records = get_network_observations(
        remote_ip="1.1.1.1",
        db_path=db_path,
    )

    assert len(records) == 1
    assert records[0]["remote_ip"] == "1.1.1.1"


def test_filter_by_snapshot_id(db_path):
    first = save_network_snapshot(
        [make_record()],
        db_path=db_path,
    )

    save_network_snapshot(
        [make_record()],
        db_path=db_path,
    )

    records = get_network_observations(
        snapshot_id=first["snapshot_id"],
        db_path=db_path,
    )

    assert len(records) == 1
    assert records[0]["snapshot_id"] == (
        first["snapshot_id"]
    )


def test_combined_observation_filters(db_path):
    save_network_snapshot(
        [
            make_record(),
            make_record(
                remote_ip="1.1.1.1",
            ),
            make_record(
                pid=4321,
                process_name="browser.exe",
            ),
        ],
        db_path=db_path,
    )

    records = get_network_observations(
        protocol="TCP",
        process_name="example.exe",
        remote_ip="8.8.8.8",
        db_path=db_path,
    )

    assert len(records) == 1


def test_filter_without_matches(db_path):
    save_network_snapshot(
        [make_record()],
        db_path=db_path,
    )

    assert get_network_observations(
        process_name="missing.exe",
        db_path=db_path,
    ) == []


@pytest.mark.parametrize(
    "limit",
    [0, -1, 1001, True, "10"],
)
def test_invalid_query_limits(db_path, limit):
    with pytest.raises(ValueError):
        get_recent_network_snapshots(
            limit=limit,
            db_path=db_path,
        )

    with pytest.raises(ValueError):
        get_network_observations(
            limit=limit,
            db_path=db_path,
        )


@pytest.mark.parametrize(
    "filters",
    [
        {"offset": -1},
        {"offset": True},
        {"protocol": "ICMP"},
        {"process_name": 123},
        {"remote_ip": "invalid"},
        {"remote_ip": 123},
        {"snapshot_id": 0},
        {"snapshot_id": True},
    ],
)
def test_invalid_query_filters(
    db_path, filters
):
    with pytest.raises(ValueError):
        get_network_observations(
            db_path=db_path,
            **filters,
        )


# ============================================================
# TRANSACTION SAFETY
# ============================================================


def test_invalid_record_prevents_partial_snapshot(
    db_path
):
    initialize_network_database(db_path)

    with pytest.raises(ValueError):
        save_network_snapshot(
            [
                make_record(),
                make_record(local_port=-1),
            ],
            db_path=db_path,
        )

    summary = get_network_database_summary(
        db_path
    )

    assert summary["total_snapshots"] == 0
    assert summary["total_observations"] == 0


def test_database_transaction_rollback(db_path):
    initialize_network_database(db_path)

    # Force an insertion failure after the snapshot
    # and first observation have been inserted.

    with sqlite3.connect(db_path) as connection:
        connection.executescript(
            """
            CREATE TRIGGER reject_test_observation
            BEFORE INSERT ON network_observations
            WHEN NEW.local_port = 50001
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Simulated insertion failure'
                );
            END;
            """
        )

    with pytest.raises(sqlite3.IntegrityError):
        save_network_snapshot(
            [
                make_record(local_port=50000),
                make_record(local_port=50001),
            ],
            db_path=db_path,
        )

    summary = get_network_database_summary(
        db_path
    )

    assert summary["total_snapshots"] == 0
    assert summary["total_observations"] == 0


def test_failed_snapshot_preserves_existing_data(
    db_path
):
    save_network_snapshot(
        [make_record()],
        db_path=db_path,
    )

    with pytest.raises(ValueError):
        save_network_snapshot(
            [make_record(local_port=-1)],
            db_path=db_path,
        )

    summary = get_network_database_summary(
        db_path
    )

    assert summary["total_snapshots"] == 1
    assert summary["total_observations"] == 1


# ============================================================
# PRIVACY AND QUERY SECURITY
# ============================================================


def test_executable_path_not_persisted(db_path):
    save_network_snapshot(
        [make_record()],
        db_path=db_path,
    )

    observations = get_network_observations(
        db_path=db_path
    )

    assert "process_executable" not in (
        observations[0]
    )

    with sqlite3.connect(db_path) as connection:
        columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(network_observations)"
            )
        }

    assert "process_executable" not in columns

    assert b"TestUser" not in db_path.read_bytes()


def test_sql_injection_filter_is_safe(db_path):
    save_network_snapshot(
        [make_record()],
        db_path=db_path,
    )

    records = get_network_observations(
        process_name="' OR 1=1 --",
        db_path=db_path,
    )

    assert records == []

    summary = get_network_database_summary(
        db_path
    )

    assert summary["total_observations"] == 1


def test_sql_like_process_name_stored_as_text(
    db_path
):
    name = "example'; DROP TABLE network_snapshots;--"

    save_network_snapshot(
        [make_record(process_name=name)],
        db_path=db_path,
    )

    records = get_network_observations(
        process_name=name,
        db_path=db_path,
    )

    assert len(records) == 1
    assert records[0]["process_name"] == name


# ============================================================
# RETENTION AND STORAGE LIMITS
# ============================================================


def test_cleanup_empty_database(db_path):
    result = cleanup_network_history(
        db_path=db_path,
        now=BASE_TIME,
    )

    assert result["deleted_snapshots"] == 0
    assert result["deleted_observations"] == 0
    assert result["remaining_snapshots"] == 0
    assert result["remaining_observations"] == 0


def test_cleanup_expired_snapshots(db_path):
    save_at(
        db_path,
        BASE_TIME - timedelta(days=31),
        key="expired",
    )

    save_at(
        db_path,
        BASE_TIME - timedelta(days=10),
        key="recent",
    )

    result = cleanup_network_history(
        retention_days=30,
        db_path=db_path,
        now=BASE_TIME,
    )

    assert result["deleted_snapshots"] == 1
    assert result["deleted_observations"] == 1
    assert result["remaining_snapshots"] == 1
    assert result["remaining_observations"] == 1

    snapshots = get_recent_network_snapshots(
        db_path=db_path
    )

    assert snapshots[0]["snapshot_key"] == "recent"


def test_retention_cutoff_boundary(db_path):
    cutoff = BASE_TIME - timedelta(days=30)

    save_at(
        db_path,
        cutoff,
        key="boundary",
    )

    save_at(
        db_path,
        cutoff - timedelta(microseconds=1),
        key="expired",
    )

    result = cleanup_network_history(
        retention_days=30,
        db_path=db_path,
        now=BASE_TIME,
    )

    assert result["deleted_snapshots"] == 1

    snapshots = get_recent_network_snapshots(
        db_path=db_path
    )

    assert snapshots[0]["snapshot_key"] == (
        "boundary"
    )


def test_maximum_snapshot_limit(db_path):
    for index in range(5):
        save_at(
            db_path,
            BASE_TIME - timedelta(minutes=index),
            key=f"snapshot-{index}",
        )

    result = cleanup_network_history(
        max_snapshots=2,
        db_path=db_path,
        now=BASE_TIME,
    )

    assert result["deleted_snapshots"] == 3
    assert result["remaining_snapshots"] == 2
    assert result["remaining_observations"] == 2

    snapshots = get_recent_network_snapshots(
        db_path=db_path
    )

    assert [
        snapshot["snapshot_key"]
        for snapshot in snapshots
    ] == [
        "snapshot-0",
        "snapshot-1",
    ]


def test_maximum_observation_limit(db_path):
    for index in range(3):
        timestamp = BASE_TIME - timedelta(
            minutes=index
        )

        save_at(
            db_path,
            timestamp,
            records=[
                make_record(
                    timestamp=timestamp.isoformat(),
                    local_port=50000,
                ),
                make_record(
                    timestamp=timestamp.isoformat(),
                    local_port=50001,
                ),
            ],
            key=f"snapshot-{index}",
        )

    result = cleanup_network_history(
        max_observations=4,
        db_path=db_path,
        now=BASE_TIME,
    )

    assert result["remaining_observations"] == 4
    assert result["remaining_snapshots"] == 2
    assert result["deleted_snapshots"] == 1
    assert result["deleted_observations"] == 2


def test_retention_preserves_complete_snapshots(
    db_path
):
    for index in range(2):
        timestamp = BASE_TIME - timedelta(
            minutes=index
        )

        save_at(
            db_path,
            timestamp,
            records=[
                make_record(
                    timestamp=timestamp.isoformat(),
                    local_port=50000 + port,
                )
                for port in range(3)
            ],
        )

    result = cleanup_network_history(
        max_observations=4,
        db_path=db_path,
        now=BASE_TIME,
    )

    # Keep the newest complete snapshot instead
    # of retaining a partial older snapshot.

    assert result["remaining_snapshots"] == 1
    assert result["remaining_observations"] == 3


def test_snapshot_larger_than_retention_limit(
    db_path
):
    save_at(
        db_path,
        BASE_TIME,
        records=[
            make_record(local_port=50000),
            make_record(local_port=50001),
        ],
    )

    result = cleanup_network_history(
        max_observations=1,
        db_path=db_path,
        now=BASE_TIME,
    )

    assert result["remaining_snapshots"] == 0
    assert result["remaining_observations"] == 0


def test_cleanup_is_repeatable(db_path):
    save_at(
        db_path,
        BASE_TIME - timedelta(days=31),
    )

    first = cleanup_network_history(
        db_path=db_path,
        now=BASE_TIME,
    )

    second = cleanup_network_history(
        db_path=db_path,
        now=BASE_TIME,
    )

    assert first["deleted_snapshots"] == 1
    assert second["deleted_snapshots"] == 0
    assert second["deleted_observations"] == 0


@pytest.mark.parametrize(
    "options",
    [
        {"retention_days": 0},
        {"retention_days": 3651},
        {"retention_days": True},
        {"max_observations": 0},
        {"max_observations": 10000001},
        {"max_observations": True},
        {"max_snapshots": 0},
        {"max_snapshots": 10000001},
        {"max_snapshots": True},
        {"now": "invalid"},
    ],
)
def test_invalid_retention_configuration(
    db_path, options
):
    with pytest.raises(ValueError):
        cleanup_network_history(
            db_path=db_path,
            **options,
        )


# ============================================================
# DATABASE INTEGRITY
# ============================================================


def test_foreign_key_cascade(db_path):
    save_at(
        db_path,
        BASE_TIME - timedelta(days=31),
    )

    cleanup_network_history(
        db_path=db_path,
        now=BASE_TIME,
    )

    with sqlite3.connect(db_path) as connection:
        violations = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        observations = connection.execute(
            "SELECT COUNT(*) FROM network_observations"
        ).fetchone()[0]

    assert violations == []
    assert observations == 0


def test_database_integrity_check(db_path):
    save_network_snapshot(
        [make_record()],
        db_path=db_path,
    )

    with sqlite3.connect(db_path) as connection:
        result = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

    assert result == "ok"


def test_database_isolation(tmp_path):
    first_db = tmp_path / "first.db"
    second_db = tmp_path / "second.db"

    save_network_snapshot(
        [make_record()],
        db_path=first_db,
    )

    first = get_network_database_summary(
        first_db
    )

    second = get_network_database_summary(
        second_db
    )

    assert first["total_observations"] == 1
    assert second["total_observations"] == 0


def test_cleanup_preserves_security_tables(db_path):
    initialize_database(db_path)

    save_at(
        db_path,
        BASE_TIME - timedelta(days=31),
    )

    cleanup_network_history(
        db_path=db_path,
        now=BASE_TIME,
    )

    with sqlite3.connect(db_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                """
            )
        }

    assert "security_events" in tables
    assert "security_alerts" in tables