"""Automated tests for AllamSec connection lifecycle tracking."""

from datetime import datetime, timedelta, timezone
from copy import deepcopy

import pytest

from app.connection_tracker import (
    ACTIVE,
    MISSING,
    CLOSED,
    ConnectionTracker,
    create_connection_identity,
    create_lifecycle,
    update_lifecycle,
    mark_lifecycle_missing,
    calculate_observed_duration,
)

from database.network_db_manager import (
    normalize_network_record,
)


BASE_TIME = datetime(
    2026, 1, 1, 12, 0, 0,
    tzinfo=timezone.utc,
)


def snapshot_time(seconds=0):
    """Return a deterministic snapshot timestamp."""

    return BASE_TIME + timedelta(seconds=seconds)


def make_record(seconds=0, **overrides):
    """Create a synthetic network observation."""

    record = {
        "timestamp": snapshot_time(seconds).isoformat(),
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
        "process_created_at": (
            BASE_TIME - timedelta(hours=1)
        ).isoformat(),
        "process_resolution_status": "RESOLVED",
    }

    record.update(overrides)

    return record


def normalized_record(**overrides):
    """Create a normalized network observation."""

    return normalize_network_record(
        make_record(**overrides)
    )


def collect(tracker, records, seconds=0, complete=True):
    """Process a deterministic snapshot."""

    return tracker.process_snapshot(
        records,
        collected_at=snapshot_time(seconds),
        complete=complete,
    )


def first_lifecycle(tracker):
    """Retrieve the first open lifecycle."""

    return tracker.get_active_lifecycles()[0]


# ------------------------------------------------------------
# Tracker initialization
# ------------------------------------------------------------


def test_default_tracker_configuration():

    tracker = ConnectionTracker()

    assert tracker.missing_tolerance == 2
    assert tracker.max_monitoring_gap == 180
    assert tracker.last_snapshot_at is None
    assert tracker.get_active_lifecycles() == []


def test_custom_tracker_configuration():

    tracker = ConnectionTracker(
        missing_tolerance=5,
        max_monitoring_gap=300,
    )

    assert tracker.missing_tolerance == 5
    assert tracker.max_monitoring_gap == 300


@pytest.mark.parametrize(
    "value",
    [0, -1, 101, True, False, None, "2", 2.5],
)
def test_invalid_missing_tolerance(value):

    with pytest.raises(ValueError):
        ConnectionTracker(
            missing_tolerance=value,
        )


@pytest.mark.parametrize(
    "value",
    [0, -1, 86401, True, False, None, "180", 1.5],
)
def test_invalid_monitoring_gap(value):

    with pytest.raises(ValueError):
        ConnectionTracker(
            max_monitoring_gap=value,
        )


# ------------------------------------------------------------
# Connection identity
# ------------------------------------------------------------


def test_identity_is_deterministic():

    record = normalized_record()

    first = create_connection_identity(record)
    second = create_connection_identity(record)

    assert first == second
    assert len(first) == 64


def test_identity_ignores_observation_timestamp():

    first = normalized_record(seconds=0)
    second = normalized_record(seconds=30)

    assert (
        create_connection_identity(first)
        == create_connection_identity(second)
    )


@pytest.mark.parametrize(
    "status",
    [
        "SYN_SENT",
        "SYN_RECV",
        "FIN_WAIT1",
        "FIN_WAIT2",
        "CLOSE_WAIT",
        "TIME_WAIT",
        "CLOSED",
    ],
)
def test_identity_ignores_tcp_status(status):

    first = normalized_record()
    second = normalized_record(status=status)

    assert (
        create_connection_identity(first)
        == create_connection_identity(second)
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"local_ip": "192.168.1.20"},
        {"local_port": 50001},
        {"remote_ip": "1.1.1.1"},
        {"remote_port": 80},
        {"pid": 9999},
        {"pid": None},
        {"process_created_at": None},
        {
            "process_created_at":
                "2025-12-31T10:00:00+00:00"
        },
        {"protocol": "UDP"},
        {
            "address_family": "IPv6",
            "local_ip": "::1",
            "remote_ip": "2001:4860:4860::8888",
        },
    ],
)
def test_identity_changes_with_endpoint_information(
    overrides,
):

    first = normalized_record()
    second = normalized_record(**overrides)

    assert (
        create_connection_identity(first)
        != create_connection_identity(second)
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"process_name": "renamed.exe"},
        {"process_name": None},
        {"process_resolution_status": "PARTIAL"},
        {"local_ip_type": "UNKNOWN"},
        {"remote_ip_type": "UNKNOWN"},
        {"endpoint_type": "TCP_ENDPOINT"},
    ],
)
def test_identity_ignores_nonidentity_metadata(
    overrides,
):

    first = normalized_record()
    second = normalized_record(**overrides)

    assert (
        create_connection_identity(first)
        == create_connection_identity(second)
    )


def test_identity_normalizes_ipv6_addresses():

    first = normalized_record(
        address_family="IPv6",
        local_ip="0:0:0:0:0:0:0:1",
        remote_ip="2001:4860:4860:0:0:0:0:8888",
    )

    second = normalized_record(
        address_family="IPv6",
        local_ip="::1",
        remote_ip="2001:4860:4860::8888",
    )

    assert (
        create_connection_identity(first)
        == create_connection_identity(second)
    )


# ------------------------------------------------------------
# Duration calculations
# ------------------------------------------------------------


@pytest.mark.parametrize(
    "seconds",
    [0, 1, 5, 60, 180, 3600, 86400],
)
def test_observed_duration(seconds):

    assert calculate_observed_duration(
        snapshot_time(),
        snapshot_time(seconds),
    ) == seconds


def test_fractional_duration():

    assert calculate_observed_duration(
        snapshot_time(),
        snapshot_time(5.123456),
    ) == pytest.approx(5.123456)


def test_duration_normalizes_timezone_offsets():

    assert calculate_observed_duration(
        "2026-01-01T12:00:00+00:00",
        "2026-01-01T07:00:05-05:00",
    ) == 5.0


def test_negative_duration_rejected():

    with pytest.raises(ValueError):
        calculate_observed_duration(
            snapshot_time(10),
            snapshot_time(5),
        )


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "invalid",
        "2026-01-01T12:00:00",
        datetime(2026, 1, 1),
    ],
)
def test_invalid_duration_timestamp(value):

    with pytest.raises(ValueError):
        calculate_observed_duration(
            value,
            snapshot_time(),
        )


# ------------------------------------------------------------
# Individual lifecycle operations
# ------------------------------------------------------------


def test_create_lifecycle():

    record = normalized_record()

    lifecycle = create_lifecycle(
        record,
        snapshot_time().isoformat(),
    )

    assert len(lifecycle["lifecycle_id"]) == 32

    assert lifecycle["lifecycle_status"] == ACTIVE

    assert lifecycle["initial_status"] == "ESTABLISHED"
    assert lifecycle["current_status"] == "ESTABLISHED"

    assert lifecycle["observation_count"] == 1
    assert lifecycle["status_change_count"] == 0
    assert lifecycle["consecutive_missing"] == 0

    assert lifecycle["missing_since"] is None
    assert lifecycle["closed_at"] is None

    assert lifecycle["observed_duration_seconds"] == 0


def test_lifecycle_ids_are_unique():

    record = normalized_record()

    first = create_lifecycle(
        record,
        snapshot_time().isoformat(),
    )

    second = create_lifecycle(
        record,
        snapshot_time().isoformat(),
    )

    assert first["lifecycle_id"] != second["lifecycle_id"]

    assert (
        first["connection_identity"]
        == second["connection_identity"]
    )


def test_update_lifecycle_preserves_original():

    record = normalized_record()

    original = create_lifecycle(
        record,
        snapshot_time().isoformat(),
    )

    before = deepcopy(original)

    updated = update_lifecycle(
        original,
        normalized_record(status="TIME_WAIT"),
        snapshot_time(5).isoformat(),
    )

    assert original == before

    assert updated["current_status"] == "TIME_WAIT"
    assert updated["initial_status"] == "ESTABLISHED"
    assert updated["observation_count"] == 2
    assert updated["status_change_count"] == 1


def test_update_rejects_older_timestamp():

    record = normalized_record()

    lifecycle = create_lifecycle(
        record,
        snapshot_time(10).isoformat(),
    )

    with pytest.raises(ValueError):
        update_lifecycle(
            lifecycle,
            record,
            snapshot_time(5).isoformat(),
        )


def test_mark_missing_preserves_original():

    lifecycle = create_lifecycle(
        normalized_record(),
        snapshot_time().isoformat(),
    )

    before = deepcopy(lifecycle)

    missing = mark_lifecycle_missing(
        lifecycle,
        snapshot_time(5).isoformat(),
        2,
    )

    assert lifecycle == before
    assert missing["lifecycle_status"] == MISSING
    assert missing["consecutive_missing"] == 1


# ------------------------------------------------------------
# Snapshot processing
# ------------------------------------------------------------


def test_first_snapshot_creates_lifecycle():

    tracker = ConnectionTracker()

    result = collect(
        tracker,
        [make_record()],
    )

    assert result["new_connections"] == 1
    assert result["updated_connections"] == 0
    assert result["active_connections"] == 1
    assert result["closed_connections"] == 0

    assert len(result["new_lifecycles"]) == 1


def test_empty_initial_snapshot():

    tracker = ConnectionTracker()

    result = collect(tracker, [])

    assert result["new_connections"] == 0
    assert result["active_connections"] == 0
    assert result["closed_connections"] == 0

    assert tracker.last_snapshot_at is not None


def test_repeated_observation_updates_lifecycle():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    original = first_lifecycle(tracker)

    result = collect(
        tracker,
        [make_record(seconds=5)],
        seconds=5,
    )

    updated = first_lifecycle(tracker)

    assert result["new_connections"] == 0
    assert result["updated_connections"] == 1

    assert (
        updated["lifecycle_id"]
        == original["lifecycle_id"]
    )

    assert updated["observation_count"] == 2
    assert updated["observed_duration_seconds"] == 5


def test_duplicate_observations_are_removed():

    tracker = ConnectionTracker()

    record = make_record()

    result = collect(
        tracker,
        [record, record.copy(), record.copy()],
    )

    assert result["total_observations"] == 3
    assert result["unique_observations"] == 1
    assert result["duplicate_observations"] == 2

    assert result["new_connections"] == 1

    assert first_lifecycle(tracker)[
        "observation_count"
    ] == 1


def test_distinct_endpoints_are_not_deduplicated():

    tracker = ConnectionTracker()

    result = collect(
        tracker,
        [
            make_record(local_port=50000),
            make_record(local_port=50001),
            make_record(local_port=50002),
        ],
    )

    assert result["unique_observations"] == 3
    assert result["duplicate_observations"] == 0
    assert result["new_connections"] == 3


def test_tuple_snapshot_supported():

    tracker = ConnectionTracker()

    result = collect(
        tracker,
        (make_record(),),
    )

    assert result["new_connections"] == 1


def test_input_records_are_not_modified():

    tracker = ConnectionTracker()

    records = [make_record()]
    original = deepcopy(records)

    collect(tracker, records)

    assert records == original


def test_executable_path_is_not_retained():

    tracker = ConnectionTracker()

    record = make_record(
        process_executable=(
            r"C:\Users\TestUser\Private\example.exe"
        ),
    )

    collect(tracker, [record])

    lifecycle = first_lifecycle(tracker)

    assert "process_executable" not in lifecycle
    assert "TestUser" not in str(lifecycle)


# ------------------------------------------------------------
# TCP status transitions
# ------------------------------------------------------------


def test_tcp_status_change_preserves_identity():

    tracker = ConnectionTracker()

    collect(
        tracker,
        [make_record(status="SYN_SENT")],
    )

    original = first_lifecycle(tracker)

    result = collect(
        tracker,
        [make_record(status="ESTABLISHED")],
        seconds=5,
    )

    updated = first_lifecycle(tracker)

    assert result["new_connections"] == 0

    assert (
        updated["lifecycle_id"]
        == original["lifecycle_id"]
    )

    assert updated["initial_status"] == "SYN_SENT"
    assert updated["current_status"] == "ESTABLISHED"
    assert updated["status_change_count"] == 1


def test_multiple_status_transitions():

    tracker = ConnectionTracker()

    statuses = [
        "SYN_SENT",
        "ESTABLISHED",
        "ESTABLISHED",
        "FIN_WAIT1",
        "TIME_WAIT",
    ]

    for index, status in enumerate(statuses):

        collect(
            tracker,
            [make_record(status=status)],
            seconds=index * 5,
        )

    lifecycle = first_lifecycle(tracker)

    assert lifecycle["observation_count"] == 5
    assert lifecycle["status_change_count"] == 3
    assert lifecycle["current_status"] == "TIME_WAIT"
    assert lifecycle["observed_duration_seconds"] == 20


def test_unchanged_status_does_not_increment_counter():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    collect(
        tracker,
        [make_record()],
        seconds=5,
    )

    assert first_lifecycle(tracker)[
        "status_change_count"
    ] == 0


# ------------------------------------------------------------
# Missing endpoints and reconnections
# ------------------------------------------------------------


def test_first_absence_marks_missing():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    result = collect(
        tracker,
        [],
        seconds=5,
    )

    lifecycle = first_lifecycle(tracker)

    assert result["missing_connections"] == 1
    assert result["closed_connections"] == 0

    assert lifecycle["lifecycle_status"] == MISSING
    assert lifecycle["consecutive_missing"] == 1
    assert lifecycle["closed_at"] is None


def test_second_absence_closes_lifecycle():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])
    collect(tracker, [], seconds=5)

    result = collect(
        tracker,
        [],
        seconds=10,
    )

    assert result["closed_connections"] == 1

    closed = result["closed_lifecycles"][0]

    assert closed["lifecycle_status"] == CLOSED
    assert closed["consecutive_missing"] == 2

    assert closed["closed_at"] is not None
    assert tracker.get_active_lifecycles() == []


def test_closed_lifecycle_not_closed_again():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])
    collect(tracker, [], seconds=5)
    collect(tracker, [], seconds=10)

    result = collect(
        tracker,
        [],
        seconds=15,
    )

    assert result["closed_connections"] == 0


def test_missing_endpoint_can_recover():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    original = first_lifecycle(tracker)

    collect(tracker, [], seconds=5)

    result = collect(
        tracker,
        [make_record()],
        seconds=10,
    )

    recovered = first_lifecycle(tracker)

    assert result["recovered_connections"] == 1
    assert result["updated_connections"] == 1
    assert result["new_connections"] == 0

    assert (
        recovered["lifecycle_id"]
        == original["lifecycle_id"]
    )

    assert recovered["lifecycle_status"] == ACTIVE
    assert recovered["missing_since"] is None
    assert recovered["consecutive_missing"] == 0


def test_reconnection_creates_new_lifecycle():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    original = first_lifecycle(tracker)

    collect(tracker, [], seconds=5)
    collect(tracker, [], seconds=10)

    result = collect(
        tracker,
        [make_record()],
        seconds=15,
    )

    reopened = first_lifecycle(tracker)

    assert result["new_connections"] == 1

    assert (
        reopened["lifecycle_id"]
        != original["lifecycle_id"]
    )

    assert (
        reopened["connection_identity"]
        == original["connection_identity"]
    )

    assert reopened["observation_count"] == 1
    assert reopened["observed_duration_seconds"] == 0


@pytest.mark.parametrize("tolerance", [1, 2, 3, 5])
def test_configurable_missing_tolerance(tolerance):

    tracker = ConnectionTracker(
        missing_tolerance=tolerance,
    )

    collect(tracker, [make_record()])

    for index in range(1, tolerance + 1):

        result = collect(
            tracker,
            [],
            seconds=index * 5,
        )

        if index < tolerance:

            assert result["closed_connections"] == 0
            assert result["missing_connections"] == 1

        else:

            assert result["closed_connections"] == 1


def test_missing_duration_does_not_increase():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    collect(
        tracker,
        [make_record()],
        seconds=5,
    )

    collect(tracker, [], seconds=10)

    missing = first_lifecycle(tracker)

    assert missing["observed_duration_seconds"] == 5

    result = collect(
        tracker,
        [],
        seconds=15,
    )

    closed = result["closed_lifecycles"][0]

    assert closed["observed_duration_seconds"] == 5


# ------------------------------------------------------------
# Incomplete snapshots
# ------------------------------------------------------------


def test_incomplete_snapshot_does_not_mark_missing():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    result = collect(
        tracker,
        [],
        seconds=5,
        complete=False,
    )

    assert result["missing_connections"] == 0
    assert result["closed_connections"] == 0

    assert first_lifecycle(tracker)[
        "lifecycle_status"
    ] == ACTIVE


def test_incomplete_snapshot_preserves_missing_counter():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])
    collect(tracker, [], seconds=5)

    result = collect(
        tracker,
        [],
        seconds=10,
        complete=False,
    )

    assert result["closed_connections"] == 0

    assert first_lifecycle(tracker)[
        "consecutive_missing"
    ] == 1


def test_incomplete_snapshot_can_create_lifecycle():

    tracker = ConnectionTracker()

    result = collect(
        tracker,
        [make_record()],
        complete=False,
    )

    assert result["new_connections"] == 1
    assert result["complete"] is False


def test_incomplete_snapshot_can_update_lifecycle():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    result = collect(
        tracker,
        [make_record()],
        seconds=5,
        complete=False,
    )

    assert result["updated_connections"] == 1


def test_incomplete_snapshot_can_recover_endpoint():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])
    collect(tracker, [], seconds=5)

    result = collect(
        tracker,
        [make_record()],
        seconds=10,
        complete=False,
    )

    assert result["recovered_connections"] == 1


# ------------------------------------------------------------
# Process identification
# ------------------------------------------------------------


def test_pid_reuse_creates_new_identity():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    original = first_lifecycle(tracker)

    result = collect(
        tracker,
        [
            make_record(
                process_created_at=(
                    snapshot_time(5).isoformat()
                ),
            ),
        ],
        seconds=5,
    )

    assert result["new_connections"] == 1
    assert result["missing_connections"] == 1

    new = result["new_lifecycles"][0]

    assert (
        new["connection_identity"]
        != original["connection_identity"]
    )


def test_process_name_can_be_updated():

    tracker = ConnectionTracker()

    collect(
        tracker,
        [make_record(process_name=None)],
    )

    collect(
        tracker,
        [make_record(process_name="chrome.exe")],
        seconds=5,
    )

    assert first_lifecycle(tracker)[
        "process_name"
    ] == "chrome.exe"


def test_missing_process_name_preserves_known_name():

    tracker = ConnectionTracker()

    collect(
        tracker,
        [make_record(process_name="chrome.exe")],
    )

    collect(
        tracker,
        [make_record(process_name=None)],
        seconds=5,
    )

    assert first_lifecycle(tracker)[
        "process_name"
    ] == "chrome.exe"


def test_unknown_pid_is_supported():

    tracker = ConnectionTracker()

    result = collect(
        tracker,
        [
            make_record(
                pid=None,
                process_name=None,
                process_created_at=None,
                process_resolution_status="UNAVAILABLE",
            ),
        ],
    )

    assert result["new_connections"] == 1

    assert first_lifecycle(tracker)["pid"] is None


# ------------------------------------------------------------
# Monitoring downtime
# ------------------------------------------------------------


def test_gap_below_threshold_preserves_lifecycle():

    tracker = ConnectionTracker(
        max_monitoring_gap=180,
    )

    collect(tracker, [make_record()])

    result = collect(
        tracker,
        [make_record()],
        seconds=179,
    )

    assert result["monitoring_gap_detected"] is False
    assert result["new_connections"] == 0
    assert result["updated_connections"] == 1


def test_gap_equal_to_threshold_preserves_lifecycle():

    tracker = ConnectionTracker(
        max_monitoring_gap=180,
    )

    collect(tracker, [make_record()])

    result = collect(
        tracker,
        [make_record()],
        seconds=180,
    )

    assert result["monitoring_gap_detected"] is False
    assert result["updated_connections"] == 1


def test_gap_above_threshold_interrupts_lifecycle():

    tracker = ConnectionTracker(
        max_monitoring_gap=180,
    )

    collect(tracker, [make_record()])

    result = collect(
        tracker,
        [make_record()],
        seconds=181,
    )

    assert result["monitoring_gap_detected"] is True
    assert result["monitoring_gap_seconds"] == 181

    assert result["interrupted_connections"] == 1
    assert result["closed_connections"] == 1
    assert result["new_connections"] == 1


def test_eight_hour_downtime_excluded_from_duration():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    collect(
        tracker,
        [make_record()],
        seconds=10,
    )

    result = collect(
        tracker,
        [make_record()],
        seconds=28810,
    )

    closed = result["closed_lifecycles"][0]
    new = result["new_lifecycles"][0]

    assert result["monitoring_gap_seconds"] == 28800

    assert closed["observed_duration_seconds"] == 10
    assert new["observed_duration_seconds"] == 0


def test_gap_interrupts_missing_lifecycle():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])
    collect(tracker, [], seconds=5)

    result = collect(
        tracker,
        [],
        seconds=300,
    )

    assert result["interrupted_connections"] == 1
    assert result["closed_connections"] == 1
    assert tracker.get_active_lifecycles() == []


def test_gap_with_multiple_endpoints():

    tracker = ConnectionTracker()

    collect(
        tracker,
        [
            make_record(local_port=50000),
            make_record(local_port=50001),
            make_record(local_port=50002),
        ],
    )

    result = collect(
        tracker,
        [make_record(local_port=50000)],
        seconds=300,
    )

    assert result["interrupted_connections"] == 3
    assert result["closed_connections"] == 3
    assert result["new_connections"] == 1
    assert result["active_connections"] == 1


def test_gap_after_empty_snapshot():

    tracker = ConnectionTracker()

    collect(tracker, [])

    result = collect(
        tracker,
        [],
        seconds=300,
    )

    assert result["monitoring_gap_detected"] is True
    assert result["interrupted_connections"] == 0


def test_gap_with_incomplete_snapshot():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    result = collect(
        tracker,
        [],
        seconds=300,
        complete=False,
    )

    assert result["monitoring_gap_detected"] is True
    assert result["interrupted_connections"] == 1


# ------------------------------------------------------------
# Restoration and state isolation
# ------------------------------------------------------------


def test_export_and_restore_state():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    state = tracker.export_state()

    restored = ConnectionTracker()

    restored.restore_state(
        state["lifecycles"],
        state["last_snapshot_at"],
    )

    assert restored.export_state() == state


def test_restored_tracker_continues_lifecycle():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    state = tracker.export_state()

    restored = ConnectionTracker()

    restored.restore_state(
        state["lifecycles"],
        state["last_snapshot_at"],
    )

    result = collect(
        restored,
        [make_record()],
        seconds=5,
    )

    assert result["new_connections"] == 0
    assert result["updated_connections"] == 1

    assert first_lifecycle(restored)[
        "observation_count"
    ] == 2


def test_restore_missing_lifecycle():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])
    collect(tracker, [], seconds=5)

    state = tracker.export_state()

    restored = ConnectionTracker()

    restored.restore_state(
        state["lifecycles"],
        state["last_snapshot_at"],
    )

    result = collect(
        restored,
        [],
        seconds=10,
    )

    assert result["closed_connections"] == 1


def test_export_state_is_independent():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    state = tracker.export_state()

    state["lifecycles"][0]["process_name"] = "modified.exe"

    assert first_lifecycle(tracker)[
        "process_name"
    ] == "example.exe"


def test_returned_lifecycle_is_independent():

    tracker = ConnectionTracker()

    result = collect(
        tracker,
        [make_record()],
    )

    result["new_lifecycles"][0][
        "process_name"
    ] = "modified.exe"

    assert first_lifecycle(tracker)[
        "process_name"
    ] == "example.exe"


def test_reset_state():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    tracker.reset_state()

    assert tracker.last_snapshot_at is None
    assert tracker.get_active_lifecycles() == []


def test_restore_empty_state():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    tracker.restore_state([], None)

    assert tracker.last_snapshot_at is None
    assert tracker.get_active_lifecycles() == []


def test_restore_rejects_closed_lifecycle():

    tracker = ConnectionTracker(
        missing_tolerance=1,
    )

    collect(tracker, [make_record()])

    result = collect(
        tracker,
        [],
        seconds=5,
    )

    with pytest.raises(ValueError):

        tracker.restore_state(
            result["closed_lifecycles"],
            snapshot_time(5),
        )


def test_restore_rejects_duplicate_identity():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    state = tracker.export_state()

    lifecycle = state["lifecycles"][0]

    with pytest.raises(ValueError):

        tracker.restore_state(
            [lifecycle, lifecycle.copy()],
            state["last_snapshot_at"],
        )


def test_restore_requires_timestamp():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    with pytest.raises(ValueError):

        tracker.restore_state(
            tracker.get_active_lifecycles(),
            None,
        )


def test_restore_rejects_future_observation():

    tracker = ConnectionTracker()

    collect(
        tracker,
        [make_record()],
        seconds=10,
    )

    with pytest.raises(ValueError):

        tracker.restore_state(
            tracker.get_active_lifecycles(),
            snapshot_time(5),
        )


def test_failed_restoration_preserves_state():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    before = tracker.export_state()

    with pytest.raises(ValueError):

        tracker.restore_state(
            [{"invalid": True}],
            snapshot_time(5),
        )

    assert tracker.export_state() == before


# ------------------------------------------------------------
# Input validation and failure isolation
# ------------------------------------------------------------


@pytest.mark.parametrize(
    "records",
    [None, {}, "invalid", 123, True],
)
def test_invalid_snapshot_container(records):

    tracker = ConnectionTracker()

    with pytest.raises(ValueError):
        collect(tracker, records)


@pytest.mark.parametrize(
    "complete",
    [None, 0, 1, "true", [], {}],
)
def test_invalid_complete_flag(complete):

    tracker = ConnectionTracker()

    with pytest.raises(ValueError):

        collect(
            tracker,
            [],
            complete=complete,
        )


@pytest.mark.parametrize(
    "overrides",
    [
        {"protocol": "INVALID"},
        {"address_family": "INVALID"},
        {"local_ip": "invalid"},
        {"local_port": -1},
        {"local_port": 65536},
        {"remote_port": -1},
        {"pid": -1},
        {"pid": True},
        {"timestamp": "invalid"},
    ],
)
def test_invalid_network_record(overrides):

    tracker = ConnectionTracker()

    with pytest.raises(ValueError):

        collect(
            tracker,
            [make_record(**overrides)],
        )


def test_failed_snapshot_preserves_previous_state():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    before = tracker.export_state()

    with pytest.raises(ValueError):

        collect(
            tracker,
            [
                make_record(local_port=50001),
                make_record(local_port=-1),
            ],
            seconds=5,
        )

    assert tracker.export_state() == before


def test_duplicate_snapshot_timestamp_rejected():

    tracker = ConnectionTracker()

    collect(tracker, [make_record()])

    before = tracker.export_state()

    with pytest.raises(ValueError):
        collect(tracker, [make_record()])

    assert tracker.export_state() == before


def test_out_of_order_snapshot_rejected():

    tracker = ConnectionTracker()

    collect(
        tracker,
        [make_record()],
        seconds=10,
    )

    with pytest.raises(ValueError):

        collect(
            tracker,
            [make_record()],
            seconds=5,
        )


def test_oversized_snapshot_rejected(monkeypatch):

    monkeypatch.setattr(
        "app.connection_tracker.MAX_SNAPSHOT_ENDPOINTS",
        2,
    )

    tracker = ConnectionTracker()

    with pytest.raises(ValueError):

        collect(
            tracker,
            [
                make_record(local_port=50000),
                make_record(local_port=50001),
                make_record(local_port=50002),
            ],
        )


# ------------------------------------------------------------
# Network summaries
# ------------------------------------------------------------


def test_empty_tracker_summary():

    tracker = ConnectionTracker()

    summary = tracker.get_summary()

    assert summary["tracked_endpoints"] == 0
    assert summary["active_connections"] == 0
    assert summary["missing_connections"] == 0
    assert summary["tcp_endpoints"] == 0
    assert summary["udp_endpoints"] == 0
    assert summary["last_snapshot_at"] is None


def test_mixed_protocol_summary():

    tracker = ConnectionTracker()

    records = [
        make_record(
            local_port=50000,
            process_name="chrome.exe",
        ),
        make_record(
            local_port=8080,
            remote_ip=None,
            remote_port=None,
            remote_ip_type="NONE",
            status="LISTEN",
            endpoint_type="LISTENER",
            process_name="server.exe",
        ),
        make_record(
            protocol="UDP",
            local_port=5353,
            remote_ip=None,
            remote_port=None,
            remote_ip_type="NONE",
            status="NONE",
            endpoint_type="UDP_ENDPOINT",
            process_name="service.exe",
        ),
    ]

    collect(tracker, records)

    summary = tracker.get_summary()

    assert summary["tracked_endpoints"] == 3
    assert summary["active_connections"] == 3

    assert summary["tcp_endpoints"] == 2
    assert summary["udp_endpoints"] == 1

    assert summary["established_connections"] == 1
    assert summary["listening_endpoints"] == 1

    assert summary["public_remote_endpoints"] == 1
    assert summary["unique_remote_ips"] == 1
    assert summary["unique_applications"] == 3


def test_summary_counts_unique_remote_ips():

    tracker = ConnectionTracker()

    collect(
        tracker,
        [
            make_record(local_port=50000),
            make_record(local_port=50001),
            make_record(
                local_port=50002,
                remote_ip="1.1.1.1",
            ),
        ],
    )

    summary = tracker.get_summary()

    assert summary["active_connections"] == 3
    assert summary["unique_remote_ips"] == 2
    assert summary["unique_applications"] == 1


def test_summary_separates_missing_endpoints():

    tracker = ConnectionTracker()

    collect(
        tracker,
        [
            make_record(local_port=50000),
            make_record(local_port=50001),
        ],
    )

    collect(
        tracker,
        [make_record(local_port=50000)],
        seconds=5,
    )

    summary = tracker.get_summary()

    assert summary["tracked_endpoints"] == 2
    assert summary["active_connections"] == 1
    assert summary["missing_connections"] == 1
    assert summary["tcp_endpoints"] == 1


def test_summary_excludes_closed_lifecycles():

    tracker = ConnectionTracker(
        missing_tolerance=1,
    )

    collect(tracker, [make_record()])
    collect(tracker, [], seconds=5)

    summary = tracker.get_summary()

    assert summary["tracked_endpoints"] == 0
    assert summary["active_connections"] == 0
    assert summary["missing_connections"] == 0