"""Automated tests for AllamSec process identification."""

from unittest.mock import MagicMock, Mock, patch

import psutil
import pytest

from app.process_resolver import (
    empty_process_details,
    resolve_process,
    enrich_network_records,
    summarize_processes,
)


TEST_TIMESTAMP = "2026-12-01T12:00:00+00:00"


def make_process():
    """Create a simulated operating system process."""

    process = MagicMock()

    process.name.return_value = "chrome.exe"

    process.exe.return_value = (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    )

    process.create_time.return_value = 1764590400.0

    process.is_running.return_value = True

    return process


def make_record(
    pid=1234,
    protocol="TCP",
    status="ESTABLISHED",
    remote_ip="8.8.8.8",
    remote_ip_type="PUBLIC",
):
    """Create a simulated network record."""

    return {
        "pid": pid,
        "protocol": protocol,
        "status": status,
        "remote_ip": remote_ip,
        "remote_ip_type": remote_ip_type,
    }


def make_details(pid):
    """Create simulated resolved process information."""

    return {
        "pid": pid,
        "process_name": "test.exe",
        "process_executable": r"C:\Apps\test.exe",
        "process_created_at": TEST_TIMESTAMP,
        "process_resolution_status": "RESOLVED",
    }


# Process information structure


def test_empty_process_details():
    details = empty_process_details(
        1234,
        "UNAVAILABLE",
    )

    assert details == {
        "pid": 1234,
        "process_name": None,
        "process_executable": None,
        "process_created_at": None,
        "process_resolution_status": "UNAVAILABLE",
    }


# Invalid and unavailable process IDs


@pytest.mark.parametrize(
    "pid",
    [
        None,
        0,
        -1,
        -100,
        "1234",
        12.5,
        True,
        False,
    ],
)
@patch("app.process_resolver.psutil.Process")
def test_invalid_pid(mock_process, pid):
    details = resolve_process(pid)

    assert details["pid"] == pid

    assert (
        details["process_resolution_status"]
        == "UNAVAILABLE"
    )

    assert details["process_name"] is None
    assert details["process_executable"] is None
    assert details["process_created_at"] is None

    mock_process.assert_not_called()


# Successful process resolution


@patch("app.process_resolver.psutil.Process")
def test_resolve_complete_process(mock_process):
    process = make_process()

    mock_process.return_value = process

    details = resolve_process(1234)

    assert details["pid"] == 1234
    assert details["process_name"] == "chrome.exe"

    assert details["process_executable"] == (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    )

    assert details["process_created_at"].endswith(
        "+00:00"
    )

    assert (
        details["process_resolution_status"]
        == "RESOLVED"
    )

    mock_process.assert_called_once_with(1234)
    process.oneshot.assert_called_once()


# Partial process resolution


@patch("app.process_resolver.psutil.Process")
def test_executable_access_denied(mock_process):
    process = make_process()

    process.exe.side_effect = psutil.AccessDenied(
        pid=1234
    )

    mock_process.return_value = process

    details = resolve_process(1234)

    assert details["process_name"] == "chrome.exe"
    assert details["process_executable"] is None

    assert (
        details["process_resolution_status"]
        == "PARTIAL"
    )


@patch("app.process_resolver.psutil.Process")
def test_name_access_denied(mock_process):
    process = make_process()

    process.name.side_effect = psutil.AccessDenied(
        pid=1234
    )

    mock_process.return_value = process

    details = resolve_process(1234)

    assert details["process_name"] is None
    assert details["process_executable"] is not None

    assert (
        details["process_resolution_status"]
        == "PARTIAL"
    )


@patch("app.process_resolver.psutil.Process")
def test_creation_time_access_denied(mock_process):
    process = make_process()

    process.create_time.side_effect = (
        psutil.AccessDenied(pid=1234)
    )

    mock_process.return_value = process

    details = resolve_process(1234)

    assert details["process_created_at"] is None

    assert (
        details["process_resolution_status"]
        == "PARTIAL"
    )


@patch("app.process_resolver.psutil.Process")
def test_empty_executable_path(mock_process):
    process = make_process()

    process.exe.return_value = ""

    mock_process.return_value = process

    details = resolve_process(1234)

    assert details["process_executable"] is None

    assert (
        details["process_resolution_status"]
        == "PARTIAL"
    )


@pytest.mark.parametrize(
    "creation_time",
    [0, -1],
)
@patch("app.process_resolver.psutil.Process")
def test_invalid_creation_time(
    mock_process,
    creation_time,
):
    process = make_process()

    process.create_time.return_value = creation_time

    mock_process.return_value = process

    details = resolve_process(1234)

    assert details["process_created_at"] is None

    assert (
        details["process_resolution_status"]
        == "PARTIAL"
    )


@patch("app.process_resolver.psutil.Process")
def test_all_fields_access_denied(mock_process):
    process = make_process()

    process.name.side_effect = psutil.AccessDenied(
        pid=1234
    )

    process.exe.side_effect = psutil.AccessDenied(
        pid=1234
    )

    process.create_time.side_effect = (
        psutil.AccessDenied(pid=1234)
    )

    mock_process.return_value = process

    details = resolve_process(1234)

    assert details["process_name"] is None
    assert details["process_executable"] is None
    assert details["process_created_at"] is None

    assert (
        details["process_resolution_status"]
        == "UNAVAILABLE"
    )


# Process termination and operating system errors


@patch("app.process_resolver.psutil.Process")
def test_process_no_longer_exists(mock_process):
    mock_process.side_effect = psutil.NoSuchProcess(
        pid=1234
    )

    details = resolve_process(1234)

    assert (
        details["process_resolution_status"]
        == "TERMINATED"
    )


@patch("app.process_resolver.psutil.Process")
def test_process_terminates_during_lookup(mock_process):
    process = make_process()

    process.name.side_effect = psutil.NoSuchProcess(
        pid=1234
    )

    mock_process.return_value = process

    details = resolve_process(1234)

    assert details["process_name"] is None

    assert (
        details["process_resolution_status"]
        == "TERMINATED"
    )


@patch("app.process_resolver.psutil.Process")
def test_process_is_not_running(mock_process):
    process = make_process()

    process.is_running.return_value = False

    mock_process.return_value = process

    details = resolve_process(1234)

    assert details["process_name"] is None

    assert (
        details["process_resolution_status"]
        == "TERMINATED"
    )


@patch("app.process_resolver.psutil.Process")
def test_zombie_process(mock_process):
    mock_process.side_effect = psutil.ZombieProcess(
        pid=1234
    )

    details = resolve_process(1234)

    assert (
        details["process_resolution_status"]
        == "ZOMBIE"
    )


@patch("app.process_resolver.psutil.Process")
def test_process_access_denied(mock_process):
    mock_process.side_effect = psutil.AccessDenied(
        pid=1234
    )

    details = resolve_process(1234)

    assert (
        details["process_resolution_status"]
        == "ACCESS_DENIED"
    )


@pytest.mark.parametrize(
    "error",
    [
        OSError("Operating system error"),
        ValueError("Invalid value"),
        OverflowError("Timestamp overflow"),
        psutil.Error("Process lookup error"),
    ],
)
@patch("app.process_resolver.psutil.Process")
def test_process_lookup_errors(mock_process, error):
    mock_process.side_effect = error

    details = resolve_process(1234)

    assert (
        details["process_resolution_status"]
        == "ERROR"
    )


# Network record enrichment


def test_enrich_empty_records():
    resolver = Mock()

    assert enrich_network_records(
        [],
        resolver=resolver,
    ) == []

    resolver.assert_not_called()


def test_enrich_single_record():
    resolver = Mock(
        side_effect=make_details
    )

    records = [make_record()]

    enriched = enrich_network_records(
        records,
        resolver=resolver,
    )

    assert len(enriched) == 1

    assert enriched[0]["process_name"] == "test.exe"

    assert enriched[0]["remote_ip"] == "8.8.8.8"

    resolver.assert_called_once_with(1234)


def test_enrichment_preserves_original_records():
    records = [make_record()]

    original = dict(records[0])

    enriched = enrich_network_records(
        records,
        resolver=make_details,
    )

    assert records[0] == original
    assert enriched[0] is not records[0]

    assert "process_name" not in records[0]


def test_process_cache_resolves_each_pid_once():
    resolver = Mock(
        side_effect=make_details
    )

    records = [
        make_record(pid=100),
        make_record(pid=100),
        make_record(pid=200),
        make_record(pid=200),
        make_record(pid=300),
    ]

    enriched = enrich_network_records(
        records,
        resolver=resolver,
    )

    assert len(enriched) == 5
    assert resolver.call_count == 3

    assert [
        call.args[0]
        for call in resolver.call_args_list
    ] == [100, 200, 300]


def test_process_cache_resets_between_snapshots():
    resolver = Mock(
        side_effect=make_details
    )

    records = [
        make_record(pid=100),
        make_record(pid=100),
    ]

    enrich_network_records(
        records,
        resolver=resolver,
    )

    enrich_network_records(
        records,
        resolver=resolver,
    )

    assert resolver.call_count == 2


def test_enrich_unavailable_process():
    records = [
        make_record(pid=None),
        make_record(pid=0),
    ]

    enriched = enrich_network_records(records)

    assert len(enriched) == 2

    assert all(
        record["process_resolution_status"]
        == "UNAVAILABLE"
        for record in enriched
    )


@patch("app.process_resolver.resolve_process")
def test_enrich_uses_default_resolver(mock_resolver):
    mock_resolver.side_effect = make_details

    records = [make_record(pid=1234)]

    enriched = enrich_network_records(records)

    assert enriched[0]["process_name"] == "test.exe"

    mock_resolver.assert_called_once_with(1234)


# Process summary tests


def test_empty_process_summary():
    assert summarize_processes([]) == []


def test_summary_excludes_invalid_pids():
    records = [
        make_record(pid=None),
        make_record(pid=0),
        make_record(pid=-1),
        make_record(pid="1234"),
        make_record(pid=True),
    ]

    assert summarize_processes(records) == []


def test_summary_counts_network_activity():
    records = [
        make_record(pid=100),
        make_record(pid=100),
        make_record(
            pid=100,
            remote_ip="1.1.1.1",
        ),
        make_record(
            pid=100,
            protocol="UDP",
            status="NONE",
            remote_ip=None,
            remote_ip_type="NONE",
        ),
        make_record(
            pid=100,
            status="LISTEN",
            remote_ip=None,
            remote_ip_type="NONE",
        ),
    ]

    enriched = enrich_network_records(
        records,
        resolver=make_details,
    )

    summary = summarize_processes(enriched)

    assert len(summary) == 1

    process = summary[0]

    assert process["pid"] == 100
    assert process["process_name"] == "test.exe"
    assert process["total_endpoints"] == 5
    assert process["tcp_endpoints"] == 4
    assert process["udp_endpoints"] == 1
    assert process["established_connections"] == 3
    assert process["listening_endpoints"] == 1
    assert process["public_remote_endpoints"] == 3
    assert process["unique_remote_ips"] == 2


def test_summary_sorts_by_endpoint_count():
    records = [
        make_record(pid=100),
        make_record(pid=200),
        make_record(pid=200),
        make_record(pid=300),
        make_record(pid=300),
        make_record(pid=300),
    ]

    enriched = enrich_network_records(
        records,
        resolver=make_details,
    )

    summary = summarize_processes(enriched)

    assert [
        process["pid"]
        for process in summary
    ] == [300, 200, 100]


def test_summary_uses_pid_for_sorting_ties():
    records = [
        make_record(pid=300),
        make_record(pid=100),
        make_record(pid=200),
    ]

    enriched = enrich_network_records(
        records,
        resolver=make_details,
    )

    summary = summarize_processes(enriched)

    assert [
        process["pid"]
        for process in summary
    ] == [100, 200, 300]


def test_summary_distinguishes_reused_pids():
    first = make_record(pid=100)
    second = make_record(pid=100)

    first.update(make_details(100))
    second.update(make_details(100))

    second["process_created_at"] = (
        "2026-12-02T12:00:00+00:00"
    )

    summary = summarize_processes(
        [first, second]
    )

    assert len(summary) == 2

    assert all(
        process["total_endpoints"] == 1
        for process in summary
    )


def test_summary_handles_unknown_process_name():
    records = [make_record(pid=100)]

    summary = summarize_processes(records)

    assert len(summary) == 1

    assert summary[0]["process_name"] == "Unknown"

    assert (
        summary[0]["process_resolution_status"]
        == "UNKNOWN"
    )


def test_summary_distinguishes_public_and_loopback():
    records = [
        make_record(pid=100),
        make_record(
            pid=100,
            remote_ip="127.0.0.1",
            remote_ip_type="LOOPBACK",
        ),
    ]

    summary = summarize_processes(records)

    assert summary[0]["public_remote_endpoints"] == 1

    assert summary[0]["unique_remote_ips"] == 2
