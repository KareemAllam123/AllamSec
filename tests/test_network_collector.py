"""Automated tests for AllamSec's live network collector."""

import socket
from types import SimpleNamespace
from unittest.mock import patch

import psutil
import pytest

from app.network_collector import (
    classify_ip,
    normalize_address,
    normalize_connection,
    collect_network_connections,
    summarize_connections,
)


TEST_TIMESTAMP = "2026-12-01T12:00:00+00:00"


def make_connection(
    family=socket.AF_INET,
    socket_type=socket.SOCK_STREAM,
    local_address=("192.168.1.10", 50000),
    remote_address=("8.8.8.8", 443),
    status="ESTABLISHED",
    pid=1234,
):
    """Create a simulated psutil network connection."""

    return SimpleNamespace(
        family=family,
        type=socket_type,
        laddr=local_address,
        raddr=remote_address,
        status=status,
        pid=pid,
    )


# IP address classification tests


@pytest.mark.parametrize(
    "address, expected",
    [
        (None, "NONE"),
        ("", "NONE"),
        ("invalid-ip", "UNKNOWN"),
        ("0.0.0.0", "UNSPECIFIED"),
        ("::", "UNSPECIFIED"),
        ("127.0.0.1", "LOOPBACK"),
        ("::1", "LOOPBACK"),
        ("10.0.0.1", "PRIVATE"),
        ("172.16.0.1", "PRIVATE"),
        ("192.168.1.1", "PRIVATE"),
        ("fd00::1", "PRIVATE"),
        ("8.8.8.8", "PUBLIC"),
        ("1.1.1.1", "PUBLIC"),
        ("2606:4700:4700::1111", "PUBLIC"),
        ("224.0.0.251", "MULTICAST"),
        ("ff02::1", "MULTICAST"),
        ("169.254.1.1", "LINK_LOCAL"),
        ("fe80::1", "LINK_LOCAL"),
        ("240.0.0.1", "RESERVED"),
        ("100.64.0.1", "OTHER"),
    ],
)
def test_classify_ip(address, expected):
    assert classify_ip(address) == expected


# Socket address normalization tests


@pytest.mark.parametrize(
    "address, expected",
    [
        (None, (None, None)),
        ((), (None, None)),
        (("192.168.1.10", 443), ("192.168.1.10", 443)),
        (("::1", 5000), ("::1", 5000)),
        (("8.8.8.8", "53"), ("8.8.8.8", 53)),
    ],
)
def test_normalize_address(address, expected):
    assert normalize_address(address) == expected


# Connection normalization tests


def test_normalize_tcp_connection():
    connection = make_connection()

    record = normalize_connection(
        connection,
        timestamp=TEST_TIMESTAMP,
    )

    assert record["timestamp"] == TEST_TIMESTAMP
    assert record["event_origin"] == "live_network"
    assert record["address_family"] == "IPv4"
    assert record["protocol"] == "TCP"
    assert record["local_ip"] == "192.168.1.10"
    assert record["local_port"] == 50000
    assert record["remote_ip"] == "8.8.8.8"
    assert record["remote_port"] == 443
    assert record["local_ip_type"] == "PRIVATE"
    assert record["remote_ip_type"] == "PUBLIC"
    assert record["status"] == "ESTABLISHED"
    assert record["pid"] == 1234
    assert record["endpoint_type"] == "CONNECTION"


def test_normalize_ipv6_connection():
    connection = make_connection(
        family=socket.AF_INET6,
        local_address=("::1", 50000),
        remote_address=("::1", 443),
    )

    record = normalize_connection(connection)

    assert record["address_family"] == "IPv6"
    assert record["local_ip_type"] == "LOOPBACK"
    assert record["remote_ip_type"] == "LOOPBACK"


def test_normalize_udp_endpoint():
    connection = make_connection(
        socket_type=socket.SOCK_DGRAM,
        local_address=("0.0.0.0", 5353),
        remote_address=(),
        status="NONE",
    )

    record = normalize_connection(connection)

    assert record["protocol"] == "UDP"
    assert record["endpoint_type"] == "UDP_ENDPOINT"
    assert record["remote_ip"] is None
    assert record["remote_port"] is None
    assert record["remote_ip_type"] == "NONE"


def test_normalize_tcp_listener():
    connection = make_connection(
        local_address=("127.0.0.1", 5000),
        remote_address=(),
        status="LISTEN",
    )

    record = normalize_connection(connection)

    assert record["endpoint_type"] == "LISTENER"
    assert record["status"] == "LISTEN"
    assert record["local_ip_type"] == "LOOPBACK"
    assert record["remote_ip"] is None


def test_normalize_tcp_endpoint_without_remote():
    connection = make_connection(
        remote_address=(),
        status="CLOSE",
    )

    record = normalize_connection(connection)

    assert record["endpoint_type"] == "TCP_ENDPOINT"


def test_normalize_time_wait_connection():
    connection = make_connection(
        status="TIME_WAIT",
        pid=0,
    )

    record = normalize_connection(connection)

    assert record["status"] == "TIME_WAIT"
    assert record["pid"] == 0
    assert record["endpoint_type"] == "CONNECTION"


def test_normalize_missing_pid():
    connection = make_connection(pid=None)

    record = normalize_connection(connection)

    assert record["pid"] is None


def test_normalize_missing_status():
    connection = make_connection(status=None)

    record = normalize_connection(connection)

    assert record["status"] == "NONE"


def test_unsupported_address_family():
    connection = make_connection(family=9999)

    assert normalize_connection(connection) is None


def test_unsupported_socket_type():
    connection = make_connection(socket_type=9999)

    assert normalize_connection(connection) is None


def test_automatic_timestamp():
    record = normalize_connection(make_connection())

    assert record["timestamp"]
    assert record["timestamp"].endswith("+00:00")


# Network collection tests


@patch("app.network_collector.psutil.net_connections")
def test_collect_network_connections(mock_connections):
    mock_connections.return_value = [
        make_connection(),
        make_connection(
            socket_type=socket.SOCK_DGRAM,
            remote_address=(),
            status="NONE",
        ),
    ]

    records, invalid = collect_network_connections()

    assert len(records) == 2
    assert invalid == 0

    mock_connections.assert_called_once_with(
        kind="inet"
    )

    assert records[0]["timestamp"] == records[1]["timestamp"]


@patch("app.network_collector.psutil.net_connections")
def test_collect_empty_snapshot(mock_connections):
    mock_connections.return_value = []

    records, invalid = collect_network_connections()

    assert records == []
    assert invalid == 0


@patch("app.network_collector.psutil.net_connections")
def test_collect_unsupported_records(mock_connections):
    mock_connections.return_value = [
        make_connection(),
        make_connection(family=9999),
        make_connection(socket_type=9999),
    ]

    records, invalid = collect_network_connections()

    assert len(records) == 1
    assert invalid == 2


@patch("app.network_collector.psutil.net_connections")
def test_collect_malformed_records(mock_connections):
    mock_connections.return_value = [
        make_connection(),
        make_connection(
            local_address=("192.168.1.10",)
        ),
        SimpleNamespace(),
    ]

    records, invalid = collect_network_connections()

    assert len(records) == 1
    assert invalid == 2


@patch("app.network_collector.psutil.net_connections")
def test_collect_permission_denied(mock_connections):
    mock_connections.side_effect = psutil.AccessDenied()

    with pytest.raises(
        RuntimeError,
        match="permission denied",
    ):
        collect_network_connections()


@patch("app.network_collector.psutil.net_connections")
def test_collect_operating_system_error(mock_connections):
    mock_connections.side_effect = OSError(
        "Simulated operating system error"
    )

    with pytest.raises(
        RuntimeError,
        match="Network collection failed",
    ):
        collect_network_connections()


@patch("app.network_collector.psutil.net_connections")
def test_collect_psutil_error(mock_connections):
    mock_connections.side_effect = psutil.Error(
        "Simulated psutil error"
    )

    with pytest.raises(
        RuntimeError,
        match="Network collection failed",
    ):
        collect_network_connections()


# Network summary tests


def test_summarize_empty_snapshot():
    summary = summarize_connections([])

    assert all(
        value == 0
        for value in summary.values()
    )


def test_summarize_mixed_connections():
    connections = [
        make_connection(pid=100),
        make_connection(pid=100),
        make_connection(
            pid=200,
            remote_address=("1.1.1.1", 443),
        ),
        make_connection(
            pid=300,
            remote_address=(),
            status="LISTEN",
        ),
        make_connection(
            family=socket.AF_INET6,
            socket_type=socket.SOCK_DGRAM,
            local_address=("::", 5353),
            remote_address=(),
            status="NONE",
            pid=400,
        ),
    ]

    records = [
        normalize_connection(connection)
        for connection in connections
    ]

    summary = summarize_connections(records)

    assert summary["total_endpoints"] == 5
    assert summary["tcp_endpoints"] == 4
    assert summary["udp_endpoints"] == 1
    assert summary["ipv4_endpoints"] == 4
    assert summary["ipv6_endpoints"] == 1
    assert summary["established_connections"] == 3
    assert summary["listening_endpoints"] == 1
    assert summary["public_remote_endpoints"] == 3
    assert summary["unique_remote_ips"] == 2
    assert summary["unique_processes"] == 4


def test_summary_excludes_unknown_processes():
    connections = [
        make_connection(pid=None),
        make_connection(pid=0),
        make_connection(pid=100),
        make_connection(pid=100),
    ]

    records = [
        normalize_connection(connection)
        for connection in connections
    ]

    summary = summarize_connections(records)

    assert summary["unique_processes"] == 1


def test_summary_distinguishes_loopback_and_public():
    connections = [
        make_connection(
            remote_address=("127.0.0.1", 5000)
        ),
        make_connection(
            remote_address=("8.8.8.8", 443)
        ),
    ]

    records = [
        normalize_connection(connection)
        for connection in connections
    ]

    summary = summarize_connections(records)

    assert summary["public_remote_endpoints"] == 1
    assert summary["unique_remote_ips"] == 2
