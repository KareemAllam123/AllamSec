"""Live network endpoint collection for AllamSec."""

import ipaddress
import socket
from datetime import datetime, timezone

import psutil


def classify_ip(address):
    """Classify an IPv4 or IPv6 address."""

    if not address:
        return "NONE"

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "UNKNOWN"

    if ip.is_unspecified:
        return "UNSPECIFIED"

    if ip.is_loopback:
        return "LOOPBACK"

    if ip.is_multicast:
        return "MULTICAST"

    if ip.is_link_local:
        return "LINK_LOCAL"

    if ip.is_reserved:
        return "RESERVED"

    if ip.is_private:
        return "PRIVATE"

    if ip.is_global:
        return "PUBLIC"

    return "OTHER"


def normalize_address(address):
    """Convert a socket address into an IP and port."""

    if not address:
        return None, None

    return str(address[0]), int(address[1])


def normalize_connection(connection, timestamp=None):
    """Convert a psutil connection into an AllamSec record."""

    if connection.family == socket.AF_INET:
        address_family = "IPv4"

    elif connection.family == socket.AF_INET6:
        address_family = "IPv6"

    else:
        return None

    if connection.type == socket.SOCK_STREAM:
        protocol = "TCP"

    elif connection.type == socket.SOCK_DGRAM:
        protocol = "UDP"

    else:
        return None

    local_ip, local_port = normalize_address(
        connection.laddr
    )

    remote_ip, remote_port = normalize_address(
        connection.raddr
    )

    if timestamp is None:
        timestamp = datetime.now(
            timezone.utc
        ).isoformat()

    status = connection.status or "NONE"

    if protocol == "UDP":
        endpoint_type = "UDP_ENDPOINT"

    elif status == "LISTEN":
        endpoint_type = "LISTENER"

    elif remote_ip:
        endpoint_type = "CONNECTION"

    else:
        endpoint_type = "TCP_ENDPOINT"

    return {
        "timestamp": timestamp,
        "event_origin": "live_network",
        "address_family": address_family,
        "protocol": protocol,
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "local_ip_type": classify_ip(local_ip),
        "remote_ip_type": classify_ip(remote_ip),
        "status": status,
        "pid": connection.pid,
        "endpoint_type": endpoint_type,
    }


def collect_network_connections():
    """Collect currently observable TCP and UDP endpoints."""

    timestamp = datetime.now(
        timezone.utc
    ).isoformat()

    try:
        connections = psutil.net_connections(
            kind="inet"
        )

    except psutil.AccessDenied as exc:
        raise RuntimeError(
            "Network collection permission denied."
        ) from exc

    except (psutil.Error, OSError) as exc:
        raise RuntimeError(
            f"Network collection failed: {exc}"
        ) from exc

    records = []
    invalid_records = 0

    for connection in connections:
        try:
            record = normalize_connection(
                connection,
                timestamp=timestamp,
            )

            if record is None:
                invalid_records += 1
                continue

            records.append(record)

        except (
            ValueError,
            TypeError,
            IndexError,
            AttributeError,
        ):
            invalid_records += 1

    return records, invalid_records


def summarize_connections(records):
    """Generate statistics for a network snapshot."""

    return {
        "total_endpoints": len(records),

        "tcp_endpoints": sum(
            record["protocol"] == "TCP"
            for record in records
        ),

        "udp_endpoints": sum(
            record["protocol"] == "UDP"
            for record in records
        ),

        "ipv4_endpoints": sum(
            record["address_family"] == "IPv4"
            for record in records
        ),

        "ipv6_endpoints": sum(
            record["address_family"] == "IPv6"
            for record in records
        ),

        "established_connections": sum(
            record["status"] == "ESTABLISHED"
            for record in records
        ),

        "listening_endpoints": sum(
            record["status"] == "LISTEN"
            for record in records
        ),

        "public_remote_endpoints": sum(
            record["remote_ip_type"] == "PUBLIC"
            for record in records
        ),

        "unique_remote_ips": len({
            record["remote_ip"]
            for record in records
            if record["remote_ip"]
        }),

        "unique_processes": len({
            record["pid"]
            for record in records
            if record["pid"] is not None
            and record["pid"] > 0
        }),
    }


def main():
    """Run a standalone network collection test."""

    import json

    print("=" * 60)
    print("ALLAMSEC - LIVE NETWORK COLLECTOR")
    print("=" * 60)

    try:
        records, invalid_records = (
            collect_network_connections()
        )

    except RuntimeError as exc:
        print(f"ERROR: {exc}")
        return 1

    summary = summarize_connections(records)

    print("\nNETWORK SNAPSHOT")
    print("-" * 60)

    for key, value in summary.items():
        label = key.replace("_", " ").title()
        print(f"{label}: {value}")

    print(f"Invalid Records: {invalid_records}")

    print("\nSAMPLE NETWORK RECORDS")
    print("-" * 60)

    for record in records[:5]:
        print(json.dumps(record, indent=4))

    print("\nNetwork collection completed successfully.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
