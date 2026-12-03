"""Process identification for AllamSec network monitoring."""

from datetime import datetime, timezone

import psutil


def empty_process_details(pid, status):
    """Return a consistent process information structure."""

    return {
        "pid": pid,
        "process_name": None,
        "process_executable": None,
        "process_created_at": None,
        "process_resolution_status": status,
    }


def resolve_process(pid):
    """Resolve a process ID using available operating system data."""

    if type(pid) is not int or pid <= 0:
        return empty_process_details(pid, "UNAVAILABLE")

    details = empty_process_details(pid, "UNKNOWN")

    try:
        process = psutil.Process(pid)

        with process.oneshot():

            try:
                created_at = process.create_time()

                if created_at > 0:
                    details["process_created_at"] = (
                        datetime.fromtimestamp(
                            created_at,
                            tz=timezone.utc,
                        ).isoformat()
                )

            except psutil.AccessDenied:
                pass

            try:
                details["process_name"] = process.name()

            except psutil.AccessDenied:
                pass

            try:
                details["process_executable"] = (
                    process.exe() or None
                )

            except psutil.AccessDenied:
                pass

        if not process.is_running():
            return empty_process_details(
                pid,
                "TERMINATED",
            )

        available_fields = [
            details["process_name"],
            details["process_executable"],
            details["process_created_at"],
        ]

        if all(available_fields):
            details["process_resolution_status"] = "RESOLVED"

        elif any(available_fields):
            details["process_resolution_status"] = "PARTIAL"

        else:
            details["process_resolution_status"] = "UNAVAILABLE"

        return details

    except psutil.ZombieProcess:
        return empty_process_details(pid, "ZOMBIE")

    except psutil.NoSuchProcess:
        return empty_process_details(pid, "TERMINATED")

    except psutil.AccessDenied:
        return empty_process_details(pid, "ACCESS_DENIED")

    except (psutil.Error, OSError, ValueError, OverflowError):
        return empty_process_details(pid, "ERROR")


def enrich_network_records(records, resolver=None):
    """Add process information to network records.

    Each unique PID is resolved only once per snapshot.
    Original network records are not modified.
    """

    if resolver is None:
        resolver = resolve_process

    process_cache = {}
    enriched_records = []

    for record in records:
        pid = record.get("pid")

        if pid not in process_cache:
            process_cache[pid] = resolver(pid)

        enriched_record = dict(record)

        enriched_record.update(
            process_cache[pid]
        )

        enriched_records.append(enriched_record)

    return enriched_records


def summarize_processes(records):
    """Generate application-level network statistics."""

    processes = {}

    for record in records:
        pid = record.get("pid")

        if type(pid) is not int or pid <= 0:
            continue

        identity = (
            pid,
            record.get("process_created_at"),
        )

        if identity not in processes:
            processes[identity] = {
                "pid": pid,
                "process_name": (
                    record.get("process_name")
                    or "Unknown"
                ),
                "process_executable": record.get(
                    "process_executable"
                ),
                "process_created_at": record.get(
                    "process_created_at"
                ),
                "process_resolution_status": record.get(
                    "process_resolution_status",
                    "UNKNOWN",
                ),
                "total_endpoints": 0,
                "tcp_endpoints": 0,
                "udp_endpoints": 0,
                "established_connections": 0,
                "listening_endpoints": 0,
                "public_remote_endpoints": 0,
                "remote_ips": set(),
            }

        process = processes[identity]

        process["total_endpoints"] += 1

        if record.get("protocol") == "TCP":
            process["tcp_endpoints"] += 1

        elif record.get("protocol") == "UDP":
            process["udp_endpoints"] += 1

        if record.get("status") == "ESTABLISHED":
            process["established_connections"] += 1

        if record.get("status") == "LISTEN":
            process["listening_endpoints"] += 1

        if record.get("remote_ip_type") == "PUBLIC":
            process["public_remote_endpoints"] += 1

        if record.get("remote_ip"):
            process["remote_ips"].add(
                record["remote_ip"]
            )

    results = []

    for process in processes.values():
        process["unique_remote_ips"] = len(
            process.pop("remote_ips")
        )

        results.append(process)

    return sorted(
        results,
        key=lambda process: (
            -process["total_endpoints"],
            process["pid"],
        ),
    )


def main():
    """Run a standalone process identification test."""

    from collections import Counter

    from app.network_collector import (
        collect_network_connections,
    )

    print("=" * 70)
    print("ALLAMSEC - NETWORK PROCESS IDENTIFICATION")
    print("=" * 70)

    try:
        records, invalid = collect_network_connections()

    except RuntimeError as exc:
        print(f"ERROR: {exc}")
        return 1

    enriched = enrich_network_records(records)
    processes = summarize_processes(enriched)

    resolution_counts = Counter(
        record["process_resolution_status"]
        for record in enriched
    )

    print("\nPROCESS IDENTIFICATION SUMMARY")
    print("-" * 70)

    print(f"Network Endpoints: {len(enriched)}")
    print(f"Invalid Records: {invalid}")
    print(f"Unique Processes: {len(processes)}")

    for status, count in sorted(
        resolution_counts.items()
    ):
        print(f"{status}: {count}")

    print("\nTOP NETWORK PROCESSES")
    print("-" * 70)

    print(
        f"{'PROCESS':<26}"
        f"{'PID':>8}"
        f"{'TCP':>8}"
        f"{'UDP':>8}"
        f"{'TOTAL':>8}"
    )

    print("-" * 70)

    for process in processes[:15]:
        name = process["process_name"][:25]

        print(
            f"{name:<26}"
            f"{process['pid']:>8}"
            f"{process['tcp_endpoints']:>8}"
            f"{process['udp_endpoints']:>8}"
            f"{process['total_endpoints']:>8}"
        )

    print("\nPROCESS DETAILS")
    print("-" * 70)

    for process in processes[:5]:
        print(f"\nProcess: {process['process_name']}")
        print(f"PID: {process['pid']}")
        print(
            f"Executable: "
            f"{process['process_executable']}"
        )
        print(
            f"Created: "
            f"{process['process_created_at']}"
        )
        print(
            f"Resolution: "
            f"{process['process_resolution_status']}"
        )
        print(
            f"Network Endpoints: "
            f"{process['total_endpoints']}"
        )
        print(
            f"Public Remote Endpoints: "
            f"{process['public_remote_endpoints']}"
        )
        print(
            f"Unique Remote IPs: "
            f"{process['unique_remote_ips']}"
        )

    print("\nProcess identification completed successfully.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
