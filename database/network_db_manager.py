
"""Persistent network monitoring storage for AllamSec."""

from contextlib import nullcontext

import ipaddress
import sqlite3

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from app.paths import DEFAULT_DB_PATH

from database.db_manager import (
    database_connection,
    create_hash,
)


DEFAULT_RETENTION_DAYS = 30
DEFAULT_MAX_OBSERVATIONS = 500000
DEFAULT_MAX_SNAPSHOTS = 200000

MAX_SNAPSHOT_ENDPOINTS = 50000
MAX_QUERY_LIMIT = 1000

VALID_PROTOCOLS = ("TCP", "UDP")
VALID_ADDRESS_FAMILIES = ("IPv4", "IPv6")


def utc_timestamp():
    """Return the current UTC timestamp."""

    return datetime.now(timezone.utc).isoformat(
        timespec="microseconds"
    )


def normalize_timestamp(value):
    """Normalize a timezone-aware timestamp to UTC."""

    if isinstance(value, str):
        value = datetime.fromisoformat(value)

    if not isinstance(value, datetime):
        raise ValueError("Invalid network timestamp.")

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(
            "Network timestamps must include a timezone."
        )

    return value.astimezone(timezone.utc).isoformat(
        timespec="microseconds"
    )


def validate_integer(value, name, minimum, maximum):
    """Validate an integer without accepting booleans."""

    if type(value) is not int:
        raise ValueError(f"{name} must be an integer.")

    if not minimum <= value <= maximum:
        raise ValueError(
            f"{name} must be between "
            f"{minimum} and {maximum}."
        )

    return value


def normalize_ip(value, address_family):
    """Validate and normalize a network IP address."""

    if value is None:
        return None

    if not isinstance(value, str):
        raise ValueError("IP address must be text.")

    address = ipaddress.ip_address(value)

    expected_version = (
        4 if address_family == "IPv4" else 6
    )

    if address.version != expected_version:
        raise ValueError("IP address family mismatch.")

    return str(address)


def normalize_text(value, name, maximum=256):
    """Validate optional text fields."""

    if value is None:
        return None

    if not isinstance(value, str):
        raise ValueError(f"{name} must be text.")

    if len(value) > maximum:
        raise ValueError(
            f"{name} exceeds {maximum} characters."
        )

    return value


def initialize_network_database(
    db_path=DEFAULT_DB_PATH,
):
    """Create network tables without changing existing tables."""

    with database_connection(db_path) as connection:

        connection.execute("PRAGMA foreign_keys = ON")

        connection.executescript("""
            BEGIN;

            CREATE TABLE IF NOT EXISTS network_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                snapshot_key TEXT NOT NULL UNIQUE,

                collected_at TEXT NOT NULL,

                total_endpoints INTEGER NOT NULL
                    CHECK (total_endpoints >= 0),

                invalid_records INTEGER NOT NULL
                    DEFAULT 0
                    CHECK (invalid_records >= 0),

                tcp_endpoints INTEGER NOT NULL
                    CHECK (tcp_endpoints >= 0),

                udp_endpoints INTEGER NOT NULL
                    CHECK (udp_endpoints >= 0),

                established_connections INTEGER NOT NULL
                    CHECK (established_connections >= 0),

                listening_endpoints INTEGER NOT NULL
                    CHECK (listening_endpoints >= 0),

                public_remote_endpoints INTEGER NOT NULL
                    CHECK (public_remote_endpoints >= 0),

                unique_processes INTEGER NOT NULL
                    CHECK (unique_processes >= 0),

                created_at TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS network_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,

                snapshot_id INTEGER NOT NULL,

                observation_hash TEXT NOT NULL,

                observed_at TEXT NOT NULL,

                address_family TEXT NOT NULL
                    CHECK (
                        address_family IN ('IPv4', 'IPv6')
                    ),

                protocol TEXT NOT NULL
                    CHECK (
                        protocol IN ('TCP', 'UDP')
                    ),

                local_ip TEXT NOT NULL,

                local_port INTEGER NOT NULL
                    CHECK (
                        local_port BETWEEN 0 AND 65535
                    ),

                remote_ip TEXT,

                remote_port INTEGER
                    CHECK (
                        remote_port BETWEEN 0 AND 65535
                    ),

                local_ip_type TEXT NOT NULL,

                remote_ip_type TEXT NOT NULL,

                status TEXT NOT NULL,

                endpoint_type TEXT NOT NULL,

                pid INTEGER
                    CHECK (pid >= 0),

                process_name TEXT,

                process_created_at TEXT,

                process_resolution_status TEXT NOT NULL,

                FOREIGN KEY (snapshot_id)
                    REFERENCES network_snapshots(id)
                    ON DELETE CASCADE,

                UNIQUE (
                    snapshot_id,
                    observation_hash
                )
            );

            CREATE INDEX IF NOT EXISTS
                idx_network_snapshots_time
            ON network_snapshots(collected_at);

            CREATE INDEX IF NOT EXISTS
                idx_network_observations_time
            ON network_observations(observed_at);

            CREATE INDEX IF NOT EXISTS
                idx_network_observations_snapshot
            ON network_observations(snapshot_id);

            CREATE INDEX IF NOT EXISTS
                idx_network_observations_remote_ip
            ON network_observations(remote_ip);

            CREATE INDEX IF NOT EXISTS
                idx_network_observations_process
            ON network_observations(process_name);

            CREATE INDEX IF NOT EXISTS
                idx_network_observations_protocol
            ON network_observations(protocol);

            CREATE INDEX IF NOT EXISTS
                idx_network_observations_pid
            ON network_observations(pid);

            COMMIT;
        """)


def normalize_network_record(record):
    """Validate a network observation before storage."""

    if not isinstance(record, dict):
        raise ValueError(
            "Network observation must be a dictionary."
        )

    protocol = record.get("protocol")

    if protocol not in VALID_PROTOCOLS:
        raise ValueError("Unsupported network protocol.")

    address_family = record.get("address_family")

    if address_family not in VALID_ADDRESS_FAMILIES:
        raise ValueError("Unsupported address family.")

    local_ip = normalize_ip(
        record.get("local_ip"),
        address_family,
    )

    if local_ip is None:
        raise ValueError("Local IP address is required.")

    local_port = validate_integer(
        record.get("local_port"),
        "Local port",
        0,
        65535,
    )

    remote_ip = normalize_ip(
        record.get("remote_ip"),
        address_family,
    )

    remote_port = record.get("remote_port")

    if remote_port is not None:
        remote_port = validate_integer(
            remote_port,
            "Remote port",
            0,
            65535,
        )

    if (remote_ip is None) != (remote_port is None):
        raise ValueError(
            "Remote IP and port must both be present "
            "or both be absent."
        )

    pid = record.get("pid")

    if pid is not None:
        pid = validate_integer(
            pid,
            "Process ID",
            0,
            4294967295,
        )

    process_created_at = record.get(
        "process_created_at"
    )

    if process_created_at is not None:
        process_created_at = normalize_timestamp(
            process_created_at
        )

    return {
        "observed_at": normalize_timestamp(
            record.get("timestamp")
        ),
        "address_family": address_family,
        "protocol": protocol,
        "local_ip": local_ip,
        "local_port": local_port,
        "remote_ip": remote_ip,
        "remote_port": remote_port,
        "local_ip_type": normalize_text(
            record.get("local_ip_type"),
            "Local IP type",
        ) or "UNKNOWN",
        "remote_ip_type": normalize_text(
            record.get("remote_ip_type"),
            "Remote IP type",
        ) or "UNKNOWN",
        "status": normalize_text(
            record.get("status"),
            "Connection status",
        ) or "NONE",
        "endpoint_type": normalize_text(
            record.get("endpoint_type"),
            "Endpoint type",
        ) or "UNKNOWN",
        "pid": pid,
        "process_name": normalize_text(
            record.get("process_name"),
            "Process name",
            maximum=1024,
        ),
        "process_created_at": process_created_at,
        "process_resolution_status": normalize_text(
            record.get("process_resolution_status"),
            "Process resolution status",
        ) or "UNKNOWN",
    }


def create_observation_hash(record):
    """Create an identity for an observation in a snapshot."""

    identity = {
        "address_family": record["address_family"],
        "protocol": record["protocol"],
        "local_ip": record["local_ip"],
        "local_port": record["local_port"],
        "remote_ip": record["remote_ip"],
        "remote_port": record["remote_port"],
        "status": record["status"],
        "pid": record["pid"],
        "process_created_at": record["process_created_at"],
    }

    return create_hash(identity)


def save_network_snapshot(
    records,
    invalid_records=0,
    snapshot_key=None,
    collected_at=None,
    db_path=DEFAULT_DB_PATH,
    *,
    _connection=None,
):
    """Save a complete network snapshot atomically."""

    validate_integer(
        invalid_records,
        "Invalid record count",
        0,
        2147483647,
    )

    if not isinstance(records, (list, tuple)):
        raise ValueError(
            "Network records must be a list or tuple."
        )

    if len(records) > MAX_SNAPSHOT_ENDPOINTS:
        raise ValueError(
            "Network snapshot exceeds the endpoint limit."
        )

    if snapshot_key is None:
        snapshot_key = uuid4().hex

    snapshot_key = normalize_text(
        snapshot_key,
        "Snapshot key",
        maximum=128,
    )

    if not snapshot_key or not snapshot_key.strip():
        raise ValueError("Snapshot key cannot be empty.")

    normalized_records = {}

    for record in records:
        normalized = normalize_network_record(record)

        observation_hash = create_observation_hash(
            normalized
        )

        normalized_records.setdefault(
            observation_hash,
            normalized,
        )

    observations = list(
        normalized_records.values()
    )

    if collected_at is None:
        if observations:
            collected_at = min(
                record["observed_at"]
                for record in observations
            )
        else:
            collected_at = utc_timestamp()

    collected_at = normalize_timestamp(collected_at)

    total_endpoints = len(observations)

    tcp_endpoints = sum(
        record["protocol"] == "TCP"
        for record in observations
    )

    udp_endpoints = sum(
        record["protocol"] == "UDP"
        for record in observations
    )

    established_connections = sum(
        record["status"] == "ESTABLISHED"
        for record in observations
    )

    listening_endpoints = sum(
        record["status"] == "LISTEN"
        for record in observations
    )

    public_remote_endpoints = sum(
        record["remote_ip_type"] == "PUBLIC"
        for record in observations
    )

    unique_processes = len({
        record["pid"]
        for record in observations
        if record["pid"] is not None
        and record["pid"] > 0
    })

    if _connection is None:
        initialize_network_database(db_path)
    elif not _connection.in_transaction:
        raise ValueError("Shared connection requires an active transaction.")

    with (database_connection(db_path) if _connection is None
          else nullcontext(_connection)) as connection:

        if _connection is None:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE")

        existing = connection.execute("""
            SELECT id
            FROM network_snapshots
            WHERE snapshot_key = ?
        """, (snapshot_key,)).fetchone()

        if existing is not None:
            return {
                "snapshot_id": existing["id"],
                "snapshot_key": snapshot_key,
                "saved_observations": 0,
                "duplicate_observations": 0,
                "duplicate_snapshot": True,
            }

        cursor = connection.execute("""
            INSERT INTO network_snapshots (
                snapshot_key,
                collected_at,
                total_endpoints,
                invalid_records,
                tcp_endpoints,
                udp_endpoints,
                established_connections,
                listening_endpoints,
                public_remote_endpoints,
                unique_processes
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            snapshot_key,
            collected_at,
            total_endpoints,
            invalid_records,
            tcp_endpoints,
            udp_endpoints,
            established_connections,
            listening_endpoints,
            public_remote_endpoints,
            unique_processes,
        ))

        snapshot_id = cursor.lastrowid

        rows = []

        for observation_hash, record in (
            normalized_records.items()
        ):
            rows.append((
                snapshot_id,
                observation_hash,
                record["observed_at"],
                record["address_family"],
                record["protocol"],
                record["local_ip"],
                record["local_port"],
                record["remote_ip"],
                record["remote_port"],
                record["local_ip_type"],
                record["remote_ip_type"],
                record["status"],
                record["endpoint_type"],
                record["pid"],
                record["process_name"],
                record["process_created_at"],
                record["process_resolution_status"],
            ))

        connection.executemany("""
            INSERT INTO network_observations (
                snapshot_id,
                observation_hash,
                observed_at,
                address_family,
                protocol,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                local_ip_type,
                remote_ip_type,
                status,
                endpoint_type,
                pid,
                process_name,
                process_created_at,
                process_resolution_status
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?
            )
        """, rows)

    return {
        "snapshot_id": snapshot_id,
        "snapshot_key": snapshot_key,
        "saved_observations": total_endpoints,
        "duplicate_observations": (
            len(records) - total_endpoints
        ),
        "duplicate_snapshot": False,
    }


def get_recent_network_snapshots(
    limit=10,
    db_path=DEFAULT_DB_PATH,
):
    """Retrieve recent network collection cycles."""

    validate_integer(
        limit,
        "Limit",
        1,
        MAX_QUERY_LIMIT,
    )

    initialize_network_database(db_path)

    with database_connection(db_path) as connection:

        rows = connection.execute("""
            SELECT *
            FROM network_snapshots
            ORDER BY collected_at DESC, id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [dict(row) for row in rows]


def get_network_observations(
    limit=100,
    offset=0,
    protocol=None,
    process_name=None,
    remote_ip=None,
    snapshot_id=None,
    db_path=DEFAULT_DB_PATH,
):
    """Retrieve network observations with optional filters."""

    validate_integer(
        limit,
        "Limit",
        1,
        MAX_QUERY_LIMIT,
    )

    validate_integer(
        offset,
        "Offset",
        0,
        2147483647,
    )

    conditions = []
    parameters = []

    if protocol is not None:

        if protocol not in VALID_PROTOCOLS:
            raise ValueError("Unsupported protocol.")

        conditions.append("protocol = ?")
        parameters.append(protocol)

    if process_name is not None:

        process_name = normalize_text(
            process_name,
            "Process name",
            maximum=1024,
        )

        conditions.append("process_name = ?")
        parameters.append(process_name)

    if remote_ip is not None:

        if not isinstance(remote_ip, str):
            raise ValueError("Remote IP must be text.")

        remote_ip = str(
            ipaddress.ip_address(remote_ip)
        )

        conditions.append("remote_ip = ?")
        parameters.append(remote_ip)

    if snapshot_id is not None:

        validate_integer(
            snapshot_id,
            "Snapshot ID",
            1,
            9223372036854775807,
        )

        conditions.append("snapshot_id = ?")
        parameters.append(snapshot_id)

    query = """
        SELECT *
        FROM network_observations
    """

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += """
        ORDER BY observed_at DESC, id DESC
        LIMIT ? OFFSET ?
    """

    parameters.extend([limit, offset])

    initialize_network_database(db_path)

    with database_connection(db_path) as connection:

        rows = connection.execute(
            query,
            parameters,
        ).fetchall()

    return [dict(row) for row in rows]


def get_network_database_summary(
    db_path=DEFAULT_DB_PATH,
):
    """Return historical network storage statistics."""

    initialize_network_database(db_path)

    with database_connection(db_path) as connection:

        connection.execute("BEGIN")

        snapshots = connection.execute("""
            SELECT COUNT(*) AS total
            FROM network_snapshots
        """).fetchone()["total"]

        observations = connection.execute("""
            SELECT COUNT(*) AS total
            FROM network_observations
        """).fetchone()["total"]

        unique_remote_ips = connection.execute("""
            SELECT COUNT(DISTINCT remote_ip) AS total
            FROM network_observations
            WHERE remote_ip IS NOT NULL
        """).fetchone()["total"]

        unique_applications = connection.execute("""
            SELECT COUNT(DISTINCT process_name) AS total
            FROM network_observations
            WHERE process_name IS NOT NULL
        """).fetchone()["total"]

        latest = connection.execute("""
            SELECT *
            FROM network_snapshots
            ORDER BY collected_at DESC, id DESC
            LIMIT 1
        """).fetchone()

    return {
        "total_snapshots": snapshots,
        "total_observations": observations,
        "unique_remote_ips": unique_remote_ips,
        "unique_applications": unique_applications,
        "latest_snapshot": (
            dict(latest)
            if latest is not None
            else None
        ),
    }


def cleanup_network_history(
    retention_days=DEFAULT_RETENTION_DAYS,
    max_observations=DEFAULT_MAX_OBSERVATIONS,
    max_snapshots=DEFAULT_MAX_SNAPSHOTS,
    db_path=DEFAULT_DB_PATH,
    now=None,
):
    """Remove expired network history and enforce row limits."""

    validate_integer(
        retention_days,
        "Retention days",
        1,
        3650,
    )

    validate_integer(
        max_observations,
        "Maximum observations",
        1,
        10000000,
    )

    validate_integer(
        max_snapshots,
        "Maximum snapshots",
        1,
        10000000,
    )

    if now is None:
        now = datetime.now(timezone.utc)

    now = datetime.fromisoformat(
        normalize_timestamp(now)
    )

    cutoff = normalize_timestamp(
        now - timedelta(days=retention_days)
    )

    initialize_network_database(db_path)

    with database_connection(db_path) as connection:

        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN IMMEDIATE")

        before_snapshots = connection.execute("""
            SELECT COUNT(*) AS total
            FROM network_snapshots
        """).fetchone()["total"]

        before_observations = connection.execute("""
            SELECT COUNT(*) AS total
            FROM network_observations
        """).fetchone()["total"]

        connection.execute("""
            DELETE FROM network_snapshots
            WHERE collected_at < ?
        """, (cutoff,))

        connection.execute("""
            DELETE FROM network_snapshots
            WHERE id IN (
                SELECT id
                FROM network_snapshots
                ORDER BY collected_at DESC, id DESC
                LIMIT -1 OFFSET ?
            )
        """, (max_snapshots,))

        snapshots = connection.execute("""
            SELECT id, total_endpoints
            FROM network_snapshots
            ORDER BY collected_at DESC, id DESC
        """).fetchall()

        retained_observations = 0
        remove_ids = []
        limit_reached = False

        for snapshot in snapshots:

            proposed_total = (
                retained_observations
                + snapshot["total_endpoints"]
            )

            if (
                limit_reached
                or proposed_total > max_observations
            ):
                limit_reached = True
                remove_ids.append((snapshot["id"],))

            else:
                retained_observations = proposed_total

        connection.executemany("""
            DELETE FROM network_snapshots
            WHERE id = ?
        """, remove_ids)

        after_snapshots = connection.execute("""
            SELECT COUNT(*) AS total
            FROM network_snapshots
        """).fetchone()["total"]

        after_observations = connection.execute("""
            SELECT COUNT(*) AS total
            FROM network_observations
        """).fetchone()["total"]

    return {
        "retention_days": retention_days,
        "cutoff": cutoff,
        "deleted_snapshots": (
            before_snapshots - after_snapshots
        ),
        "deleted_observations": (
            before_observations - after_observations
        ),
        "remaining_snapshots": after_snapshots,
        "remaining_observations": after_observations,
    }


def main():
    """Run a safe standalone network database demonstration."""

    import json
    from pathlib import Path
    from tempfile import TemporaryDirectory

    from app.network_collector import (
        collect_network_connections,
    )

    from app.process_resolver import (
        enrich_network_records,
    )

    print("=" * 70)
    print("ALLAMSEC - NETWORK DATABASE TEST")
    print("=" * 70)

    try:
        with TemporaryDirectory() as directory:

            db_path = (
                Path(directory) / "network_test.db"
            )

            print("\nUsing temporary test database.")

            initialize_network_database(db_path)

            records, invalid = (
                collect_network_connections()
            )

            enriched = enrich_network_records(records)

            result = save_network_snapshot(
                enriched,
                invalid_records=invalid,
                db_path=db_path,
            )

            print("\nSNAPSHOT STORAGE RESULT")
            print("-" * 70)

            print(json.dumps(result, indent=4))

            duplicate = save_network_snapshot(
                enriched,
                invalid_records=invalid,
                snapshot_key=result["snapshot_key"],
                db_path=db_path,
            )

            print("\nDUPLICATE SNAPSHOT TEST")
            print("-" * 70)

            print(json.dumps(duplicate, indent=4))

            summary = get_network_database_summary(
                db_path
            )

            print("\nNETWORK DATABASE SUMMARY")
            print("-" * 70)

            print(json.dumps(summary, indent=4))

            print("\nRECENT NETWORK OBSERVATIONS")
            print("-" * 70)

            observations = get_network_observations(
                limit=3,
                db_path=db_path,
            )

            print(json.dumps(observations, indent=4))

            cleanup = cleanup_network_history(
                db_path=db_path
            )

            print("\nRETENTION CHECK")
            print("-" * 70)

            print(json.dumps(cleanup, indent=4))

            if not duplicate["duplicate_snapshot"]:
                raise RuntimeError(
                    "Duplicate snapshot test failed."
                )

            if summary["total_snapshots"] != 1:
                raise RuntimeError(
                    "Unexpected snapshot count."
                )

            if (
                summary["total_observations"]
                != result["saved_observations"]
            ):
                raise RuntimeError(
                    "Observation count mismatch."
                )

    except (
        RuntimeError,
        ValueError,
        OSError,
        sqlite3.Error,
    ) as exc:

        print(f"\nERROR: {exc}")
        return 1

    print("\nTemporary database removed.")
    print("Network database test completed successfully.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
