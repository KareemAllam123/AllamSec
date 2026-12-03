"""Persistent network lifecycle storage for AllamSec."""

from contextlib import nullcontext

import json
import math
import re

from datetime import datetime, timedelta, timezone

from app.paths import DEFAULT_DB_PATH

from app.connection_tracker import (
    ACTIVE,
    MISSING,
    CLOSED,
    create_connection_identity,
    calculate_observed_duration,
)

from database.db_manager import database_connection

from database.network_db_manager import (
    normalize_network_record,
    normalize_timestamp,
    validate_integer,
)


DEFAULT_LIFECYCLE_RETENTION_DAYS = 30
DEFAULT_MAX_CLOSED_LIFECYCLES = 100000

MAX_QUERY_LIMIT = 1000
MAX_BATCH_LIFECYCLES = 200000

LIFECYCLE_STATUSES = (
    ACTIVE,
    MISSING,
    CLOSED,
)

LIFECYCLE_FIELDS = (
    "lifecycle_id",
    "connection_identity",
    "address_family",
    "protocol",
    "local_ip",
    "local_port",
    "remote_ip",
    "remote_port",
    "local_ip_type",
    "remote_ip_type",
    "endpoint_type",
    "pid",
    "process_name",
    "process_created_at",
    "process_resolution_status",
    "initial_status",
    "current_status",
    "lifecycle_status",
    "first_seen",
    "last_seen",
    "missing_since",
    "closed_at",
    "observed_duration_seconds",
    "observation_count",
    "consecutive_missing",
    "status_change_count",
)


def initialize_connection_database(
    db_path=DEFAULT_DB_PATH,
):
    """Create lifecycle storage without modifying existing tables."""

    with database_connection(db_path) as connection:

        connection.executescript("""
            CREATE TABLE IF NOT EXISTS network_lifecycles (
                lifecycle_id TEXT PRIMARY KEY,
                connection_identity TEXT NOT NULL,

                address_family TEXT NOT NULL,
                protocol TEXT NOT NULL,

                local_ip TEXT NOT NULL,
                local_port INTEGER NOT NULL,

                remote_ip TEXT,
                remote_port INTEGER,

                local_ip_type TEXT NOT NULL,
                remote_ip_type TEXT NOT NULL,
                endpoint_type TEXT NOT NULL,

                pid INTEGER,
                process_name TEXT,
                process_created_at TEXT,
                process_resolution_status TEXT NOT NULL,

                initial_status TEXT NOT NULL,
                current_status TEXT NOT NULL,

                lifecycle_status TEXT NOT NULL
                    CHECK (
                        lifecycle_status IN (
                            'ACTIVE',
                            'MISSING',
                            'CLOSED'
                        )
                    ),

                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                missing_since TEXT,
                closed_at TEXT,

                observed_duration_seconds REAL NOT NULL
                    CHECK (
                        observed_duration_seconds >= 0
                    ),

                observation_count INTEGER NOT NULL
                    CHECK (observation_count >= 1),

                consecutive_missing INTEGER NOT NULL
                    CHECK (consecutive_missing >= 0),

                status_change_count INTEGER NOT NULL
                    CHECK (status_change_count >= 0),

                created_at TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP,

                updated_at TEXT NOT NULL
                    DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS
                idx_lifecycle_identity
            ON network_lifecycles(
                connection_identity
            );

            CREATE INDEX IF NOT EXISTS
                idx_lifecycle_status
            ON network_lifecycles(
                lifecycle_status
            );

            CREATE INDEX IF NOT EXISTS
                idx_lifecycle_last_seen
            ON network_lifecycles(
                last_seen DESC
            );

            CREATE INDEX IF NOT EXISTS
                idx_lifecycle_process
            ON network_lifecycles(
                process_name
            );

            CREATE INDEX IF NOT EXISTS
                idx_lifecycle_remote_ip
            ON network_lifecycles(
                remote_ip
            );

            CREATE INDEX IF NOT EXISTS
                idx_lifecycle_protocol
            ON network_lifecycles(
                protocol
            );

            CREATE INDEX IF NOT EXISTS
                idx_lifecycle_closed_at
            ON network_lifecycles(
                closed_at
            );

            CREATE UNIQUE INDEX IF NOT EXISTS
                idx_lifecycle_open_identity
            ON network_lifecycles(
                connection_identity
            )
            WHERE lifecycle_status IN (
                'ACTIVE',
                'MISSING'
            );

            CREATE TABLE IF NOT EXISTS
                network_lifecycle_state (
                    id INTEGER PRIMARY KEY
                        CHECK (id = 1),

                    last_snapshot_at TEXT NOT NULL
                );
        """)


def validate_lifecycle_id(value):
    """Validate a UUID-style lifecycle identifier."""

    if not isinstance(value, str):
        raise ValueError(
            "Lifecycle ID must be text."
        )

    if re.fullmatch(r"[0-9a-f]{32}", value) is None:
        raise ValueError(
            "Invalid lifecycle ID."
        )

    return value


def validate_connection_identity(value):
    """Validate a SHA-256 connection identity."""

    if not isinstance(value, str):
        raise ValueError(
            "Connection identity must be text."
        )

    if re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError(
            "Invalid connection identity."
        )

    return value


def normalize_optional_timestamp(value):
    """Normalize a timestamp when one is available."""

    if value is None:
        return None

    return normalize_timestamp(value)


def normalize_lifecycle(lifecycle):
    """Validate and normalize a lifecycle before storage."""

    if not isinstance(lifecycle, dict):
        raise ValueError(
            "Lifecycle must be a dictionary."
        )

    missing_fields = [
        field
        for field in LIFECYCLE_FIELDS
        if field not in lifecycle
    ]

    if missing_fields:
        raise ValueError(
            "Missing lifecycle fields: "
            + ", ".join(missing_fields)
        )

    normalized = {
        field: lifecycle[field]
        for field in LIFECYCLE_FIELDS
    }

    normalized["lifecycle_id"] = (
        validate_lifecycle_id(
            normalized["lifecycle_id"]
        )
    )

    normalized["connection_identity"] = (
        validate_connection_identity(
            normalized["connection_identity"]
        )
    )

    status = normalized["lifecycle_status"]

    if status not in LIFECYCLE_STATUSES:
        raise ValueError(
            "Invalid lifecycle status."
        )

    # Reuse existing network record validation.

    network_record = normalize_network_record({
        "timestamp": normalized["last_seen"],
        "address_family": normalized["address_family"],
        "protocol": normalized["protocol"],
        "local_ip": normalized["local_ip"],
        "local_port": normalized["local_port"],
        "remote_ip": normalized["remote_ip"],
        "remote_port": normalized["remote_port"],
        "local_ip_type": normalized["local_ip_type"],
        "remote_ip_type": normalized["remote_ip_type"],
        "endpoint_type": normalized["endpoint_type"],
        "pid": normalized["pid"],
        "process_name": normalized["process_name"],
        "process_created_at": (
            normalized["process_created_at"]
        ),
        "process_resolution_status": (
            normalized["process_resolution_status"]
        ),
        "status": normalized["current_status"],
    })

    for field in (
        "address_family",
        "protocol",
        "local_ip",
        "local_port",
        "remote_ip",
        "remote_port",
        "local_ip_type",
        "remote_ip_type",
        "endpoint_type",
        "pid",
        "process_name",
        "process_created_at",
        "process_resolution_status",
    ):
        normalized[field] = network_record[field]

    normalized["current_status"] = (
        network_record["status"]
    )

    initial_status = normalized["initial_status"]

    if (
        not isinstance(initial_status, str)
        or not initial_status
        or len(initial_status) > 256
    ):
        raise ValueError(
            "Invalid initial connection status."
        )

    expected_identity = create_connection_identity(
        network_record
    )

    if (
        normalized["connection_identity"]
        != expected_identity
    ):
        raise ValueError(
            "Connection identity does not match "
            "endpoint information."
        )

    normalized["first_seen"] = normalize_timestamp(
        normalized["first_seen"]
    )

    normalized["last_seen"] = normalize_timestamp(
        normalized["last_seen"]
    )

    normalized["missing_since"] = (
        normalize_optional_timestamp(
            normalized["missing_since"]
        )
    )

    normalized["closed_at"] = (
        normalize_optional_timestamp(
            normalized["closed_at"]
        )
    )

    first_seen = normalized["first_seen"]
    last_seen = normalized["last_seen"]
    missing_since = normalized["missing_since"]
    closed_at = normalized["closed_at"]

    if last_seen < first_seen:
        raise ValueError(
            "Last seen cannot precede first seen."
        )

    if (
        missing_since is not None
        and missing_since < last_seen
    ):
        raise ValueError(
            "Missing time cannot precede last seen."
        )

    if (
        closed_at is not None
        and (
            missing_since is None
            or closed_at < missing_since
        )
    ):
        raise ValueError(
            "Invalid lifecycle closure timestamp."
        )

    for field, minimum in (
        ("observation_count", 1),
        ("consecutive_missing", 0),
        ("status_change_count", 0),
    ):
        normalized[field] = validate_integer(
            normalized[field],
            field,
            minimum,
            2147483647,
        )

    if (
        normalized["status_change_count"]
        >= normalized["observation_count"]
    ):
        raise ValueError(
            "Status changes exceed observations."
        )

    duration = normalized[
        "observed_duration_seconds"
    ]

    if (
        type(duration) not in (int, float)
        or not math.isfinite(duration)
        or duration < 0
    ):
        raise ValueError(
            "Invalid observed duration."
        )

    expected_duration = calculate_observed_duration(
        first_seen,
        last_seen,
    )

    if not math.isclose(
        duration,
        expected_duration,
        rel_tol=0,
        abs_tol=0.000001,
    ):
        raise ValueError(
            "Observed duration does not match timestamps."
        )

    normalized["observed_duration_seconds"] = (
        expected_duration
    )

    if status == ACTIVE:
        if (
            missing_since is not None
            or closed_at is not None
            or normalized["consecutive_missing"] != 0
        ):
            raise ValueError(
                "Active lifecycle contains missing "
                "or closure information."
            )

    elif status == MISSING:
        if (
            missing_since is None
            or closed_at is not None
            or normalized["consecutive_missing"] < 1
        ):
            raise ValueError(
                "Invalid missing lifecycle state."
            )

    elif status == CLOSED:
        if (
            missing_since is None
            or closed_at is None
            or normalized["consecutive_missing"] < 1
        ):
            raise ValueError(
                "Invalid closed lifecycle state."
            )

    return normalized


def get_lifecycle_event_time(lifecycle):
    """Return the latest state-related timestamp."""

    return (
        lifecycle["closed_at"]
        or lifecycle["missing_since"]
        or lifecycle["last_seen"]
    )


def _save_lifecycle(connection, lifecycle):
    """Insert or update one validated lifecycle."""

    existing = connection.execute("""
        SELECT *
        FROM network_lifecycles
        WHERE lifecycle_id = ?
    """, (
        lifecycle["lifecycle_id"],
    )).fetchone()

    if existing is not None:

        existing = dict(existing)

        if all(
            existing[field] == lifecycle[field]
            for field in LIFECYCLE_FIELDS
        ):
            return "unchanged"

        for field in (
            "connection_identity",
            "first_seen",
            "initial_status",
        ):
            if existing[field] != lifecycle[field]:
                raise ValueError(
                    f"Cannot change lifecycle {field}."
                )

        if existing["lifecycle_status"] == CLOSED:
            raise ValueError(
                "A closed lifecycle cannot be modified."
            )

        if (
            get_lifecycle_event_time(lifecycle)
            < get_lifecycle_event_time(existing)
        ):
            raise ValueError(
                "Cannot overwrite newer lifecycle data."
            )

        for field in (
            "last_seen",
            "observation_count",
            "status_change_count",
            "observed_duration_seconds",
        ):
            if lifecycle[field] < existing[field]:
                raise ValueError(
                    f"Lifecycle {field} cannot decrease."
                )

        if (
            existing["lifecycle_status"] == MISSING
            and lifecycle["lifecycle_status"]
            in (MISSING, CLOSED)
            and lifecycle["consecutive_missing"]
            < existing["consecutive_missing"]
        ):
            raise ValueError(
                "Missing counter cannot decrease "
                "without recovery."
            )

    columns = ", ".join(LIFECYCLE_FIELDS)

    placeholders = ", ".join(
        "?" for _ in LIFECYCLE_FIELDS
    )

    updates = ", ".join(
        f"{field} = excluded.{field}"
        for field in LIFECYCLE_FIELDS
        if field != "lifecycle_id"
    )

    connection.execute(
        f"""
        INSERT INTO network_lifecycles (
            {columns}
        )
        VALUES ({placeholders})
        ON CONFLICT(lifecycle_id)
        DO UPDATE SET
            {updates},
            updated_at = CURRENT_TIMESTAMP
        """,
        tuple(
            lifecycle[field]
            for field in LIFECYCLE_FIELDS
        ),
    )

    if existing is None:
        return "inserted"

    return "updated"


def save_lifecycle_batch(
    lifecycles,
    collected_at,
    db_path=DEFAULT_DB_PATH,
    *,
    _connection=None,
):
    """Persist lifecycle changes in one transaction."""

    if not isinstance(lifecycles, (list, tuple)):
        raise ValueError(
            "Lifecycles must be a list or tuple."
        )

    if len(lifecycles) > MAX_BATCH_LIFECYCLES:
        raise ValueError(
            "Lifecycle batch exceeds maximum size."
        )

    snapshot_time = normalize_timestamp(
        collected_at
    )

    normalized = [
        normalize_lifecycle(lifecycle)
        for lifecycle in lifecycles
    ]

    seen_ids = set()

    for lifecycle in normalized:

        lifecycle_id = lifecycle["lifecycle_id"]

        if lifecycle_id in seen_ids:
            raise ValueError(
                "Duplicate lifecycle ID in batch."
            )

        seen_ids.add(lifecycle_id)

        if (
            get_lifecycle_event_time(lifecycle)
            > snapshot_time
        ):
            raise ValueError(
                "Lifecycle event occurs after snapshot."
            )

    if _connection is None:
        initialize_connection_database(db_path)
    elif not _connection.in_transaction:
        raise ValueError("Shared connection requires an active transaction.")

    counts = {
        "inserted": 0,
        "updated": 0,
        "unchanged": 0,
    }

    with (database_connection(db_path) if _connection is None
          else nullcontext(_connection)) as connection:

        # Acquire the write lock before checking state.
        if _connection is None:
            connection.execute("BEGIN IMMEDIATE")

        state = connection.execute("""
            SELECT last_snapshot_at
            FROM network_lifecycle_state
            WHERE id = 1
        """).fetchone()

        if (
            state is not None
            and snapshot_time
            < state["last_snapshot_at"]
        ):
            raise ValueError(
                "Snapshot is older than stored state."
            )

        replay = (
            state is not None
            and snapshot_time
            == state["last_snapshot_at"]
        )

        # Save closures before newly opened lifecycles.
        normalized.sort(
            key=lambda item: (
                item["lifecycle_status"] != CLOSED
            )
        )

        for lifecycle in normalized:

            result = _save_lifecycle(
                connection,
                lifecycle,
            )

            if replay and result != "unchanged":
                raise ValueError(
                    "Snapshot replay contains "
                    "different lifecycle data."
                )

            counts[result] += 1

        connection.execute("""
            INSERT INTO network_lifecycle_state (
                id,
                last_snapshot_at
            )
            VALUES (1, ?)
            ON CONFLICT(id)
            DO UPDATE SET
                last_snapshot_at =
                    excluded.last_snapshot_at
        """, (snapshot_time,))

    return {
        "collected_at": snapshot_time,
        "inserted_lifecycles": counts["inserted"],
        "updated_lifecycles": counts["updated"],
        "unchanged_lifecycles": counts["unchanged"],
        "total_lifecycles": len(normalized),
    }


def save_tracking_result(
    result,
    db_path=DEFAULT_DB_PATH,
):
    """Persist changes produced by ConnectionTracker."""

    if not isinstance(result, dict):
        raise ValueError(
            "Tracking result must be a dictionary."
        )

    changes = []

    for field in (
        "new_lifecycles",
        "updated_lifecycles",
        "missing_lifecycles",
        "closed_lifecycles",
    ):
        items = result.get(field)

        if not isinstance(items, list):
            raise ValueError(
                f"Invalid tracking result field: {field}"
            )

        changes.extend(items)

    # Recovered lifecycles are already included
    # in updated_lifecycles.

    return save_lifecycle_batch(
        changes,
        collected_at=result.get("collected_at"),
        db_path=db_path,
    )


def get_lifecycles(
    limit=100,
    offset=0,
    lifecycle_status=None,
    protocol=None,
    process_name=None,
    db_path=DEFAULT_DB_PATH,
):
    """Retrieve lifecycle history with optional filters."""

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

    if lifecycle_status is not None:

        if lifecycle_status not in LIFECYCLE_STATUSES:
            raise ValueError(
                "Invalid lifecycle status filter."
            )

        conditions.append(
            "lifecycle_status = ?"
        )

        parameters.append(lifecycle_status)

    if protocol is not None:

        if protocol not in ("TCP", "UDP"):
            raise ValueError(
                "Invalid protocol filter."
            )

        conditions.append("protocol = ?")
        parameters.append(protocol)

    if process_name is not None:

        if (
            not isinstance(process_name, str)
            or not process_name
            or len(process_name) > 1024
        ):
            raise ValueError(
                "Invalid process name filter."
            )

        conditions.append("process_name = ?")
        parameters.append(process_name)

    where_clause = ""

    if conditions:
        where_clause = (
            "WHERE " + " AND ".join(conditions)
        )

    parameters.extend((limit, offset))

    initialize_connection_database(db_path)

    with database_connection(db_path) as connection:

        rows = connection.execute(
            f"""
            SELECT *
            FROM network_lifecycles
            {where_clause}
            ORDER BY
                last_seen DESC,
                lifecycle_id DESC
            LIMIT ? OFFSET ?
            """,
            parameters,
        ).fetchall()

    return [dict(row) for row in rows]


def load_open_lifecycles(
    db_path=DEFAULT_DB_PATH,
):
    """Load active and missing lifecycles for restoration."""

    initialize_connection_database(db_path)

    with database_connection(db_path) as connection:

        connection.execute("BEGIN")

        rows = connection.execute("""
            SELECT *
            FROM network_lifecycles
            WHERE lifecycle_status IN (
                'ACTIVE',
                'MISSING'
            )
            ORDER BY first_seen, lifecycle_id
        """).fetchall()

        state = connection.execute("""
            SELECT last_snapshot_at
            FROM network_lifecycle_state
            WHERE id = 1
        """).fetchone()

    return {
        "lifecycles": [
            normalize_lifecycle(dict(row))
            for row in rows
        ],
        "last_snapshot_at": (
            state["last_snapshot_at"]
            if state is not None
            else None
        ),
    }


def get_connection_database_summary(
    db_path=DEFAULT_DB_PATH,
):
    """Return aggregated lifecycle statistics."""

    initialize_connection_database(db_path)

    with database_connection(db_path) as connection:

        connection.execute("BEGIN")

        rows = connection.execute("""
            SELECT
                lifecycle_status,
                COUNT(*) AS total
            FROM network_lifecycles
            GROUP BY lifecycle_status
        """).fetchall()

        counts = {
            ACTIVE: 0,
            MISSING: 0,
            CLOSED: 0,
        }

        for row in rows:
            counts[row["lifecycle_status"]] = (
                row["total"]
            )

        metrics = connection.execute("""
            SELECT
                COUNT(DISTINCT remote_ip)
                    AS unique_remote_ips,

                COUNT(DISTINCT process_name)
                    AS unique_applications,

                COALESCE(
                    MAX(observed_duration_seconds),
                    0
                ) AS longest_observed_duration

            FROM network_lifecycles
        """).fetchone()

        state = connection.execute("""
            SELECT last_snapshot_at
            FROM network_lifecycle_state
            WHERE id = 1
        """).fetchone()

    return {
        "total_lifecycles": sum(counts.values()),
        "active_lifecycles": counts[ACTIVE],
        "missing_lifecycles": counts[MISSING],
        "closed_lifecycles": counts[CLOSED],
        "unique_remote_ips": (
            metrics["unique_remote_ips"]
        ),
        "unique_applications": (
            metrics["unique_applications"]
        ),
        "longest_observed_duration": (
            metrics["longest_observed_duration"]
        ),
        "last_snapshot_at": (
            state["last_snapshot_at"]
            if state is not None
            else None
        ),
    }


def cleanup_connection_history(
    retention_days=DEFAULT_LIFECYCLE_RETENTION_DAYS,
    max_closed_lifecycles=DEFAULT_MAX_CLOSED_LIFECYCLES,
    db_path=DEFAULT_DB_PATH,
    now=None,
):
    """Remove expired closed lifecycles.

    Active and missing lifecycles are preserved.
    """

    validate_integer(
        retention_days,
        "Retention days",
        1,
        3650,
    )

    validate_integer(
        max_closed_lifecycles,
        "Maximum closed lifecycles",
        1,
        10000000,
    )

    if now is None:
        now = datetime.now(timezone.utc)

    current_time = datetime.fromisoformat(
        normalize_timestamp(now)
    )

    cutoff = normalize_timestamp(
        current_time - timedelta(
            days=retention_days
        )
    )

    initialize_connection_database(db_path)

    with database_connection(db_path) as connection:

        connection.execute("BEGIN IMMEDIATE")

        expired = connection.execute("""
            DELETE FROM network_lifecycles
            WHERE lifecycle_status = 'CLOSED'
            AND closed_at < ?
        """, (cutoff,)).rowcount

        excess = connection.execute("""
            DELETE FROM network_lifecycles
            WHERE lifecycle_id IN (
                SELECT lifecycle_id
                FROM network_lifecycles
                WHERE lifecycle_status = 'CLOSED'
                ORDER BY
                    closed_at DESC,
                    lifecycle_id DESC
                LIMIT -1 OFFSET ?
            )
        """, (
            max_closed_lifecycles,
        )).rowcount

        remaining = connection.execute("""
            SELECT COUNT(*) AS total
            FROM network_lifecycles
        """).fetchone()["total"]

        remaining_closed = connection.execute("""
            SELECT COUNT(*) AS total
            FROM network_lifecycles
            WHERE lifecycle_status = 'CLOSED'
        """).fetchone()["total"]

    return {
        "retention_days": retention_days,
        "cutoff": cutoff,
        "deleted_expired": expired,
        "deleted_excess": excess,
        "deleted_lifecycles": expired + excess,
        "remaining_lifecycles": remaining,
        "remaining_closed_lifecycles": (
            remaining_closed
        ),
    }

def restore_connection_tracker(
    db_path=DEFAULT_DB_PATH,
    missing_tolerance=2,
    max_monitoring_gap=180,
):
    """Create a tracker using persisted lifecycle state."""

    from app.connection_tracker import ConnectionTracker

    tracker = ConnectionTracker(
        missing_tolerance=missing_tolerance,
        max_monitoring_gap=max_monitoring_gap,
    )

    state = load_open_lifecycles(
        db_path=db_path,
    )

    tracker.restore_state(
        lifecycles=state["lifecycles"],
        last_snapshot_at=state["last_snapshot_at"],
    )

    return tracker


def process_and_save_snapshot(
    tracker,
    records,
    collected_at=None,
    complete=True,
    db_path=DEFAULT_DB_PATH,
):
    """Process and persist a snapshot with failure recovery."""

    from app.connection_tracker import ConnectionTracker

    if not isinstance(tracker, ConnectionTracker):
        raise ValueError(
            "A ConnectionTracker instance is required."
        )

    previous_state = tracker.export_state()

    try:
        result = tracker.process_snapshot(
            records=records,
            collected_at=collected_at,
            complete=complete,
        )

        saved = save_tracking_result(
            result,
            db_path=db_path,
        )

    except Exception:
        tracker.restore_state(
            lifecycles=previous_state["lifecycles"],
            last_snapshot_at=previous_state[
                "last_snapshot_at"
            ],
        )

        raise

    return {
        "tracking": result,
        "storage": saved,
    }

def main():
    """Demonstrate persistent lifecycle storage safely."""

    from pathlib import Path
    from tempfile import TemporaryDirectory

    from app.connection_tracker import ConnectionTracker

    print("=" * 70)
    print("ALLAMSEC - CONNECTION DATABASE TEST")
    print("=" * 70)

    print("\nUsing temporary test database.")
    print("No production database changes will be made.")

    base_time = datetime.now(timezone.utc)

    record = {
        "timestamp": base_time.isoformat(),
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
        "process_created_at": base_time.isoformat(),
        "process_resolution_status": "RESOLVED",
    }

    tracker = ConnectionTracker()

    with TemporaryDirectory() as directory:

        db_path = (
            Path(directory) / "connection_test.db"
        )

        snapshots = [
            [record],
            [record],
            [],
            [],
            [record],
        ]

        for index, records in enumerate(snapshots):

            collected_at = (
                base_time
                + timedelta(seconds=index * 5)
            )

            current_records = [
                {
                    **item,
                    "timestamp": collected_at.isoformat(),
                }
                for item in records
            ]

            result = tracker.process_snapshot(
                current_records,
                collected_at=collected_at,
            )

            saved = save_tracking_result(
                result,
                db_path=db_path,
            )

            print(f"\nSNAPSHOT {index + 1}")
            print("-" * 70)

            print(json.dumps(
                saved,
                indent=4,
            ))

        print("\nDATABASE SUMMARY")
        print("-" * 70)

        summary = get_connection_database_summary(
            db_path
        )

        print(json.dumps(
            summary,
            indent=4,
        ))

        print("\nSTORED LIFECYCLES")
        print("-" * 70)

        print(json.dumps(
            get_lifecycles(db_path=db_path),
            indent=4,
        ))

        print("\nRESTORATION DATA")
        print("-" * 70)

        restoration = load_open_lifecycles(
            db_path
        )

        print(json.dumps({
            "open_lifecycles": len(
                restoration["lifecycles"]
            ),
            "last_snapshot_at": (
                restoration["last_snapshot_at"]
            ),
        }, indent=4))

        print("\nRETENTION CHECK")
        print("-" * 70)

        print(json.dumps(
            cleanup_connection_history(
                db_path=db_path,
                now=base_time + timedelta(seconds=25),
            ),
            indent=4,
        ))

        if (
            summary["total_lifecycles"] != 2
            or summary["active_lifecycles"] != 1
            or summary["closed_lifecycles"] != 1
            or len(restoration["lifecycles"]) != 1
        ):
            print("\nUnexpected lifecycle results.")
            return 1

    print("\nTemporary database removed.")
    print("Connection database test completed successfully.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
