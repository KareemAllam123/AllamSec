"""Atomic persistence of a network collection and its lifecycle changes."""
from app.paths import DEFAULT_DB_PATH
from app.connection_tracker import ConnectionTracker
from database.db_manager import database_connection
from database.network_db_manager import (
    initialize_network_database, save_network_snapshot,
    normalize_timestamp, utc_timestamp, validate_integer,
)
from database.connection_db_manager import (
    initialize_connection_database, save_lifecycle_batch,
)


def save_network_cycle(tracker, records, *, collected_at=None,
                       invalid_records=0, complete=True,
                       db_path=DEFAULT_DB_PATH):
    """Commit observations and tracker changes together; reject stale writers.

    The caller must exclusively own the tracker instance during this call.
    An incomplete collection must not mark absent endpoints as missing.
    """
    if not isinstance(tracker, ConnectionTracker):
        raise ValueError("A ConnectionTracker instance is required.")
    validate_integer(invalid_records, "Invalid record count", 0, 2147483647)
    if type(complete) is not bool:
        raise ValueError("complete must be a boolean.")
    timestamp = normalize_timestamp(
        utc_timestamp() if collected_at is None else collected_at
    )
    previous = tracker.export_state()
    initialize_network_database(db_path)
    initialize_connection_database(db_path)
    try:
        with database_connection(db_path) as connection:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE")
            state = connection.execute(
                "SELECT last_snapshot_at FROM network_lifecycle_state WHERE id = 1"
            ).fetchone()
            persisted = state["last_snapshot_at"] if state else None
            if persisted != previous["last_snapshot_at"]:
                raise ValueError("Tracker state is stale; restore before collecting.")
            result = tracker.process_snapshot(
                records=records, collected_at=timestamp,
                complete=complete and invalid_records == 0,
            )
            raw = save_network_snapshot(
                records, invalid_records=invalid_records,
                snapshot_key="cycle:" + timestamp, collected_at=timestamp,
                db_path=db_path, _connection=connection,
            )
            if raw["duplicate_snapshot"]:
                raise ValueError("Network cycle already exists.")
            changes = [item for field in (
                "new_lifecycles", "updated_lifecycles",
                "missing_lifecycles", "closed_lifecycles",
            ) for item in result[field]]
            lifecycle = save_lifecycle_batch(
                changes, timestamp, db_path=db_path, _connection=connection,
            )
    except BaseException:
        tracker.restore_state(lifecycles=previous["lifecycles"],
                              last_snapshot_at=previous["last_snapshot_at"])
        raise
    return {"tracking": result, "network_storage": raw,
            "lifecycle_storage": lifecycle}
