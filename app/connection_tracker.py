"""Network connection lifecycle tracking for AllamSec."""

from datetime import datetime, timezone
from uuid import uuid4

from database.db_manager import create_hash

from database.network_db_manager import (
    normalize_network_record,
    normalize_timestamp,
    validate_integer,
    MAX_SNAPSHOT_ENDPOINTS,
)


DEFAULT_MISSING_TOLERANCE = 2
DEFAULT_MAX_MONITORING_GAP = 180

ACTIVE = "ACTIVE"
MISSING = "MISSING"
CLOSED = "CLOSED"


def create_connection_identity(record):
    """Create a stable identity for a network endpoint.

    TCP status and observation timestamps are excluded
    because they can change during a connection's lifetime.
    """

    identity = {
        "address_family": record["address_family"],
        "protocol": record["protocol"],
        "local_ip": record["local_ip"],
        "local_port": record["local_port"],
        "remote_ip": record["remote_ip"],
        "remote_port": record["remote_port"],
        "pid": record["pid"],
        "process_created_at": record.get(
            "process_created_at"
        ),
    }

    return create_hash(identity)


def calculate_observed_duration(first_seen, last_seen):
    """Calculate the observed duration in seconds."""

    first = datetime.fromisoformat(
        normalize_timestamp(first_seen)
    )

    last = datetime.fromisoformat(
        normalize_timestamp(last_seen)
    )

    if last < first:
        raise ValueError(
            "Last observation cannot precede "
            "the first observation."
        )

    return round(
        (last - first).total_seconds(),
        6,
    )


def create_lifecycle(record, observed_at):
    """Create a new network endpoint lifecycle."""

    return {
        "lifecycle_id": uuid4().hex,
        "connection_identity": (
            create_connection_identity(record)
        ),
        "address_family": record["address_family"],
        "protocol": record["protocol"],
        "local_ip": record["local_ip"],
        "local_port": record["local_port"],
        "remote_ip": record["remote_ip"],
        "remote_port": record["remote_port"],
        "local_ip_type": record["local_ip_type"],
        "remote_ip_type": record["remote_ip_type"],
        "endpoint_type": record["endpoint_type"],
        "pid": record["pid"],
        "process_name": record.get("process_name"),
        "process_created_at": record.get(
            "process_created_at"
        ),
        "process_resolution_status": record.get(
            "process_resolution_status",
            "UNKNOWN",
        ),
        "initial_status": record["status"],
        "current_status": record["status"],
        "lifecycle_status": ACTIVE,
        "first_seen": observed_at,
        "last_seen": observed_at,
        "missing_since": None,
        "closed_at": None,
        "observed_duration_seconds": 0.0,
        "observation_count": 1,
        "consecutive_missing": 0,
        "status_change_count": 0,
    }


def update_lifecycle(lifecycle, record, observed_at):
    """Update an existing lifecycle without modifying input."""

    updated = dict(lifecycle)

    if observed_at < updated["last_seen"]:
        raise ValueError(
            "Observations must be processed "
            "in chronological order."
        )

    if updated["current_status"] != record["status"]:
        updated["status_change_count"] += 1

    updated["current_status"] = record["status"]
    updated["endpoint_type"] = record["endpoint_type"]
    updated["local_ip_type"] = record["local_ip_type"]
    updated["remote_ip_type"] = record["remote_ip_type"]

    if record.get("process_name"):
        updated["process_name"] = record["process_name"]

    updated["process_resolution_status"] = record.get(
        "process_resolution_status",
        "UNKNOWN",
    )

    updated["last_seen"] = observed_at
    updated["lifecycle_status"] = ACTIVE
    updated["missing_since"] = None
    updated["closed_at"] = None
    updated["consecutive_missing"] = 0
    updated["observation_count"] += 1

    updated["observed_duration_seconds"] = (
        calculate_observed_duration(
            updated["first_seen"],
            observed_at,
        )
    )

    return updated


def mark_lifecycle_missing(
    lifecycle,
    observed_at,
    missing_tolerance,
):
    """Record an endpoint missing from a complete snapshot."""

    updated = dict(lifecycle)

    updated["consecutive_missing"] += 1

    if updated["missing_since"] is None:
        updated["missing_since"] = observed_at

    if (
        updated["consecutive_missing"]
        >= missing_tolerance
    ):
        updated["lifecycle_status"] = CLOSED
        updated["closed_at"] = observed_at
    else:
        updated["lifecycle_status"] = MISSING

    return updated


class ConnectionTracker:
    """Track network endpoint lifecycles across snapshots."""

    def __init__(
        self,
        missing_tolerance=DEFAULT_MISSING_TOLERANCE,
        max_monitoring_gap=DEFAULT_MAX_MONITORING_GAP,
    ):
        self.missing_tolerance = validate_integer(
            missing_tolerance,
            "Missing tolerance",
            1,
            100,
        )

        self.max_monitoring_gap = validate_integer(
            max_monitoring_gap,
            "Maximum monitoring gap",
            1,
            86400,
        )

        self._active = {}
        self._last_snapshot_at = None

    def restore_state(
        self,
        lifecycles,
        last_snapshot_at,
    ):
        """Restore validated open lifecycle state."""

        from database.connection_db_manager import (
            normalize_lifecycle,
        )

        if not isinstance(lifecycles, (list, tuple)):
            raise ValueError(
                "Lifecycles must be a list or tuple."
            )

        if last_snapshot_at is None:
            if lifecycles:
                raise ValueError(
                    "Open lifecycles require a snapshot timestamp."
                )

            self._active = {}
            self._last_snapshot_at = None
            return

        snapshot_time = normalize_timestamp(
            last_snapshot_at
        )

        restored = {}
        lifecycle_ids = set()

        for item in lifecycles:

            lifecycle = normalize_lifecycle(item)

            if lifecycle["lifecycle_status"] not in (
                ACTIVE,
                MISSING,
            ):
                raise ValueError(
                    "Only open lifecycles can be restored."
                )

            identity = lifecycle["connection_identity"]
            lifecycle_id = lifecycle["lifecycle_id"]

            if identity in restored:
                raise ValueError(
                    "Duplicate connection identity."
                )

            if lifecycle_id in lifecycle_ids:
                raise ValueError(
                    "Duplicate lifecycle ID."
                )

            if lifecycle["last_seen"] > snapshot_time:
                raise ValueError(
                    "Lifecycle observation exceeds snapshot time."
                )

            missing_since = lifecycle["missing_since"]

            if (
                missing_since is not None
                and missing_since > snapshot_time
            ):
                raise ValueError(
                    "Missing timestamp exceeds snapshot time."
                )

            restored[identity] = lifecycle
            lifecycle_ids.add(lifecycle_id)

        self._active = restored
        self._last_snapshot_at = snapshot_time

    def export_state(self):
        """Return an independent copy of tracker state."""

        return {
            "lifecycles": self.get_active_lifecycles(),
            "last_snapshot_at": self._last_snapshot_at,
        }

    def reset_state(self):
        """Clear in-memory tracking state."""

        self._active = {}
        self._last_snapshot_at = None

    @property
    def last_snapshot_at(self):
        """Return the most recent processed snapshot time."""

        return self._last_snapshot_at

    def get_active_lifecycles(self):
        """Return copies of currently tracked lifecycles."""

        return [
            dict(lifecycle)
            for lifecycle in self._active.values()
        ]

    def process_snapshot(
        self,
        records,
        collected_at=None,
        complete=True,
    ):
        """Process a successful network snapshot.

        Incomplete snapshots can update observed endpoints,
        but cannot establish that an absent endpoint closed.

        Failed collections must not call this method.
        """

        if type(complete) is not bool:
            raise ValueError(
                "Complete must be a boolean."
            )

        if not isinstance(records, (list, tuple)):
            raise ValueError(
                "Records must be a list or tuple."
            )

        if len(records) > MAX_SNAPSHOT_ENDPOINTS:
            raise ValueError(
                "Snapshot exceeds the endpoint limit."
            )

        if collected_at is None:
            collected_at = datetime.now(timezone.utc)

        observed_at = normalize_timestamp(collected_at)

        if (
            self._last_snapshot_at is not None
            and observed_at <= self._last_snapshot_at
        ):
            raise ValueError(
                "Snapshot timestamp must be newer "
                "than the previous snapshot."
            )

        # Validate every record before changing tracker state.
        normalized_records = [
            normalize_network_record(record)
            for record in records
        ]

        observations = {}
        duplicate_observations = 0

        for record in normalized_records:
            identity = create_connection_identity(record)

            if identity in observations:
                duplicate_observations += 1
                continue

            observations[identity] = record

        # Work on a copy so failures do not partially
        # modify the existing tracker state.
        next_active = {
            identity: dict(lifecycle)
            for identity, lifecycle
            in self._active.items()
        }

        new_lifecycles = []
        updated_lifecycles = []
        missing_lifecycles = []
        closed_lifecycles = []
        recovered_lifecycles = []

        monitoring_gap_detected = False
        monitoring_gap_seconds = 0.0
        interrupted_connections = 0

        if self._last_snapshot_at is not None:

            monitoring_gap_seconds = (
                calculate_observed_duration(
                    self._last_snapshot_at,
                    observed_at,
                )
            )

            monitoring_gap_detected = (
                monitoring_gap_seconds
                > self.max_monitoring_gap
            )

        if monitoring_gap_detected:

            for existing in next_active.values():

                interrupted = dict(existing)

                interrupted["lifecycle_status"] = CLOSED

                if interrupted["missing_since"] is None:
                    interrupted["missing_since"] = observed_at

                interrupted["closed_at"] = observed_at

                interrupted["consecutive_missing"] = max(
                    1,
                    interrupted["consecutive_missing"],
                )

                closed_lifecycles.append(interrupted)

                interrupted_connections += 1

            next_active.clear()

        for identity, record in observations.items():

            existing = next_active.get(identity)

            if existing is None:
                lifecycle = create_lifecycle(
                    record,
                    observed_at,
                )

                next_active[identity] = lifecycle

                new_lifecycles.append(
                    dict(lifecycle)
                )

                continue

            was_missing = (
                existing["lifecycle_status"] == MISSING
            )

            lifecycle = update_lifecycle(
                existing,
                record,
                observed_at,
            )

            next_active[identity] = lifecycle

            updated_lifecycles.append(
                dict(lifecycle)
            )

            if was_missing:
                recovered_lifecycles.append(
                    dict(lifecycle)
                )

        if complete:
            for identity in list(next_active):

                if identity in observations:
                    continue

                lifecycle = mark_lifecycle_missing(
                    next_active[identity],
                    observed_at,
                    self.missing_tolerance,
                )

                if lifecycle["lifecycle_status"] == CLOSED:
                    closed_lifecycles.append(
                        dict(lifecycle)
                    )

                    del next_active[identity]

                else:
                    next_active[identity] = lifecycle

                    missing_lifecycles.append(
                        dict(lifecycle)
                    )

        self._active = next_active
        self._last_snapshot_at = observed_at

        return {
            "collected_at": observed_at,
            "complete": complete,
            "monitoring_gap_detected": (
                monitoring_gap_detected
            ),
            "monitoring_gap_seconds": (
                monitoring_gap_seconds
            ),
            "interrupted_connections": (
                interrupted_connections
            ),
            "total_observations": len(records),
            "unique_observations": len(observations),
            "duplicate_observations": (
                duplicate_observations
            ),
            "new_connections": len(new_lifecycles),
            "updated_connections": len(
                updated_lifecycles
            ),
            "missing_connections": len(
                missing_lifecycles
            ),
            "closed_connections": len(
                closed_lifecycles
            ),
            "recovered_connections": len(
                recovered_lifecycles
            ),
            "active_connections": sum(
                lifecycle["lifecycle_status"] == ACTIVE
                for lifecycle in self._active.values()
            ),
            "pending_missing_connections": sum(
                lifecycle["lifecycle_status"] == MISSING
                for lifecycle in self._active.values()
            ),
            "new_lifecycles": new_lifecycles,
            "updated_lifecycles": updated_lifecycles,
            "missing_lifecycles": missing_lifecycles,
            "closed_lifecycles": closed_lifecycles,
            "recovered_lifecycles": recovered_lifecycles,
        }

    def get_summary(self):
        """Return current lifecycle tracking statistics."""

        active = [
            lifecycle
            for lifecycle in self._active.values()
            if lifecycle["lifecycle_status"] == ACTIVE
        ]

        missing = [
            lifecycle
            for lifecycle in self._active.values()
            if lifecycle["lifecycle_status"] == MISSING
        ]

        return {
            "tracked_endpoints": len(self._active),
            "active_connections": len(active),
            "missing_connections": len(missing),
            "tcp_endpoints": sum(
                item["protocol"] == "TCP"
                for item in active
            ),
            "udp_endpoints": sum(
                item["protocol"] == "UDP"
                for item in active
            ),
            "established_connections": sum(
                item["protocol"] == "TCP"
                and item["current_status"] == "ESTABLISHED"
                for item in active
            ),
            "listening_endpoints": sum(
                item["current_status"] == "LISTEN"
                for item in active
            ),
            "public_remote_endpoints": sum(
                item["remote_ip_type"] == "PUBLIC"
                for item in active
            ),
            "unique_remote_ips": len({
                item["remote_ip"]
                for item in active
                if item["remote_ip"]
            }),
            "unique_applications": len({
                item["process_name"]
                for item in active
                if item["process_name"]
            }),
            "last_snapshot_at": self._last_snapshot_at,
        }


def main():
    """Run a standalone live connection tracking test."""

    import json
    import time

    from app.network_collector import (
        collect_network_connections,
    )

    from app.process_resolver import (
        enrich_network_records,
    )

    tracker = ConnectionTracker()

    print("=" * 70)
    print("ALLAMSEC - CONNECTION LIFECYCLE TRACKING")
    print("=" * 70)

    print("\nRunning five network snapshots.")
    print("Collection interval: 5 seconds")
    print("Missing tolerance: 2 complete snapshots")
    print("No database changes will be made.")

    try:
        for cycle in range(1, 6):

            print(f"\nSNAPSHOT {cycle}/5")
            print("-" * 70)

            collected_at = datetime.now(timezone.utc)

            try:
                records, invalid = (
                    collect_network_connections()
                )

                enriched = enrich_network_records(
                    records
                )

                result = tracker.process_snapshot(
                    enriched,
                    collected_at=collected_at,
                    complete=(invalid == 0),
                )

            except (
                RuntimeError,
                OSError,
                ValueError,
            ) as exc:
                print(f"Collection failed: {exc}")
                print("Existing lifecycle states preserved.")

                if cycle < 5:
                    time.sleep(5)

                continue

            print(
                f"Observed endpoints: "
                f"{result['unique_observations']}"
            )

            print(
                f"Invalid records: {invalid}"
            )

            print(
                f"New connections: "
                f"{result['new_connections']}"
            )

            print(
                f"Updated connections: "
                f"{result['updated_connections']}"
            )

            print(
                f"Missing connections: "
                f"{result['missing_connections']}"
            )

            print(
                f"Closed connections: "
                f"{result['closed_connections']}"
            )

            print(
                f"Recovered connections: "
                f"{result['recovered_connections']}"
            )

            print(
                f"Active endpoints: "
                f"{result['active_connections']}"
            )

            if cycle < 5:
                time.sleep(5)

    except KeyboardInterrupt:
        print("\nTracking stopped by user.")

    print("\nFINAL TRACKING SUMMARY")
    print("-" * 70)

    print(json.dumps(
        tracker.get_summary(),
        indent=4,
    ))

    print("\nSAMPLE TRACKED ENDPOINTS")
    print("-" * 70)

    lifecycles = sorted(
        tracker.get_active_lifecycles(),
        key=lambda item: (
            -item["observed_duration_seconds"]
        ),
    )

    print(json.dumps(
        lifecycles[:3],
        indent=4,
    ))

    if tracker.last_snapshot_at is None:
        print("\nNo successful snapshots collected.")
        return 1

    print("\nConnection tracking test completed.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())