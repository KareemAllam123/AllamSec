"""Persistent network monitoring health for AllamSec."""

import json
import logging
import math
import os
import time

from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import uuid4

from app.paths import DEFAULT_DB_PATH

from app.network_retention import (
    default_retention_statistics,
)


LOGGER = logging.getLogger(__name__)

SCHEMA_VERSION = 1

LIVE_STATES = frozenset({
    "starting",
    "collecting",
    "active",
    "degraded",
    "error",
})

PERSISTED_STATES = LIVE_STATES | {"stopped", "failed"}

MAX_STATUS_BYTES = 262144

COUNTER_FIELDS = (
    "attempted_cycles",
    "completed_cycles",
    "failed_cycles",
    "consecutive_errors",
    "total_observations",
    "total_invalid_records",
    "total_new_connections",
    "total_closed_connections",
    "recovery_count",
)


def utc_now():
    """Return the current UTC timestamp."""

    return datetime.now(timezone.utc).isoformat()


def get_network_status_path(db_path=DEFAULT_DB_PATH):
    """Return the status file associated with a database."""

    database = Path(db_path).expanduser().resolve()

    return database.with_name(
        database.name + ".network-status.json"
    )


def default_network_status():
    """Return an independent default health state."""

    return {
        "schema_version": SCHEMA_VERSION,
        "session_id": None,
        "process_id": None,
        "collector_status": "inactive",
        "message": "Network monitoring has not started.",
        "interval_seconds": 10.0,
        "started_at": None,
        "updated_at": None,
        "stopped_at": None,
        "last_successful_collection": None,
        "last_failed_collection": None,
        "attempted_cycles": 0,
        "completed_cycles": 0,
        "failed_cycles": 0,
        "consecutive_errors": 0,
        "total_observations": 0,
        "total_invalid_records": 0,
        "total_new_connections": 0,
        "total_closed_connections": 0,
        "recovery_count": 0,
        "last_recovery_at": None,
        "last_error": None,
        "last_cycle_duration_seconds": None,
        "last_cycle": None,
        "retention": default_retention_statistics(),
    }


def parse_timestamp(value):
    """Validate and parse a timezone-aware timestamp."""

    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string.")

    timestamp = datetime.fromisoformat(value)

    if timestamp.tzinfo is None:
        raise ValueError("Timestamp must include a timezone.")

    return timestamp.astimezone(timezone.utc)


def validate_retention_statistics(statistics):
    """Validate persistent retention health information."""

    if not isinstance(statistics, dict):
        raise ValueError("Retention statistics must be an object.")

    expected = default_retention_statistics()

    if set(statistics) != set(expected):
        raise ValueError("Invalid retention statistics fields.")

    state = statistics["cleanup_status"]

    if state not in {"idle", "running", "success", "error"}:
        raise ValueError("Invalid retention cleanup status.")

    counter_fields = (
        "attempted_cleanups",
        "completed_cleanups",
        "failed_cleanups",
        "consecutive_errors",
        "total_deleted_snapshots",
        "total_deleted_observations",
        "total_deleted_lifecycles",
    )

    for field in counter_fields:
        value = statistics[field]

        if type(value) is not int or value < 0:
            raise ValueError(
                f"Invalid retention counter: {field}"
            )

    attempted = statistics["attempted_cleanups"]
    completed = statistics["completed_cleanups"]
    failed = statistics["failed_cleanups"]
    consecutive = statistics["consecutive_errors"]

    if completed + failed > attempted:
        raise ValueError("Inconsistent retention counters.")

    if consecutive > failed:
        raise ValueError("Inconsistent retention error counters.")

    if state == "idle" and attempted != 0:
        raise ValueError("Idle retention has attempted cleanups.")

    if state == "running":
        if completed + failed + 1 != attempted:
            raise ValueError("Invalid running retention counters.")

    if state in {"success", "error"}:
        if completed + failed != attempted:
            raise ValueError("Incomplete retention counters.")

    if state == "success":
        if completed < 1 or consecutive != 0:
            raise ValueError("Invalid successful retention state.")

    if state == "error":
        if failed < 1 or consecutive < 1:
            raise ValueError("Invalid retention failure state.")

    for field in (
        "last_attempt_at",
        "last_success_at",
        "last_failure_at",
    ):
        value = statistics[field]

        if value is not None:
            parse_timestamp(value)

    if attempted and statistics["last_attempt_at"] is None:
        raise ValueError("Missing retention attempt timestamp.")

    if completed and statistics["last_success_at"] is None:
        raise ValueError("Missing retention success timestamp.")

    if failed and statistics["last_failure_at"] is None:
        raise ValueError("Missing retention failure timestamp.")

    error = statistics["last_error"]

    if error is not None:
        if not isinstance(error, str) or len(error) > 1024:
            raise ValueError("Invalid retention error message.")

    if state == "error" and not error:
        raise ValueError("Missing retention error message.")

    if state == "success" and error is not None:
        raise ValueError("Unexpected retention error message.")

    duration = statistics["last_duration_seconds"]

    if duration is not None:
        if (
            type(duration) not in (int, float)
            or not math.isfinite(duration)
            or duration < 0
        ):
            raise ValueError("Invalid retention duration.")

    for field in (
        "last_network_cleanup",
        "last_lifecycle_cleanup",
    ):
        result = statistics[field]

        if result is None:
            continue

        if not isinstance(result, dict):
            raise ValueError("Invalid retention cleanup result.")

        for key, value in result.items():
            if not isinstance(key, str) or len(key) > 128:
                raise ValueError("Invalid cleanup result field.")

            if value is None:
                continue

            if type(value) is int and value >= 0:
                continue

            if isinstance(value, str) and len(value) <= 1024:
                continue

            raise ValueError(
                f"Invalid cleanup result value: {key}"
            )

    return deepcopy(statistics)


def validate_status(status):
    """Validate persisted network monitoring health."""

    if not isinstance(status, dict):
        raise ValueError("Network status must be an object.")

    expected = default_network_status()

    # Older version 1 status files did not contain retention.
    # Normalize them without modifying the original object.
    if set(status) == set(expected) - {"retention"}:
        status = deepcopy(status)
        status["retention"] = default_retention_statistics()

    if set(status) != set(expected):
        raise ValueError("Invalid network status fields.")

    if (
        type(status["schema_version"]) is not int
        or status["schema_version"] != SCHEMA_VERSION
    ):
        raise ValueError("Unsupported network status version.")

    if status["collector_status"] not in PERSISTED_STATES:
        raise ValueError("Invalid network collector status.")

    session_id = status["session_id"]

    if (
        not isinstance(session_id, str)
        or len(session_id) != 32
        or any(
            character not in "0123456789abcdef"
            for character in session_id
        )
    ):
        raise ValueError("Invalid monitoring session ID.")

    process_id = status["process_id"]

    if type(process_id) is not int or process_id < 1:
        raise ValueError("Invalid monitoring process ID.")

    interval = status["interval_seconds"]

    if (
        type(interval) not in (int, float)
        or not math.isfinite(interval)
        or not 1 <= interval <= 86400
    ):
        raise ValueError("Invalid monitoring interval.")

    for field in COUNTER_FIELDS:
        value = status[field]

        if type(value) is not int or value < 0:
            raise ValueError(
                f"Invalid network status counter: {field}"
            )

    if (
        status["completed_cycles"] + status["failed_cycles"]
        > status["attempted_cycles"]
    ):
        raise ValueError("Inconsistent monitoring counters.")

    if status["consecutive_errors"] > status["failed_cycles"]:
        raise ValueError("Inconsistent error counters.")

    if status["recovery_count"] > status["completed_cycles"]:
        raise ValueError("Inconsistent recovery counters.")

    for field in (
        "started_at",
        "updated_at",
        "stopped_at",
        "last_successful_collection",
        "last_failed_collection",
        "last_recovery_at",
    ):
        value = status[field]

        if value is not None:
            parse_timestamp(value)

    started = parse_timestamp(status["started_at"])
    updated = parse_timestamp(status["updated_at"])

    if updated < started:
        raise ValueError("Invalid status timestamp order.")

    if status["collector_status"] in {"stopped", "failed"}:
        if status["stopped_at"] is None:
            raise ValueError("Missing shutdown timestamp.")
    elif status["stopped_at"] is not None:
        raise ValueError("Unexpected shutdown timestamp.")

    if status["stopped_at"] is not None:
        stopped = parse_timestamp(status["stopped_at"])

        if not started <= stopped <= updated:
            raise ValueError("Invalid shutdown timestamp.")

    message = status["message"]

    if (
        not isinstance(message, str)
        or not message
        or len(message) > 1024
    ):
        raise ValueError("Invalid status message.")

    error = status["last_error"]

    if error is not None:
        if not isinstance(error, str) or len(error) > 1024:
            raise ValueError("Invalid monitoring error.")

    duration = status["last_cycle_duration_seconds"]

    if duration is not None:
        if (
            type(duration) not in (int, float)
            or not math.isfinite(duration)
            or duration < 0
        ):
            raise ValueError("Invalid cycle duration.")

    cycle = status["last_cycle"]

    if cycle is not None and not isinstance(cycle, dict):
        raise ValueError("Invalid last cycle information.")

    status = deepcopy(status)

    status["retention"] = validate_retention_statistics(
        status["retention"]
    )

    return status


def read_network_status(db_path=DEFAULT_DB_PATH):
    """Read network status without creating or changing files."""

    path = get_network_status_path(db_path)

    try:
        with path.open("rb") as status_file:
            content = status_file.read(MAX_STATUS_BYTES + 1)

        if len(content) > MAX_STATUS_BYTES:
            raise ValueError("Network status file is too large.")

        status = json.loads(content.decode("utf-8"))

        return validate_status(status)

    except FileNotFoundError:
        return default_network_status()

    except (
        OSError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
    ):
        status = default_network_status()

        status["collector_status"] = "unknown"
        status["message"] = (
            "Network monitoring status could not be read."
        )

        return status


def write_network_status(
    status,
    db_path=DEFAULT_DB_PATH,
):
    """Atomically persist validated network monitoring health."""

    status = validate_status(status)

    content = json.dumps(
        status,
        indent=4,
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    if len(content) > MAX_STATUS_BYTES:
        raise ValueError("Network status exceeds size limit.")

    path = get_network_status_path(db_path)

    path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = None

    try:
        with NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=".network-status-",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:

            temporary_path = Path(temporary_file.name)

            temporary_file.write(content)
            temporary_file.flush()

            os.fsync(temporary_file.fileno())

        for attempt in range(5):
            try:
                os.replace(temporary_path, path)
                break

            except PermissionError:
                if attempt == 4:
                    raise

                time.sleep(0.1)

    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)

            except OSError:
                LOGGER.warning(
                    "Unable to remove temporary network status file."
                )

    return status


class NetworkMonitoringStatus:
    """Manage health for one exclusively owned monitor session."""

    def __init__(self, monitor_lock, db_path=DEFAULT_DB_PATH):
        self.monitor_lock = monitor_lock

        self.db_path = Path(
            db_path
        ).expanduser().resolve()

        from app.monitor_lock import get_monitor_lock_path

        if monitor_lock.lock_path != get_monitor_lock_path(
            self.db_path
        ):
            raise ValueError(
                "Monitor lock does not match the database."
            )

        self._status = None

    @property
    def session_id(self):
        """Return the current health session ID."""

        if self._status is None:
            return None

        return self._status["session_id"]

    def _require_ownership(self):
        """Require exclusive monitoring ownership."""

        if not self.monitor_lock.acquired:
            raise RuntimeError(
                "Monitoring ownership is required "
                "to update network health."
            )

    def _publish(self, status):
        """Persist health without interrupting network collection."""

        self._require_ownership()

        status = validate_status(status)

        self._status = status

        try:
            write_network_status(
                status,
                db_path=self.db_path,
            )

        except (OSError, ValueError):
            LOGGER.warning(
                "Unable to persist network monitoring health.",
                exc_info=True,
            )

            return False

        return True

    def start(self, interval_seconds):
        """Initialize a new monitoring health session."""

        self._require_ownership()

        timestamp = utc_now()

        status = default_network_status()

        status.update({
            "session_id": uuid4().hex,
            "process_id": os.getpid(),
            "collector_status": "starting",
            "message": "Initializing network monitoring.",
            "interval_seconds": interval_seconds,
            "started_at": timestamp,
            "updated_at": timestamp,
        })

        return self._publish(status)

    def update(self, collector_status, message, statistics=None):
        """Publish the current monitoring state and counters."""

        self._require_ownership()

        if self._status is None:
            raise RuntimeError(
                "Network health session has not started."
            )

        if self._status["collector_status"] in {
            "stopped",
            "failed",
        }:
            raise RuntimeError(
                "Network health session has already ended."
            )

        status = deepcopy(self._status)

        previous_errors = status["consecutive_errors"]

        timestamp = utc_now()

        status["collector_status"] = collector_status
        status["message"] = message
        status["updated_at"] = timestamp

        if statistics is not None:
            for field in (
                "attempted_cycles",
                "completed_cycles",
                "failed_cycles",
                "consecutive_errors",
                "total_observations",
                "total_invalid_records",
                "total_new_connections",
                "total_closed_connections",
                "last_successful_collection",
                "last_failed_collection",
                "last_cycle_duration_seconds",
            ):
                if field in statistics:
                    status[field] = statistics[field]

            if "last_error" in statistics:
                error = statistics["last_error"]

                status["last_error"] = (
                    "Network collection failed. Check monitoring logs."
                    if error is not None
                    else None
                )

            if "retention" in statistics:
                status["retention"] = (
                    validate_retention_statistics(
                        statistics["retention"]
                    )
                )

            if "last_cycle" in statistics:
                status["last_cycle"] = deepcopy(
                    statistics["last_cycle"]
                )

        if (
            previous_errors > 0
            and status["consecutive_errors"] == 0
            and collector_status in {"active", "degraded"}
        ):
            status["recovery_count"] += 1
            status["last_recovery_at"] = timestamp

        if collector_status in {"stopped", "failed"}:
            status["stopped_at"] = timestamp

        return self._publish(status)

    def get_status(self):
        """Return an independent copy of current session health."""

        if self._status is None:
            return default_network_status()

        return deepcopy(self._status)


def get_network_monitoring_health(
    db_path=DEFAULT_DB_PATH,
    session_id=None,
    now=None,
):
    """Return dashboard-ready network monitoring health."""

    status = read_network_status(db_path)

    if (
        session_id is not None
        and status["session_id"] != session_id
    ):
        status = default_network_status()

    status["is_stale"] = False
    status["heartbeat_age_seconds"] = None
    status["heartbeat_timeout_seconds"] = max(
        120.0,
        status["interval_seconds"] * 3,
    )

    if status["collector_status"] not in LIVE_STATES:
        return status

    if now is None:
        now = datetime.now(timezone.utc)

    if (
        not isinstance(now, datetime)
        or now.tzinfo is None
    ):
        raise ValueError(
            "Current time must be a timezone-aware datetime."
        )

    updated = parse_timestamp(status["updated_at"])

    age = (
        now.astimezone(timezone.utc) - updated
    ).total_seconds()

    if age < -5:
        status["collector_status"] = "unknown"
        status["message"] = (
            "Network status contains a future timestamp."
        )

        return status

    age = max(0.0, age)

    status["heartbeat_age_seconds"] = round(age, 3)

    if age > status["heartbeat_timeout_seconds"]:
        status["collector_status"] = "stale"
        status["is_stale"] = True
        status["message"] = (
            "Network monitoring has not reported recently."
        )

    return status


if __name__ == "__main__":
    print(
        json.dumps(
            get_network_monitoring_health(),
            indent=4,
        )
    )
