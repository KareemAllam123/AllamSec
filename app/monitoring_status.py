"""Live monitoring health management for AllamSec."""

import json
import logging
import os
import time

from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

from app.paths import DATA_ROOT


logger = logging.getLogger("AllamSec")

STATUS_PATH = DATA_ROOT / "logs" / "monitoring_status.json"


def utc_now():
    """Return the current UTC timestamp."""

    return datetime.now(timezone.utc).isoformat()


def default_status():
    """Return the default monitoring state."""

    return {
        "session_id": None,
        "permission_granted": None,
        "permission_reason": "not_checked",
        "collector_status": "inactive",
        "message": "Monitoring has not started.",
        "interval_seconds": 60,
        "started_at": None,
        "updated_at": None,
        "last_successful_collection": None,
        "last_failed_collection": None,
        "completed_cycles": 0,
        "collection_errors": 0,
        "last_collected_events": 0,
        "last_saved_events": 0,
        "last_saved_alerts": 0,
        "total_saved_events": 0,
    }


def read_status():
    """Read the current monitoring state."""

    status = default_status()

    try:
        with STATUS_PATH.open(
            "r", encoding="utf-8"
        ) as status_file:

            saved_status = json.load(status_file)

        if isinstance(saved_status, dict):
            status.update(saved_status)

    except (OSError, ValueError):
        pass

    return status


def write_status(status):
    """Atomically save monitoring status."""

    STATUS_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    temporary_path = None

    try:
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=STATUS_PATH.parent,
            prefix="monitoring_status_",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:

            temporary_path = Path(
                temporary_file.name
            )

            json.dump(
                status,
                temporary_file,
                indent=4,
            )

        for attempt in range(5):
            try:
                os.replace(
                    temporary_path,
                    STATUS_PATH,
                )
                break

            except PermissionError:
                if attempt == 4:
                    raise

                time.sleep(0.1)

    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def initialize_status(
    session_id,
    permission,
    interval_seconds=60,
):
    """Initialize status for a new desktop session."""

    status = default_status()

    status.update({
        "session_id": session_id,
        "permission_granted": permission["allowed"],
        "permission_reason": permission["reason"],
        "collector_status": (
            "starting"
            if permission["allowed"]
            else "inactive"
        ),
        "message": (
            "Waiting for the first collection cycle."
            if permission["allowed"]
            else permission["message"]
        ),
        "interval_seconds": interval_seconds,
        "started_at": utc_now(),
        "updated_at": utc_now(),
    })

    write_status(status)

    return status


def update_status(session_id, **changes):
    """Update status for the current desktop session."""

    if not session_id:
        return

    try:
        status = read_status()

        if status["session_id"] != session_id:
            return

        status.update(changes)
        status["updated_at"] = utc_now()

        write_status(status)

    except OSError:
        logger.exception(
            "Unable to update monitoring status."
        )


def record_collection_success(
    session_id,
    results,
):
    """Record a successful collection cycle."""

    if not session_id:
        return

    status = read_status()

    if status["session_id"] != session_id:
        return

    update_status(
        session_id,
        collector_status="active",
        message="Windows event collection is operational.",
        last_successful_collection=utc_now(),
        completed_cycles=(
            status["completed_cycles"] + 1
        ),
        last_collected_events=results["collected_events"],
        last_saved_events=results["saved_events"],
        last_saved_alerts=results["saved_alerts"],
        total_saved_events=(
            status["total_saved_events"]
            + results["saved_events"]
        ),
    )


def record_collection_failure(session_id):
    """Record a failed collection cycle."""

    if not session_id:
        return

    status = read_status()

    if status["session_id"] != session_id:
        return

    update_status(
        session_id,
        collector_status="error",
        message=(
            "Windows event collection failed. "
            "Check the monitoring logs."
        ),
        last_failed_collection=utc_now(),
        collection_errors=(
            status["collection_errors"] + 1
        ),
    )


def get_monitoring_health(session_id=None):
    """Return monitoring health for the dashboard."""

    status = read_status()

    if (
        not session_id
        or status["session_id"] != session_id
    ):
        return default_status()

    status["dashboard_status"] = "online"

    updated_at = status.get("updated_at")

    if (
        updated_at
        and status["collector_status"]
        in ("active", "starting", "collecting", "error")
    ):
        try:
            updated = datetime.fromisoformat(
                updated_at
            )

            age = (
                datetime.now(timezone.utc) - updated
            ).total_seconds()

            timeout = max(
                120,
                status["interval_seconds"] * 3,
            )

            if age > timeout:
                status["collector_status"] = "stale"

                status["message"] = (
                    "The collector has not reported "
                    "its status recently."
                )

        except (ValueError, TypeError):
            status["collector_status"] = "unknown"

    return status


if __name__ == "__main__":
    print(
        json.dumps(
            read_status(),
            indent=4,
        )
    )