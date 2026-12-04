"""Automatic network history retention for AllamSec."""

import logging
import time

from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

from app.config_manager import (
    DEFAULT_CONFIG,
    validate_network_monitoring,
)

from app.paths import DEFAULT_DB_PATH

from app.monitor_lock import get_monitor_lock_path

from database.network_db_manager import (
    cleanup_network_history,
)

from database.connection_db_manager import (
    cleanup_connection_history,
)


LOGGER = logging.getLogger(__name__)

DEFAULT_RETRY_SECONDS = 60


def utc_now():
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


def default_retention_statistics():
    """Return independent retention statistics."""

    return {
        "cleanup_status": "idle",
        "attempted_cleanups": 0,
        "completed_cleanups": 0,
        "failed_cleanups": 0,
        "consecutive_errors": 0,
        "last_attempt_at": None,
        "last_success_at": None,
        "last_failure_at": None,
        "last_error": None,
        "last_duration_seconds": None,
        "total_deleted_snapshots": 0,
        "total_deleted_observations": 0,
        "total_deleted_lifecycles": 0,
        "last_network_cleanup": None,
        "last_lifecycle_cleanup": None,
    }


class NetworkRetentionManager:
    """Manage scheduled network history cleanup."""

    def __init__(
        self,
        monitor_lock,
        db_path=DEFAULT_DB_PATH,
        settings=None,
        clock=None,
    ):
        self.db_path = Path(
            db_path
        ).expanduser().resolve()

        self.monitor_lock = monitor_lock

        if monitor_lock.lock_path != get_monitor_lock_path(
            self.db_path
        ):
            raise ValueError(
                "Retention lock does not match the database."
            )

        if settings is None:
            settings = DEFAULT_CONFIG["network_monitoring"]

        self._settings = validate_network_monitoring(
            settings
        )

        self._clock = (
            time.monotonic
            if clock is None
            else clock
        )

        if not callable(self._clock):
            raise ValueError(
                "Retention clock must be callable."
            )

        self._statistics = default_retention_statistics()

        # Run cleanup during the first scheduled check.
        self._next_cleanup_at = None

    def _require_ownership(self):
        """Require exclusive monitoring ownership."""

        if not self.monitor_lock.acquired:
            raise RuntimeError(
                "Monitoring ownership is required "
                "for automatic retention."
            )

    def get_statistics(self):
        """Return independent cleanup statistics."""

        return deepcopy(self._statistics)

    def get_settings(self):
        """Return independent retention settings."""

        return deepcopy(self._settings)

    def seconds_until_cleanup(self):
        """Return the remaining time before cleanup."""

        if self._next_cleanup_at is None:
            return 0.0

        return max(
            0.0,
            self._next_cleanup_at - self._clock(),
        )

    def is_due(self):
        """Determine whether scheduled cleanup is due."""

        return self.seconds_until_cleanup() == 0

    def run_if_due(self):
        """Run cleanup only when its scheduled time arrives."""

        self._require_ownership()

        if not self.is_due():
            return None

        return self.run_cleanup()

    def run_cleanup(self):
        """Clean network history and closed lifecycles."""

        self._require_ownership()

        started = self._clock()
        current_time = utc_now()

        statistics = self._statistics

        statistics["cleanup_status"] = "running"
        statistics["attempted_cleanups"] += 1
        statistics["last_attempt_at"] = (
            current_time.isoformat()
        )

        settings = self._settings

        network_result = None
        lifecycle_result = None

        try:
            network_result = cleanup_network_history(
                retention_days=settings["retention_days"],
                max_observations=settings["max_observations"],
                max_snapshots=settings["max_snapshots"],
                db_path=self.db_path,
                now=current_time,
            )

            statistics["last_network_cleanup"] = deepcopy(
                network_result
            )

            statistics["total_deleted_snapshots"] += (
                network_result["deleted_snapshots"]
            )

            statistics["total_deleted_observations"] += (
                network_result["deleted_observations"]
            )

            lifecycle_result = cleanup_connection_history(
                retention_days=settings["retention_days"],
                max_closed_lifecycles=(
                    settings["max_closed_lifecycles"]
                ),
                db_path=self.db_path,
                now=current_time,
            )

            statistics["last_lifecycle_cleanup"] = deepcopy(
                lifecycle_result
            )

            statistics["total_deleted_lifecycles"] += (
                lifecycle_result["deleted_lifecycles"]
            )

        except Exception:
            statistics["cleanup_status"] = "error"
            statistics["failed_cleanups"] += 1
            statistics["consecutive_errors"] += 1

            statistics["last_failure_at"] = (
                utc_now().isoformat()
            )

            statistics["last_error"] = (
                "Network retention failed. "
                "Check monitoring logs."
            )

            self._next_cleanup_at = (
                self._clock()
                + min(
                    DEFAULT_RETRY_SECONDS,
                    settings["cleanup_interval_seconds"],
                )
            )

            LOGGER.warning(
                "Network retention cleanup failed.",
                exc_info=True,
            )

            success = False

        else:
            statistics["cleanup_status"] = "success"
            statistics["completed_cleanups"] += 1
            statistics["consecutive_errors"] = 0

            statistics["last_success_at"] = (
                utc_now().isoformat()
            )

            statistics["last_error"] = None

            self._next_cleanup_at = (
                self._clock()
                + settings["cleanup_interval_seconds"]
            )

            success = True

        finally:
            statistics["last_duration_seconds"] = round(
                max(
                    0.0,
                    self._clock() - started,
                ),
                6,
            )

        return {
            "success": success,
            "network_cleanup": deepcopy(network_result),
            "lifecycle_cleanup": deepcopy(lifecycle_result),
            "statistics": self.get_statistics(),
        }
