"""Continuous passive network monitoring engine for AllamSec."""

import argparse
import logging
import math
import threading
import time

from datetime import datetime, timezone

from app.paths import DEFAULT_DB_PATH, DEFAULT_CONFIG_PATH
from app.shutdown_control import ShutdownSignal

from app.config_manager import (
    load_config,
    get_network_monitoring_settings,
)
from app.network_collector import collect_network_connections
from app.process_resolver import enrich_network_records
from app.connection_tracker import ConnectionTracker

from app.network_retention import (
    NetworkRetentionManager,
    default_retention_statistics,
)

from app.config_manager import validate_network_monitoring

from app.network_monitoring_status import (
    NetworkMonitoringStatus,
)


from app.monitor_lock import (
    MonitorLock,
    MonitorAlreadyRunningError,
)

from database.connection_db_manager import (
    restore_connection_tracker,
)

from database.network_transaction_manager import (
    save_network_cycle,
)


LOGGER = logging.getLogger(__name__)

DEFAULT_INTERVAL_SECONDS = 30
DEFAULT_MISSING_TOLERANCE = 2
DEFAULT_MAX_MONITORING_GAP = 180


def validate_interval(value):
    """Validate the monitoring interval."""

    if type(value) not in (int, float):
        raise ValueError(
            "Monitoring interval must be numeric."
        )

    if not math.isfinite(value):
        raise ValueError(
            "Monitoring interval must be finite."
        )

    if not 1 <= value <= 86400:
        raise ValueError(
            "Monitoring interval must be between "
            "1 and 86400 seconds."
        )

    return float(value)


def validate_max_cycles(value):
    """Validate an optional monitoring cycle limit."""

    if value is None:
        return None

    if type(value) is not int or value < 1:
        raise ValueError(
            "Maximum cycles must be a positive integer."
        )

    return value


def utc_now():
    """Return the current UTC timestamp."""

    return datetime.now(timezone.utc)


class NetworkMonitor:
    """Collect and persist network observations continuously."""

    def __init__(
        self,
        db_path=DEFAULT_DB_PATH,
        interval_seconds=DEFAULT_INTERVAL_SECONDS,
        missing_tolerance=DEFAULT_MISSING_TOLERANCE,
        max_monitoring_gap=DEFAULT_MAX_MONITORING_GAP,
        collector=None,
        enricher=None,
        retention_settings=None,
        shutdown_signal=None,
    ):
        self.db_path = db_path

        self.interval_seconds = validate_interval(
            interval_seconds
        )

        # Validate tracker settings before starting.
        ConnectionTracker(
            missing_tolerance=missing_tolerance,
            max_monitoring_gap=max_monitoring_gap,
        )

        if max_monitoring_gap <= self.interval_seconds:
            raise ValueError(
                "Maximum monitoring gap must exceed "
                "the monitoring interval."
            )

        self.missing_tolerance = missing_tolerance
        self.max_monitoring_gap = max_monitoring_gap

        self.collector = (
            collect_network_connections
            if collector is None
            else collector
        )

        self.enricher = (
            enrich_network_records
            if enricher is None
            else enricher
        )

        if not callable(self.collector):
            raise TypeError("Collector must be callable.")

        if not callable(self.enricher):
            raise TypeError("Enricher must be callable.")

        self._stop_event = threading.Event()
        self._shutdown_signal = shutdown_signal
        self._run_guard = threading.Lock()
        self._monitor_lock = MonitorLock(db_path)

        self._retention_settings = (
            None
            if retention_settings is None
            else validate_network_monitoring(retention_settings)
        )

        self._retention = None

        self._health = NetworkMonitoringStatus(
            self._monitor_lock,
            db_path=self.db_path,
        )

        self._tracker = None

        self._running = False
        self._reset_statistics()

    def _reset_statistics(self):
        """Initialize session statistics."""

        self._statistics = {
            "started_at": None,
            "stopped_at": None,
            "attempted_cycles": 0,
            "completed_cycles": 0,
            "failed_cycles": 0,
            "consecutive_errors": 0,
            "total_observations": 0,
            "total_invalid_records": 0,
            "total_new_connections": 0,
            "total_closed_connections": 0,
            "last_successful_collection": None,
            "last_failed_collection": None,
            "last_error": None,
            "last_cycle_duration_seconds": None,
            "last_cycle": None,
        }

    @property
    def running(self):
        """Return whether the monitoring session is active."""

        return self._running

    def request_stop(self):
        """Request cooperative monitoring shutdown."""

        self._stop_event.set()

    def _shutdown_requested(self):
        """Check local and externally managed shutdown requests."""

        if self._stop_event.is_set():
            return True

        if (
            self._shutdown_signal is not None
            and self._shutdown_signal.is_set()
        ):
            self._stop_event.set()
            return True

        return False

    def _wait_for_shutdown(self, timeout):
        """Wait interruptibly without abandoning local stop requests."""

        if self._shutdown_signal is None:
            return self._stop_event.wait(timeout)

        deadline = time.monotonic() + timeout

        while not self._shutdown_requested():
            remaining = deadline - time.monotonic()

            if remaining <= 0:
                return False

            self._stop_event.wait(min(remaining, 0.2))

        return True

    def get_statistics(self):
        """Return an independent copy of session statistics."""

        from copy import deepcopy

        statistics = deepcopy(self._statistics)

        statistics["running"] = self._running
        statistics["stop_requested"] = (
            self._shutdown_requested()
        )

        statistics["interval_seconds"] = (
            self.interval_seconds
        )

        statistics["retention"] = (
            self.get_retention_statistics()
        )

        return statistics

    def get_retention_statistics(self):
        """Return independent network retention statistics."""

        if self._retention is None:
            return default_retention_statistics()

        return self._retention.get_statistics()

    def _initialize_retention(self):
        """Initialize retention for the current monitor session."""

        self._retention = None

        if self._retention_settings is not None:
            self._retention = NetworkRetentionManager(
                self._monitor_lock,
                db_path=self.db_path,
                settings=self._retention_settings,
            )

    def _run_retention_if_due(self):
        """Perform scheduled retention without stopping collection."""

        if self._retention is None:
            return None

        try:
            result = self._retention.run_if_due()

            if result is not None:
                health = self.get_health_status()

                self._publish_health(
                    health["collector_status"],
                    health["message"],
                )

            if result is not None and result["success"]:
                LOGGER.info(
                    "Network retention completed: "
                    "snapshots=%s observations=%s lifecycles=%s",
                    result["network_cleanup"]["deleted_snapshots"],
                    result["network_cleanup"]["deleted_observations"],
                    result["lifecycle_cleanup"]["deleted_lifecycles"],
                )

            return result

        except Exception:
            LOGGER.exception(
                "Unable to perform scheduled network retention."
            )

            return None

    def get_tracker_summary(self):
        """Return the current connection tracking summary."""

        if self._tracker is None:
            return None

        return self._tracker.get_summary()

    def _restore_tracker(self):
        """Restore persisted connection lifecycle state."""

        self._tracker = restore_connection_tracker(
            db_path=self.db_path,
            missing_tolerance=self.missing_tolerance,
            max_monitoring_gap=self.max_monitoring_gap,
        )

    def _collect_cycle(self):
        """Collect, enrich and atomically persist one cycle."""

        if not self._monitor_lock.acquired:
            raise RuntimeError(
                "Monitoring ownership is required."
            )

        if self._tracker is None:
            raise RuntimeError(
                "Connection tracker has not been initialized."
            )

        started = time.monotonic()
        collected_at = utc_now()

        collection = self.collector()

        if isinstance(collection, tuple):
            if len(collection) != 2:
                raise ValueError(
                    "Collector tuple must contain exactly "
                    "two values."
                )

            records, invalid_records = collection
            complete = True

        elif isinstance(collection, dict):
            records = collection.get("records")
            invalid_records = collection.get("invalid_records")
            complete = collection.get("complete", True)

        else:
            raise ValueError(
                "Collector must return a two-value tuple "
                "or a dictionary."
            )

        if not isinstance(records, (list, tuple)):
            raise ValueError(
                "Collector records must be a list or tuple."
            )

        if (
            type(invalid_records) is not int
            or invalid_records < 0
        ):
            raise ValueError(
                "Invalid record count must be a "
                "nonnegative integer."
            )

        if type(complete) is not bool:
            raise ValueError(
                "Collection completeness must be boolean."
            )

        enriched_records = self.enricher(records)

        if not isinstance(enriched_records, (list, tuple)):
            raise ValueError(
                "Enricher must return a list or tuple."
            )

        if len(enriched_records) != len(records):
            raise ValueError(
                "Process enrichment changed the number "
                "of collected records."
            )

        complete = complete and invalid_records == 0

        result = save_network_cycle(
            self._tracker,
            enriched_records,
            collected_at=collected_at,
            invalid_records=invalid_records,
            complete=complete,
            db_path=self.db_path,
        )

        tracking = result["tracking"]
        storage = result["network_storage"]

        duration = round(
            time.monotonic() - started,
            6,
        )

        return {
            "collected_at": tracking["collected_at"],
            "complete": complete,
            "collected_records": len(records),
            "invalid_records": invalid_records,
            "saved_observations": (
                storage["saved_observations"]
            ),
            "duplicate_observations": (
                storage["duplicate_observations"]
            ),
            "snapshot_id": storage["snapshot_id"],
            "new_connections": (
                tracking["new_connections"]
            ),
            "updated_connections": (
                tracking["updated_connections"]
            ),
            "missing_connections": (
                tracking["missing_connections"]
            ),
            "closed_connections": (
                tracking["closed_connections"]
            ),
            "recovered_connections": (
                tracking["recovered_connections"]
            ),
            "active_connections": (
                tracking["active_connections"]
            ),
            "pending_missing_connections": (
                tracking["pending_missing_connections"]
            ),
            "monitoring_gap_detected": (
                tracking["monitoring_gap_detected"]
            ),
            "monitoring_gap_seconds": (
                tracking["monitoring_gap_seconds"]
            ),
            "interrupted_connections": (
                tracking["interrupted_connections"]
            ),
            "duration_seconds": duration,
        }

    def _record_success(self, result):
        """Update session statistics after a successful cycle."""

        statistics = self._statistics

        statistics["completed_cycles"] += 1
        statistics["consecutive_errors"] = 0

        statistics["total_observations"] += (
            result["saved_observations"]
        )

        statistics["total_invalid_records"] += (
            result["invalid_records"]
        )

        statistics["total_new_connections"] += (
            result["new_connections"]
        )

        statistics["total_closed_connections"] += (
            result["closed_connections"]
        )

        statistics["last_successful_collection"] = (
            result["collected_at"]
        )

        statistics["last_cycle_duration_seconds"] = (
            result["duration_seconds"]
        )

        statistics["last_error"] = None
        statistics["last_cycle"] = result

        LOGGER.info(
            "Network cycle %s: collected=%s saved=%s "
            "new=%s updated=%s missing=%s closed=%s "
            "active=%s complete=%s duration=%.3fs",
            statistics["completed_cycles"],
            result["collected_records"],
            result["saved_observations"],
            result["new_connections"],
            result["updated_connections"],
            result["missing_connections"],
            result["closed_connections"],
            result["active_connections"],
            result["complete"],
            result["duration_seconds"],
        )

        if result["monitoring_gap_detected"]:
            LOGGER.warning(
                "Monitoring gap detected: %.3f seconds; "
                "interrupted connections=%s",
                result["monitoring_gap_seconds"],
                result["interrupted_connections"],
            )

    def _record_failure(self, error):
        """Update session statistics after a failed cycle."""

        statistics = self._statistics

        statistics["failed_cycles"] += 1
        statistics["consecutive_errors"] += 1

        statistics["last_failed_collection"] = (
            utc_now().isoformat()
        )

        statistics["last_error"] = (
            f"{type(error).__name__}: {error}"
        )

        LOGGER.error(
            "Network collection failed: %s",
            statistics["last_error"],
        )

    def _start_health(self):
        """Initialize health without interrupting collection."""

        try:
            self._health.start(self.interval_seconds)

        except Exception:
            LOGGER.exception(
                "Unable to initialize network monitoring health."
            )

    def _publish_health(self, status, message):
        """Publish monitoring health on a best-effort basis."""

        if self._health.session_id is None:
            return

        try:
            self._health.update(
                status,
                message,
                self.get_statistics(),
            )

        except Exception:
            LOGGER.exception(
                "Unable to publish network monitoring health."
            )

    def get_health_status(self):
        """Return the current in-memory monitoring health."""

        return self._health.get_status()

    def run(
        self,
        max_cycles=None,
        stop_on_error=False,
    ):
        """Run monitoring until stopped or the cycle limit is met."""

        max_cycles = validate_max_cycles(max_cycles)

        if type(stop_on_error) is not bool:
            raise ValueError(
                "stop_on_error must be boolean."
            )

        if not self._run_guard.acquire(blocking=False):
            raise RuntimeError(
                "This network monitor is already running."
            )

        try:
            self._reset_statistics()
            self._tracker = None
            self._retention = None
            self._stop_event.clear()

            with self._monitor_lock:

                self._health = NetworkMonitoringStatus(
                    self._monitor_lock,
                    db_path=self.db_path,
                )

                self._running = True

                self._statistics["started_at"] = (
                    utc_now().isoformat()
                )

                terminal_status = "failed"

                terminal_message = (
                    "Network monitoring terminated unexpectedly."
                )

                try:
                    self._start_health()

                    self._restore_tracker()

                    self._initialize_retention()

                    if not self._shutdown_requested():
                        self._run_retention_if_due()

                    LOGGER.info(
                        "Network monitoring started. "
                        "Interval=%s seconds",
                        self.interval_seconds,
                    )

                    while not self._shutdown_requested():

                        cycle_started = time.monotonic()

                        self._statistics[
                            "attempted_cycles"
                        ] += 1

                        self._publish_health(
                            "collecting",
                            "Collecting network observations.",
                        )

                        try:
                            result = self._collect_cycle()

                        except Exception as exc:

                            self._record_failure(exc)

                            self._publish_health(
                                "error",
                                "Network collection failed. "
                                "Check monitoring logs.",
                            )

                            if stop_on_error:
                                raise

                            # Restore persisted tracker state
                            # before attempting another cycle.
                            self._restore_tracker()

                        else:

                            recovered = (
                                self._statistics[
                                    "consecutive_errors"
                                ] > 0
                            )

                            self._record_success(result)

                            if not result["complete"]:

                                message = (
                                    "Network collection recovered "
                                    "with incomplete data."
                                    if recovered
                                    else
                                    "Network collection completed "
                                    "with incomplete data."
                                )

                                self._publish_health(
                                    "degraded",
                                    message,
                                )

                            else:

                                message = (
                                    "Network monitoring recovered."
                                    if recovered
                                    else
                                    "Network monitoring is operational."
                                )

                                self._publish_health(
                                    "active",
                                    message,
                                )

                        if not self._shutdown_requested():
                            self._run_retention_if_due()

                        if (
                            max_cycles is not None
                            and self._statistics[
                                "attempted_cycles"
                            ] >= max_cycles
                        ):
                            break

                        elapsed = (
                            time.monotonic() - cycle_started
                        )

                        remaining = max(
                            0.0,
                            self.interval_seconds - elapsed,
                        )

                        self._wait_for_shutdown(remaining)

                    terminal_status = "stopped"

                    terminal_message = (
                        "Network monitoring stopped normally."
                    )

                except KeyboardInterrupt:

                    LOGGER.info(
                        "Network monitoring interrupted."
                    )

                    self.request_stop()

                    terminal_status = "stopped"

                    terminal_message = (
                        "Network monitoring stopped by request."
                    )

                except Exception as exc:

                    if self._statistics["last_error"] is None:
                        self._statistics["last_error"] = (
                            f"{type(exc).__name__}: {exc}"
                        )

                    terminal_message = (
                        "Network monitoring terminated due to "
                        "an error. Check monitoring logs."
                    )

                    raise

                finally:

                    self._running = False

                    self._statistics["stopped_at"] = (
                        utc_now().isoformat()
                    )

                    self._publish_health(
                        terminal_status,
                        terminal_message,
                    )

                    LOGGER.info(
                        "Network monitoring stopped. "
                        "Completed=%s failed=%s",
                        self._statistics["completed_cycles"],
                        self._statistics["failed_cycles"],
                    )

        finally:
            self._running = False
            self._run_guard.release()

        return self.get_statistics()

    def run_once(self):
        """Run one monitoring cycle with exclusive ownership."""

        return self.run(
            max_cycles=1,
            stop_on_error=True,
        )


def main():
    """Command-line entry point for network monitoring."""

    parser = argparse.ArgumentParser(
        description="AllamSec passive network monitor"
    )

    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Configuration file path",
    )

    parser.add_argument(
        "--db",
        default=str(DEFAULT_DB_PATH),
        help="Database file path",
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=None,
        help="Monitoring interval in seconds",
    )

    parser.add_argument(
        "--cycles",
        type=int,
        default=None,
        help="Maximum number of attempted cycles",
    )

    parser.add_argument(
        "--missing-tolerance",
        type=int,
        default=None,
    )

    parser.add_argument(
        "--max-monitoring-gap",
        type=int,
        default=None,
    )

    parser.add_argument(
        "--stop-on-error",
        action="store_true",
    )

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format=(
            "%(asctime)s | %(levelname)s | %(message)s"
        ),
    )

    try:
        config = load_config(args.config)

        settings = get_network_monitoring_settings(
            config
        )

        if not settings["enabled"]:
            LOGGER.info(
                "Network monitoring is disabled "
                "by configuration."
            )
            return 0

        interval = (
            settings["interval_seconds"]
            if args.interval is None
            else args.interval
        )

        missing_tolerance = (
            settings["missing_tolerance"]
            if args.missing_tolerance is None
            else args.missing_tolerance
        )

        max_monitoring_gap = (
            settings["max_monitoring_gap"]
            if args.max_monitoring_gap is None
            else args.max_monitoring_gap
        )

        shutdown_signal = ShutdownSignal.from_environment()

        monitor = NetworkMonitor(
            db_path=args.db,
            interval_seconds=interval,
            missing_tolerance=missing_tolerance,
            max_monitoring_gap=max_monitoring_gap,
            retention_settings=settings,
            shutdown_signal=shutdown_signal,
        )

        statistics = monitor.run(
            max_cycles=args.cycles,
            stop_on_error=args.stop_on_error,
        )

    except MonitorAlreadyRunningError as exc:
        LOGGER.error("%s", exc)
        return 2

    except Exception as exc:
        LOGGER.error(
            "Network monitor failed: %s",
            exc,
        )
        return 1

    if statistics["failed_cycles"] > 0:
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
