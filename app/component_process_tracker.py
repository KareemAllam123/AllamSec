"""Coordinate process tree tracking for desktop components."""

import logging
import math
import threading

from app.process_tree import ProcessTree


LOGGER = logging.getLogger(__name__)

DEFAULT_REFRESH_INTERVAL = 1.0


class ComponentProcessTracker:
    """Maintain process trees for explicitly launched components."""

    def __init__(
        self,
        refresh_interval=DEFAULT_REFRESH_INTERVAL,
    ):
        if (
            type(refresh_interval) not in (int, float)
            or not math.isfinite(refresh_interval)
            or refresh_interval <= 0
            or refresh_interval > threading.TIMEOUT_MAX
        ):
            raise ValueError("Invalid tracking interval.")

        self._refresh_interval = refresh_interval
        self._trees = {}
        self._lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread = None
        self._tracking_failed = False

    @property
    def tracked_components(self):
        """Return the number of registered components."""

        with self._lock:
            return len(self._trees)

    @property
    def tracking_failed(self):
        """Report whether tracking encountered an error."""

        if self._tracking_failed:
            return True

        with self._lock:
            return (
                self._tracking_failed
                or any(
                    tree.inspection_failed
                    for tree in self._trees.values()
                )
            )

    def register(self, process, name):
        """Register an explicitly launched background process."""

        if process is None:
            return False

        with self._lock:

            if self._stop_event.is_set():
                raise RuntimeError(
                    "Process tracking has already stopped."
                )

            try:
                pid = process.pid

                if type(pid) is not int or pid <= 0:
                    raise ValueError(
                        "Invalid component process ID."
                    )

                if pid in self._trees:
                    raise RuntimeError(
                        "Component process ID already registered."
                    )

                if process.poll() is not None:
                    raise RuntimeError(
                        "Component exited before registration."
                    )

                tree = ProcessTree(pid)

                if process.poll() is not None:
                    raise RuntimeError(
                        "Component exited during registration."
                    )

                self._trees[pid] = tree

                tree.refresh()

                LOGGER.debug(
                    "Registered process tree for %s (PID %s).",
                    name,
                    pid,
                )

                return True

            except Exception:
                self._tracking_failed = True

                LOGGER.exception(
                    "Unable to register process tree for %s.",
                    name,
                )

                return False

    def refresh(self):
        """Refresh every registered component process tree."""

        discovered = 0

        if self._stop_event.is_set():
            return discovered

        with self._lock:

            if self._stop_event.is_set():
                return discovered

            for pid, tree in self._trees.items():

                if self._stop_event.is_set():
                    break

                try:
                    discovered += tree.refresh()

                except Exception:
                    self._tracking_failed = True

                    LOGGER.exception(
                        "Unable to refresh component PID %s.",
                        pid,
                    )

        return discovered

    def _run(self):
        """Periodically refresh process trees."""

        while not self._stop_event.wait(
            self._refresh_interval
        ):
            self.refresh()

    def start(self):
        """Start the background tracking thread."""

        with self._lifecycle_lock:

            if self._stop_event.is_set():
                raise RuntimeError(
                    "Stopped process tracker cannot be restarted."
                )

            if self._thread is not None:
                return

            thread = threading.Thread(
                target=self._run,
                name="AllamSec-ProcessTracker",
                daemon=True,
            )

            thread.start()

            self._thread = thread

    def stop(self, timeout=5):
        """Stop periodic discovery using a bounded thread join."""

        if (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or timeout < 0
            or timeout > threading.TIMEOUT_MAX
        ):
            raise ValueError("Invalid tracking stop timeout.")

        with self._lifecycle_lock:
            self._stop_event.set()
            thread = self._thread

        if thread is None:
            return True

        thread.join(timeout=timeout)

        if thread.is_alive():

            self._tracking_failed = True

            LOGGER.error(
                "Process tracking thread did not stop."
            )

            return False

        return True

    def cleanup(self):
        """Stop known descendants after discovery has stopped."""

        if not self.stop():
            return False

        successful = True

        with self._lock:

            for pid, tree in self._trees.items():

                try:
                    if tree.stop_descendants() is not True:
                        successful = False

                except Exception:
                    successful = False

                    LOGGER.exception(
                        "Descendant cleanup failed for PID %s.",
                        pid,
                    )

            return (
                successful
                and not self.tracking_failed
            )
