"""Identity-aware tracking of AllamSec component descendants."""

import logging
import math
import time

import psutil


LOGGER = logging.getLogger(__name__)


class ProcessTree:
    """Track descendants of an explicitly launched process."""

    def __init__(self, root_pid):

        if type(root_pid) is not int or root_pid <= 0:
            raise ValueError("Invalid root process ID.")

        self.root_pid = root_pid
        self._root = psutil.Process(root_pid)
        self._root_created_at = self._root.create_time()
        self._descendants = {}
        self._inspection_failed = False

    @property
    def tracked_count(self):
        """Return the number of tracked descendant identities."""

        return len(self._descendants)

    @property
    def inspection_failed(self):
        """Indicate whether process discovery encountered errors."""

        return self._inspection_failed

    @staticmethod
    def _identity(process):
        """Return a process identity that includes creation time."""

        return (
            process.pid,
            process.create_time(),
        )

    @staticmethod
    def _is_alive(process):
        """Check whether the original process identity remains alive."""

        try:
            return (
                process.is_running()
                and process.status() != psutil.STATUS_ZOMBIE
            )

        except psutil.NoSuchProcess:
            return False

    def prune_exited(self):
        """Remove confirmed dead identities while retaining unknowns."""

        removed = 0

        for identity, process in tuple(self._descendants.items()):

            try:
                if not self._is_alive(process):
                    del self._descendants[identity]
                    removed += 1

            except (psutil.AccessDenied, OSError):
                self._inspection_failed = True

                LOGGER.warning(
                    "Unable to verify exited descendant PID %s.",
                    process.pid,
                    exc_info=True,
                )

        return removed

    def refresh(self):
        """Discover live descendants and prune confirmed dead identities."""

        sources = [
            self._root,
            *self._descendants.values(),
        ]

        discovered = 0

        for source in sources:

            try:
                if not self._is_alive(source):
                    continue

                if source is self._root:
                    if (
                        source.create_time()
                        != self._root_created_at
                    ):
                        self._inspection_failed = True

                        LOGGER.warning(
                            "Component root PID %s identity changed.",
                            source.pid,
                        )

                        continue

                children = source.children(recursive=True)

                if not self._is_alive(source):
                    self._inspection_failed = True

                    LOGGER.warning(
                        "Component PID %s exited during "
                        "descendant discovery.",
                        source.pid,
                    )

                    continue

                for child in children:

                    try:
                        if child.pid == self.root_pid:
                            continue

                        identity = self._identity(child)

                        if not self._is_alive(child):
                            continue

                        if identity not in self._descendants:
                            self._descendants[identity] = child
                            discovered += 1

                    except psutil.NoSuchProcess:
                        self._inspection_failed = True

                        LOGGER.warning(
                            "Descendant PID %s disappeared during "
                            "identity inspection.",
                            child.pid,
                        )

                        continue

                    except (psutil.AccessDenied, OSError):
                        self._inspection_failed = True

                        LOGGER.warning(
                            "Unable to inspect a component descendant.",
                            exc_info=True,
                        )

            except psutil.NoSuchProcess:
                self._inspection_failed = True

                LOGGER.warning(
                    "Source PID %s disappeared during "
                    "process tree discovery.",
                    source.pid,
                )

                continue

            except (psutil.AccessDenied, OSError):
                self._inspection_failed = True

                LOGGER.warning(
                    "Unable to inspect component process tree.",
                    exc_info=True,
                )

        self.prune_exited()

        return discovered

    def active_descendants(self):
        """Return known live descendants and conservatively retain unknowns."""

        active = []

        for process in self._descendants.values():

            try:
                if self._is_alive(process):
                    active.append(process)

            except (psutil.AccessDenied, OSError):
                self._inspection_failed = True

                LOGGER.warning(
                    "Unable to verify active descendant PID %s.",
                    process.pid,
                    exc_info=True,
                )

                active.append(process)

        return tuple(active)

    @staticmethod
    def _validate_timeout(timeout):

        if (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or timeout < 0
        ):
            raise ValueError("Invalid process wait timeout.")

    def wait_for_exit(self, timeout=5):
        """Wait for known descendants using one shared deadline."""

        self._validate_timeout(timeout)

        deadline = time.monotonic() + timeout

        for process in self.active_descendants():

            remaining = max(
                0,
                deadline - time.monotonic(),
            )

            try:
                if self._is_alive(process):
                    process.wait(timeout=remaining)

            except psutil.NoSuchProcess:
                continue

            except psutil.TimeoutExpired:
                continue

            except (psutil.AccessDenied, OSError):
                LOGGER.warning(
                    "Unable to wait for component descendant.",
                    exc_info=True,
                )

        return not self.active_descendants()

    def _signal_descendants(self, force=False):
        """Signal only previously discovered process identities."""

        for process in reversed(self.active_descendants()):

            try:
                if not self._is_alive(process):
                    continue

                if force:
                    process.kill()
                else:
                    process.terminate()

            except psutil.NoSuchProcess:
                continue

            except (psutil.AccessDenied, OSError):
                LOGGER.warning(
                    "Unable to stop component descendant PID %s.",
                    process.pid,
                    exc_info=True,
                )

    def stop_descendants(
        self,
        terminate_timeout=5,
        kill_timeout=3,
    ):
        """Attempt bounded cleanup of known component descendants."""

        self._validate_timeout(terminate_timeout)
        self._validate_timeout(kill_timeout)

        self.refresh()

        if self.active_descendants():

            self._signal_descendants(force=False)
            self.wait_for_exit(terminate_timeout)

            self.refresh()

            if self.active_descendants():

                self._signal_descendants(force=True)
                self.wait_for_exit(kill_timeout)

        self.refresh()

        remaining = self.active_descendants()

        if remaining:

            LOGGER.error(
                "%s tracked component descendants remain active "
                "or could not be verified.",
                len(remaining),
            )

        if self._inspection_failed:

            LOGGER.warning(
                "Process tree inspection was incomplete."
            )

        return (
            not remaining
            and not self._inspection_failed
        )
