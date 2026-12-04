"""Exclusive process ownership for AllamSec network monitoring."""

import errno
import os
from pathlib import Path


if os.name == "nt":
    import msvcrt
elif os.name == "posix":
    import fcntl


class MonitorLockError(RuntimeError):
    """Base exception for monitor locking failures."""


class MonitorAlreadyRunningError(MonitorLockError):
    """Raised when another monitor owns the database lock."""


def get_monitor_lock_path(db_path):
    """Return the lock file associated with a database path."""

    database_path = Path(db_path).expanduser().resolve()

    return database_path.with_name(
        database_path.name + ".network-monitor.lock"
    )


class MonitorLock:
    """Nonblocking, exclusive network monitor process lock."""

    def __init__(self, db_path):
        self.lock_path = get_monitor_lock_path(db_path)
        self._file = None
        self._owner_pid = None

    @property
    def acquired(self):
        """Return whether this instance owns the lock."""

        return (
            self._file is not None
            and self._owner_pid == os.getpid()
        )

    def acquire(self):
        """Acquire exclusive monitoring ownership."""

        if self._file is not None:
            raise MonitorLockError(
                "This lock instance already holds a file handle."
            )

        if os.name not in ("nt", "posix"):
            raise MonitorLockError(
                "Monitor locking is unsupported on this platform."
            )

        try:
            self.lock_path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            handle = open(
                self.lock_path,
                "a+b",
                buffering=0,
            )

        except OSError as exc:
            raise MonitorLockError(
                f"Unable to open monitor lock: {exc}"
            ) from exc

        try:
            handle.seek(0)

            if os.name == "nt":
                msvcrt.locking(
                    handle.fileno(),
                    msvcrt.LK_NBLCK,
                    1,
                )
            else:
                fcntl.flock(
                    handle.fileno(),
                    fcntl.LOCK_EX | fcntl.LOCK_NB,
                )

        except OSError as exc:
            handle.close()

            contention_errors = {
                errno.EACCES,
                errno.EAGAIN,
                errno.EWOULDBLOCK,
            }

            if (
                exc.errno in contention_errors
                or getattr(exc, "winerror", None) == 33
            ):
                raise MonitorAlreadyRunningError(
                    "Another network monitor already owns "
                    "this database lock."
                ) from exc

            raise MonitorLockError(
                f"Unable to acquire monitor lock: {exc}"
            ) from exc

        except BaseException:
            handle.close()
            raise

        self._file = handle
        self._owner_pid = os.getpid()

        return self

    def release(self):
        """Release monitoring ownership safely."""

        if self._file is None:
            return

        if self._owner_pid != os.getpid():
            raise MonitorLockError(
                "Only the owning process may release this lock."
            )

        handle = self._file

        try:
            handle.seek(0)

            if os.name == "nt":
                msvcrt.locking(
                    handle.fileno(),
                    msvcrt.LK_UNLCK,
                    1,
                )
            elif os.name == "posix":
                fcntl.flock(
                    handle.fileno(),
                    fcntl.LOCK_UN,
                )

        except OSError as exc:
            raise MonitorLockError(
                f"Unable to release monitor lock: {exc}"
            ) from exc

        finally:
            try:
                handle.close()
            finally:
                self._file = None
                self._owner_pid = None

    def __enter__(self):
        """Acquire ownership when entering a context."""

        return self.acquire()

    def __exit__(self, exc_type, exc_value, traceback):
        """Release ownership when leaving a context."""

        self.release()

        return False
