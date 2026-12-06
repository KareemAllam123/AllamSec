"""Session-scoped cooperative shutdown infrastructure."""

import math
import os
import threading
import time
import uuid

from pathlib import Path

import psutil

from app.paths import DATA_ROOT


SHUTDOWN_DIR = DATA_ROOT / "runtime" / "shutdown"

SESSION_ENV = "ALLAMSEC_SHUTDOWN_SESSION"
PARENT_PID_ENV = "ALLAMSEC_PARENT_PID"
PARENT_CREATED_ENV = "ALLAMSEC_PARENT_CREATED"

POLL_INTERVAL = 0.25


def validate_session_id(session_id):
    """Validate a canonical UUID session identifier."""

    if not isinstance(session_id, str):
        raise ValueError("Invalid shutdown session identifier.")

    try:
        parsed = uuid.UUID(session_id)
    except (ValueError, AttributeError) as exc:
        raise ValueError(
            "Invalid shutdown session identifier."
        ) from exc

    if str(parsed) != session_id:
        raise ValueError(
            "Shutdown session must be a canonical UUID."
        )

    return session_id


def validate_parent_identity(pid, created_at):
    """Validate the parent process identity."""

    if type(pid) is not int or pid <= 0:
        raise ValueError("Invalid parent process ID.")

    if type(created_at) not in (int, float):
        raise ValueError("Invalid parent creation time.")

    if not math.isfinite(created_at) or created_at <= 0:
        raise ValueError("Invalid parent creation time.")

    return pid, float(created_at)


def get_shutdown_path(session_id, root=None):
    """Return the signal path for one desktop session."""

    session_id = validate_session_id(session_id)

    directory = (
        SHUTDOWN_DIR
        if root is None
        else Path(root)
    )

    return directory / f"{session_id}.stop"


def parent_is_alive(pid, created_at):
    """Check process identity without terminating anything."""

    pid, created_at = validate_parent_identity(
        pid,
        created_at,
    )

    try:
        process = psutil.Process(pid)

        if abs(
            process.create_time() - created_at
        ) > 0.001:
            return False

        return (
            process.is_running()
            and process.status() != psutil.STATUS_ZOMBIE
        )

    except (
        psutil.NoSuchProcess,
        psutil.ZombieProcess,
    ):
        return False

    except psutil.AccessDenied:
        # Lack of permission is not proof of termination.
        return True


class ShutdownController:
    """Own the shutdown signal for a desktop session."""

    def __init__(self, session_id, root=None):
        self.session_id = validate_session_id(session_id)

        self.path = get_shutdown_path(
            session_id,
            root=root,
        )

        self.parent_pid = os.getpid()

        self.parent_created_at = (
            psutil.Process(self.parent_pid).create_time()
        )

    def environment(self):
        """Return environment values for child processes."""

        return {
            SESSION_ENV: self.session_id,
            PARENT_PID_ENV: str(self.parent_pid),
            PARENT_CREATED_ENV: repr(
                self.parent_created_at
            ),
        }

    def request_stop(self):
        """Publish an idempotent shutdown request."""

        self.path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        try:
            with self.path.open("xb"):
                pass

        except FileExistsError as exc:
            if not self.path.is_file():
                raise RuntimeError(
                    "Invalid shutdown signal path."
                ) from exc

        except (PermissionError, IsADirectoryError) as exc:
            if self.path.is_dir():
                raise RuntimeError(
                    "Invalid shutdown signal path."
                ) from exc

            # Preserve genuine filesystem permission errors.
            raise

    def cleanup(self):
        """Remove the signal after all children have exited."""

        self.path.unlink(missing_ok=True)


class ShutdownSignal:
    """Observe local and desktop-owned shutdown requests."""

    def __init__(
        self,
        session_id=None,
        parent_pid=None,
        parent_created_at=None,
        root=None,
    ):
        self._local_event = threading.Event()
        self._path = None
        self._parent_identity = None

        if session_id is None:

            if (
                parent_pid is not None
                or parent_created_at is not None
            ):
                raise ValueError(
                    "Parent identity requires a session."
                )

            return

        self._path = get_shutdown_path(
            session_id,
            root=root,
        )

        self._parent_identity = validate_parent_identity(
            parent_pid,
            parent_created_at,
        )

    @classmethod
    def from_environment(cls, environment=None, root=None):
        """Read desktop shutdown configuration."""

        environment = (
            os.environ
            if environment is None
            else environment
        )

        keys = (
            SESSION_ENV,
            PARENT_PID_ENV,
            PARENT_CREATED_ENV,
        )

        present = [
            key in environment
            for key in keys
        ]

        if not any(present):
            return cls(root=root)

        if not all(present):
            raise ValueError(
                "Incomplete shutdown environment."
            )

        try:
            pid = int(environment[PARENT_PID_ENV])
            created_at = float(
                environment[PARENT_CREATED_ENV]
            )

        except (TypeError, ValueError) as exc:
            raise ValueError(
                "Invalid shutdown environment."
            ) from exc

        return cls(
            session_id=environment[SESSION_ENV],
            parent_pid=pid,
            parent_created_at=created_at,
            root=root,
        )

    @property
    def managed(self):
        """Return whether a desktop session owns this signal."""

        return self._path is not None

    def request_stop(self):
        """Request shutdown inside the current process."""

        self._local_event.set()

    def is_set(self):
        """Check local, session and parent shutdown state."""

        if self._local_event.is_set():
            return True

        if not self.managed:
            return False

        if self._path.is_file():
            self._local_event.set()
            return True

        if not parent_is_alive(*self._parent_identity):
            self._local_event.set()
            return True

        return False

    def wait(self, timeout):
        """Wait interruptibly for shutdown or timeout."""

        if type(timeout) not in (int, float):
            raise ValueError("Invalid shutdown wait timeout.")

        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("Invalid shutdown wait timeout.")

        if self.is_set():
            return True

        if not self.managed:
            return self._local_event.wait(timeout)

        deadline = time.monotonic() + timeout

        while True:

            remaining = deadline - time.monotonic()

            if remaining <= 0:
                return self.is_set()

            self._local_event.wait(
                min(POLL_INTERVAL, remaining)
            )

            if self.is_set():
                return True
