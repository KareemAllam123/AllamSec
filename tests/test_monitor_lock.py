"""Automated tests for exclusive network monitor ownership."""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from app.monitor_lock import (
    MonitorLock,
    MonitorLockError,
    MonitorAlreadyRunningError,
    get_monitor_lock_path,
)


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "test.db"


def test_lock_path(db_path):
    expected = db_path.with_name(
        "test.db.network-monitor.lock"
    )

    assert get_monitor_lock_path(db_path) == expected


def test_string_and_path_equivalence(db_path):
    assert (
        get_monitor_lock_path(str(db_path))
        == get_monitor_lock_path(db_path)
    )


def test_relative_path_resolution(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    assert (
        get_monitor_lock_path("test.db")
        == get_monitor_lock_path(tmp_path / "test.db")
    )


def test_initial_state(db_path):
    lock = MonitorLock(db_path)

    assert not lock.acquired
    assert not lock.lock_path.exists()


def test_acquire_and_release(db_path):
    lock = MonitorLock(db_path)

    try:
        assert lock.acquire() is lock
        assert lock.acquired
        assert lock.lock_path.exists()
    finally:
        lock.release()

    assert not lock.acquired


def test_context_manager(db_path):
    lock = MonitorLock(db_path)

    with lock as owner:
        assert owner is lock
        assert lock.acquired

    assert not lock.acquired


def test_release_without_acquisition(db_path):
    lock = MonitorLock(db_path)

    lock.release()

    assert not lock.acquired


def test_repeated_release(db_path):
    lock = MonitorLock(db_path)

    with lock:
        assert lock.acquired

    lock.release()
    lock.release()

    assert not lock.acquired


def test_repeated_acquisition(db_path):
    with MonitorLock(db_path) as lock:
        with pytest.raises(MonitorLockError):
            lock.acquire()

        assert lock.acquired


def test_duplicate_owner_rejected(db_path):
    first = MonitorLock(db_path)
    second = MonitorLock(db_path)

    with first:
        with pytest.raises(MonitorAlreadyRunningError):
            second.acquire()

        assert first.acquired
        assert not second.acquired


def test_failed_acquisition_can_retry(db_path):
    first = MonitorLock(db_path)
    second = MonitorLock(db_path)

    with first:
        with pytest.raises(MonitorAlreadyRunningError):
            second.acquire()

    with second:
        assert second.acquired


def test_same_instance_can_reacquire(db_path):
    lock = MonitorLock(db_path)

    for _ in range(5):
        with lock:
            assert lock.acquired

        assert not lock.acquired


def test_lock_file_retained(db_path):
    with MonitorLock(db_path):
        pass

    assert get_monitor_lock_path(db_path).exists()


def test_existing_lock_file(db_path):
    path = get_monitor_lock_path(db_path)

    path.touch()

    with MonitorLock(db_path) as lock:
        assert lock.acquired


def test_existing_file_not_truncated(db_path):
    path = get_monitor_lock_path(db_path)

    original = b"existing lock file"
    path.write_bytes(original)

    with MonitorLock(db_path):
        pass

    assert path.read_bytes() == original


def test_exception_releases_lock(db_path):
    lock = MonitorLock(db_path)

    with pytest.raises(ValueError, match="test exception"):
        with lock:
            raise ValueError("test exception")

    assert not lock.acquired

    with MonitorLock(db_path) as recovered:
        assert recovered.acquired


def test_keyboard_interrupt_releases_lock(db_path):
    lock = MonitorLock(db_path)

    with pytest.raises(KeyboardInterrupt):
        with lock:
            raise KeyboardInterrupt()

    assert not lock.acquired

    with MonitorLock(db_path):
        pass


def test_parent_directory_creation(tmp_path):
    db_path = tmp_path / "nested" / "database" / "test.db"

    with MonitorLock(db_path) as lock:
        assert lock.acquired
        assert lock.lock_path.parent.is_dir()


def test_invalid_parent_directory(tmp_path):
    blocked = tmp_path / "blocked"
    blocked.write_text("not a directory")

    lock = MonitorLock(blocked / "test.db")

    with pytest.raises(MonitorLockError) as error:
        lock.acquire()

    assert not isinstance(
        error.value,
        MonitorAlreadyRunningError,
    )

    assert not lock.acquired


def test_lock_path_is_directory(db_path):
    path = get_monitor_lock_path(db_path)
    path.mkdir()

    lock = MonitorLock(db_path)

    with pytest.raises(MonitorLockError) as error:
        lock.acquire()

    assert not isinstance(
        error.value,
        MonitorAlreadyRunningError,
    )

    assert not lock.acquired


def test_database_isolation(tmp_path):
    first = tmp_path / "first.db"
    second = tmp_path / "second.db"

    with MonitorLock(first) as lock_a:
        with MonitorLock(second) as lock_b:
            assert lock_a.acquired
            assert lock_b.acquired

        assert lock_a.acquired
        assert not lock_b.acquired


def test_same_filename_different_directories(tmp_path):
    first = tmp_path / "first" / "test.db"
    second = tmp_path / "second" / "test.db"

    assert (
        get_monitor_lock_path(first)
        != get_monitor_lock_path(second)
    )

    with MonitorLock(first) as lock_a:
        with MonitorLock(second) as lock_b:
            assert lock_a.acquired
            assert lock_b.acquired


def test_three_independent_databases(tmp_path):
    paths = [
        tmp_path / "a.db",
        tmp_path / "b.db",
        tmp_path / "c.db",
    ]

    with MonitorLock(paths[0]) as a:
        with MonitorLock(paths[1]) as b:
            with MonitorLock(paths[2]) as c:
                assert a.acquired
                assert b.acquired
                assert c.acquired

                for path in paths:
                    with pytest.raises(
                        MonitorAlreadyRunningError
                    ):
                        MonitorLock(path).acquire()


def test_database_file_not_created(db_path):
    with MonitorLock(db_path):
        assert not db_path.exists()

    assert not db_path.exists()


def test_existing_database_not_modified(db_path):
    original = b"database content"
    db_path.write_bytes(original)

    with MonitorLock(db_path):
        assert db_path.read_bytes() == original

    assert db_path.read_bytes() == original


def test_non_owner_cannot_release(db_path, monkeypatch):
    lock = MonitorLock(db_path)
    real_pid = os.getpid()

    with lock:
        with monkeypatch.context() as patch:
            patch.setattr(
                os,
                "getpid",
                lambda: real_pid + 1,
            )

            assert not lock.acquired

            with pytest.raises(MonitorLockError):
                lock.release()

        assert lock.acquired


PROJECT_ROOT = Path(__file__).resolve().parents[1]


OWNER_CODE = """
import sys
from app.monitor_lock import MonitorLock

with MonitorLock(sys.argv[1]):
    print("LOCK_ACQUIRED", flush=True)
    sys.stdin.readline()
"""


PROBE_CODE = """
import sys

from app.monitor_lock import (
    MonitorLock,
    MonitorAlreadyRunningError,
)

try:
    with MonitorLock(sys.argv[1]):
        print("LOCK_ACQUIRED", flush=True)

except MonitorAlreadyRunningError:
    print("LOCK_DENIED", flush=True)
    sys.exit(10)
"""


def run_probe(db_path):
    return subprocess.run(
        [
            sys.executable,
            "-c",
            PROBE_CODE,
            str(db_path),
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=15,
    )


@pytest.fixture
def owner_process(db_path):
    process = subprocess.Popen(
        [
            sys.executable,
            "-c",
            OWNER_CODE,
            str(db_path),
        ],
        cwd=PROJECT_ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        deadline = time.monotonic() + 15

        while time.monotonic() < deadline:
            if process.poll() is not None:
                pytest.fail(
                    "Owner exited unexpectedly: "
                    + process.stderr.read()
                )

            try:
                with MonitorLock(db_path):
                    pass

            except MonitorAlreadyRunningError:
                break

            time.sleep(0.1)

        else:
            pytest.fail("Owner acquisition timed out.")

        yield process

    finally:
        if process.poll() is None:
            process.kill()

        process.communicate(timeout=15)


def test_child_rejected_while_parent_owns_lock(db_path):
    with MonitorLock(db_path):
        result = run_probe(db_path)

        assert result.returncode == 10, result.stderr
        assert result.stdout.strip() == "LOCK_DENIED"


def test_child_can_acquire_after_parent_release(db_path):
    with MonitorLock(db_path):
        pass

    result = run_probe(db_path)

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "LOCK_ACQUIRED"


def test_parent_rejected_while_child_owns_lock(
    db_path,
    owner_process,
):
    with pytest.raises(MonitorAlreadyRunningError):
        MonitorLock(db_path).acquire()

    assert owner_process.poll() is None


def test_independent_child_process_rejected(
    db_path,
    owner_process,
):
    result = run_probe(db_path)

    assert result.returncode == 10, result.stderr
    assert result.stdout.strip() == "LOCK_DENIED"
    assert owner_process.poll() is None


def test_graceful_process_exit_releases_lock(
    db_path,
    owner_process,
):
    stdout, stderr = owner_process.communicate(
        input="\n",
        timeout=15,
    )

    assert owner_process.returncode == 0, stderr
    assert stdout.strip() == "LOCK_ACQUIRED"

    with MonitorLock(db_path) as recovered:
        assert recovered.acquired


def test_forced_termination_releases_lock(
    db_path,
    owner_process,
):
    owner_process.kill()
    owner_process.communicate(timeout=15)

    assert owner_process.poll() is not None
    assert get_monitor_lock_path(db_path).exists()

    result = run_probe(db_path)

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "LOCK_ACQUIRED"

    with MonitorLock(db_path) as recovered:
        assert recovered.acquired


def test_cross_process_database_isolation(
    db_path,
    owner_process,
):
    independent = db_path.with_name("independent.db")

    result = run_probe(independent)

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "LOCK_ACQUIRED"

    assert owner_process.poll() is None

    blocked = run_probe(db_path)

    assert blocked.returncode == 10
    assert blocked.stdout.strip() == "LOCK_DENIED"
