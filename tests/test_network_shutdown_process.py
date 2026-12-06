"""Live subprocess tests for cooperative network shutdown."""

import json
import os
import sqlite3
import subprocess
import sys
import time
import uuid

from copy import deepcopy

import pytest

from app.config_manager import DEFAULT_CONFIG
from app.monitor_lock import MonitorLock
from app.network_monitoring_status import read_network_status
from app.shutdown_control import ShutdownController
from database.network_db_manager import get_network_database_summary


@pytest.fixture
def runtime(tmp_path):
    config = deepcopy(DEFAULT_CONFIG)

    config["network_monitoring"].update({
        "enabled": True,
        "interval_seconds": 60,
        "max_monitoring_gap": 180,
    })

    config_path = tmp_path / "config.json"

    config_path.write_text(
        json.dumps(config),
        encoding="utf-8",
    )

    return {
        "config": config_path,
        "database": tmp_path / "network.db",
        "shutdown": tmp_path / "shutdown",
        "log": tmp_path / "monitor.log",
    }


def start_monitor(runtime, controller, cycles=None):
    environment = os.environ.copy()
    environment.update(controller.environment())

    # Isolate shutdown files from the development runtime.
    bootstrap = (
        "import sys;"
        "from pathlib import Path;"
        "from app import shutdown_control;"
        "shutdown_control.SHUTDOWN_DIR = Path(sys.argv.pop(1));"
        "from app.network_monitor_launcher import main;"
        "raise SystemExit(main())"
    )

    command = [
        sys.executable,
        "-c",
        bootstrap,
        str(runtime["shutdown"]),
        "--config",
        str(runtime["config"]),
        "--db",
        str(runtime["database"]),
        "--stop-on-error",
    ]

    if cycles is not None:
        command.extend([
            "--cycles",
            str(cycles),
        ])

    with runtime["log"].open(
        "a",
        encoding="utf-8",
    ) as output:

        return subprocess.Popen(
            command,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
        )



def read_parent_identity(parent, identity_path, timeout=30):
    """Read a published identity with bounded retries."""

    import json

    deadline = time.monotonic() + timeout
    last_error = None

    while True:
        assert parent.poll() is None, (
            "Test parent exited before publishing identity."
        )

        try:
            return json.loads(
                identity_path.read_text(encoding="utf-8")
            )

        except (FileNotFoundError, PermissionError) as exc:
            last_error = exc

        if time.monotonic() >= deadline:
            raise AssertionError(
                "Unable to read test parent identity "
                "within the allowed timeout."
            ) from last_error

        time.sleep(0.05)


def diagnostics(runtime):
    if not runtime["log"].exists():
        return "No subprocess log available."

    return runtime["log"].read_text(
        encoding="utf-8",
        errors="replace",
    )[-6000:]


def wait_for_collection(process, runtime, timeout=45):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:

        if process.poll() is not None:
            pytest.fail(
                "Monitor exited unexpectedly.\n"
                + diagnostics(runtime)
            )

        status = read_network_status(
            runtime["database"]
        )

        if (
            status["completed_cycles"] >= 1
            and status["collector_status"]
            in {"active", "degraded"}
        ):
            return status

        time.sleep(0.1)

    pytest.fail(
        "Timed out waiting for collection.\n"
        + diagnostics(runtime)
    )


def ensure_exit(process, controller):
    try:
        if process.poll() is None:
            controller.request_stop()

            try:
                process.wait(timeout=15)

            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)

    finally:
        if process.poll() is not None:
            controller.cleanup()


def verify_database(runtime, expected_snapshots):
    database = runtime["database"]

    summary = get_network_database_summary(
        db_path=database
    )

    assert (
        summary["total_snapshots"]
        == expected_snapshots
    )

    connection = sqlite3.connect(database)

    try:
        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

    finally:
        connection.close()

    with MonitorLock(database) as lock:
        assert lock.acquired


def test_live_graceful_shutdown(runtime):
    controller = ShutdownController(
        str(uuid.uuid4()),
        root=runtime["shutdown"],
    )

    process = start_monitor(
        runtime,
        controller,
    )

    try:
        active = wait_for_collection(
            process,
            runtime,
        )

        assert active["failed_cycles"] == 0

        started = time.monotonic()

        controller.request_stop()

        exit_code = process.wait(timeout=15)

        elapsed = time.monotonic() - started

        assert exit_code == 0, diagnostics(runtime)
        assert elapsed < 15

        stopped = read_network_status(
            runtime["database"]
        )

        assert stopped["collector_status"] == "stopped"
        assert stopped["failed_cycles"] == 0
        assert stopped["completed_cycles"] >= 1
        assert stopped["stopped_at"] is not None

        verify_database(
            runtime,
            stopped["completed_cycles"],
        )

        print(
            f"\nPASS: Graceful shutdown in "
            f"{elapsed:.2f} seconds."
        )

        print("PASS: Database integrity verified.")
        print("PASS: Monitoring lock released.")

    finally:
        ensure_exit(process, controller)

    assert not controller.path.exists()


def test_live_shutdown_before_collection(runtime):
    controller = ShutdownController(
        str(uuid.uuid4()),
        root=runtime["shutdown"],
    )

    controller.request_stop()

    process = start_monitor(
        runtime,
        controller,
    )

    try:
        assert process.wait(timeout=30) == 0, (
            diagnostics(runtime)
        )

        status = read_network_status(
            runtime["database"]
        )

        assert status["collector_status"] == "stopped"
        assert status["attempted_cycles"] == 0
        assert status["completed_cycles"] == 0
        assert status["failed_cycles"] == 0

        with MonitorLock(
            runtime["database"]
        ) as lock:
            assert lock.acquired

        print(
            "\nPASS: Existing shutdown request "
            "prevented collection."
        )

    finally:
        ensure_exit(process, controller)


def test_live_restart_after_shutdown(runtime):
    first_controller = ShutdownController(
        str(uuid.uuid4()),
        root=runtime["shutdown"],
    )

    first_process = start_monitor(
        runtime,
        first_controller,
    )

    try:
        wait_for_collection(
            first_process,
            runtime,
        )

        first_controller.request_stop()

        assert first_process.wait(timeout=15) == 0

        first_status = read_network_status(
            runtime["database"]
        )

        assert (
            first_status["collector_status"]
            == "stopped"
        )

        first_cycles = first_status["completed_cycles"]

        verify_database(runtime, first_cycles)

    finally:
        ensure_exit(
            first_process,
            first_controller,
        )

    second_controller = ShutdownController(
        str(uuid.uuid4()),
        root=runtime["shutdown"],
    )

    second_process = start_monitor(
        runtime,
        second_controller,
        cycles=1,
    )

    try:
        assert second_process.wait(timeout=45) == 0, (
            diagnostics(runtime)
        )

        second_status = read_network_status(
            runtime["database"]
        )

        assert (
            second_status["collector_status"]
            == "stopped"
        )

        assert second_status["completed_cycles"] == 1
        assert second_status["failed_cycles"] == 0

        assert (
            first_status["session_id"]
            != second_status["session_id"]
        )

        verify_database(
            runtime,
            first_cycles + 1,
        )

        print("\nPASS: Monitor restarted successfully.")
        print("PASS: New monitoring session created.")
        print("PASS: Previous network history preserved.")

    finally:
        ensure_exit(
            second_process,
            second_controller,
        )


def test_network_recovers_after_forced_parent_termination(
    runtime,
):
    """Verify network shutdown and recovery after parent loss."""

    import psutil

    from app.shutdown_control import (
        PARENT_PID_ENV,
        PARENT_CREATED_ENV,
        parent_is_alive,
    )

    root = runtime["config"].parent

    session_id = str(uuid.uuid4())

    identity_path = root / "parent-environment.json"
    release_path = root / "release-parent"

    parent_script = r"""
import json
import sys
import time

from pathlib import Path
from app.shutdown_control import ShutdownController

root = Path(sys.argv[1])

controller = ShutdownController(
    sys.argv[2],
    root=root / "shutdown",
)

temporary = root / "parent-environment.tmp"

temporary.write_text(
    json.dumps(controller.environment()),
    encoding="utf-8",
)

temporary.replace(root / "parent-environment.json")

deadline = time.monotonic() + 120

while not (root / "release-parent").exists():

    if time.monotonic() >= deadline:
        break

    time.sleep(0.05)
"""

    environment = os.environ.copy()

    for key in (
        "ALLAMSEC_SHUTDOWN_SESSION",
        "ALLAMSEC_PARENT_PID",
        "ALLAMSEC_PARENT_CREATED",
    ):
        environment.pop(key, None)

    parent = subprocess.Popen(
        [
            sys.executable,
            "-c",
            parent_script,
            str(root),
            session_id,
        ],
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    process = None
    controller = None
    actual_parent = None

    try:

        identity = read_parent_identity(
            parent,
            identity_path,
        )

        parent_pid = int(identity[PARENT_PID_ENV])

        parent_created = float(
            identity[PARENT_CREATED_ENV]
        )

        candidate = psutil.Process(parent_pid)

        assert abs(
            candidate.create_time() - parent_created
        ) <= 0.001

        launched_parent = psutil.Process(parent.pid)

        owned_processes = [
            launched_parent,
            *launched_parent.children(recursive=True),
        ]

        assert any(
            owned.pid == parent_pid
            and abs(
                owned.create_time() - parent_created
            ) <= 0.001
            for owned in owned_processes
        )

        actual_parent = candidate

        controller = ShutdownController(
            session_id,
            root=runtime["shutdown"],
        )

        controller.parent_pid = parent_pid
        controller.parent_created_at = parent_created

        process = start_monitor(
            runtime,
            controller,
        )

        active = wait_for_collection(
            process,
            runtime,
        )

        assert active["failed_cycles"] == 0
        assert active["completed_cycles"] >= 1

        assert parent_is_alive(
            parent_pid,
            parent_created,
        )

        assert not controller.path.exists()

        print("\nPASS: Network monitor is collecting.")

        started = time.monotonic()

        # Terminate only the verified temporary test parent.
        actual_parent.kill()

        deadline = time.monotonic() + 10

        while parent_is_alive(
            parent_pid,
            parent_created,
        ):

            assert time.monotonic() < deadline, (
                "Test parent did not terminate."
            )

            time.sleep(0.05)

        parent.wait(timeout=10)

        assert process.wait(timeout=15) == 0, (
            diagnostics(runtime)
        )

        elapsed = time.monotonic() - started

        assert not controller.path.exists()

        stopped = read_network_status(
            runtime["database"]
        )

        assert stopped["collector_status"] == "stopped"
        assert stopped["failed_cycles"] == 0
        assert stopped["stopped_at"] is not None

        assert (
            stopped["completed_cycles"]
            >= active["completed_cycles"]
        )

        assert (
            stopped["session_id"]
            == active["session_id"]
        )

        first_cycles = stopped["completed_cycles"]

        verify_database(
            runtime,
            first_cycles,
        )

        print(
            f"PASS: Network monitor exited after "
            f"parent termination in {elapsed:.3f}s."
        )

        print("PASS: No shutdown marker was required.")
        print("PASS: Final monitoring status persisted.")
        print("PASS: Database integrity verified.")
        print("PASS: Monitoring lock released.")

        # Verify that collection does not continue after exit.
        time.sleep(0.5)

        unchanged = read_network_status(
            runtime["database"]
        )

        assert unchanged == stopped

        verify_database(
            runtime,
            first_cycles,
        )

        print("PASS: Collection stopped completely.")

        # Restart using the same database.
        replacement = ShutdownController(
            str(uuid.uuid4()),
            root=runtime["shutdown"],
        )

        restarted = start_monitor(
            runtime,
            replacement,
            cycles=1,
        )

        try:

            assert restarted.wait(timeout=45) == 0, (
                diagnostics(runtime)
            )

            recovered = read_network_status(
                runtime["database"]
            )

            assert (
                recovered["collector_status"]
                == "stopped"
            )

            assert recovered["completed_cycles"] == 1
            assert recovered["failed_cycles"] == 0

            assert (
                recovered["session_id"]
                != stopped["session_id"]
            )

            verify_database(
                runtime,
                first_cycles + 1,
            )

            print("PASS: Network monitor restarted.")
            print("PASS: New monitoring session created.")
            print("PASS: Previous network history preserved.")
            print("PASS: New snapshot saved successfully.")
            print("PASS: Database integrity remains valid.")

        finally:

            ensure_exit(
                restarted,
                replacement,
            )

    finally:

        try:

            if process is not None and controller is not None:

                ensure_exit(
                    process,
                    controller,
                )

        finally:

            release_path.touch()

            if parent.poll() is None:

                try:

                    parent.wait(timeout=10)

                except subprocess.TimeoutExpired:

                    if (
                        actual_parent is not None
                        and actual_parent.is_running()
                    ):

                        try:
                            actual_parent.kill()

                        except psutil.NoSuchProcess:
                            pass

                    if parent.poll() is None:
                        parent.kill()

                    parent.wait(timeout=5)

    assert not controller.path.exists()
