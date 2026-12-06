"""Isolated subprocess tests for authentication monitoring."""

import json
import os
import sqlite3
import subprocess
import sys
import time
import uuid

from copy import deepcopy
from pathlib import Path

import psutil
import pytest

from app import monitoring_status as health
from app.config_manager import DEFAULT_CONFIG
from app.shutdown_control import ShutdownController
from app.windows_checkpoint import load_checkpoint
from database.db_manager import initialize_database


PROJECT_ROOT = Path(__file__).resolve().parents[1]


MONITOR_SCRIPT = r"""
import sys
import time

from pathlib import Path
from functools import partial
from datetime import datetime, timedelta

from app import shutdown_control
from app import monitoring_status
from app import windows_monitor
from app import windows_ingest
from app import monitor_launcher

root = Path(sys.argv.pop(1))
mode = sys.argv.pop(1)

database = root / "authentication.db"

shutdown_control.SHUTDOWN_DIR = root / "shutdown"
monitoring_status.STATUS_PATH = root / "monitoring_status.json"

# Preserve the real ingestion and recovery implementations.
# Explicitly redirect all database operations.
windows_monitor.ingest_windows_events = partial(
    windows_ingest.ingest_windows_events,
    db_path=database,
)

windows_monitor.recover_windows_detection = partial(
    windows_ingest.recover_windows_detection,
    db_path=database,
)

original_collector = monitor_launcher.collect_restricted_events


def make_event(record_id):
    return {
        "windows_record_id": record_id,
        "event_origin": "windows_security",
        "event_type": "SUCCESS_LOGIN",
        "timestamp": (
            datetime(2026, 1, 1)
            + timedelta(seconds=record_id)
        ),
        "username": "allamsec_test_account",
        "ip_address": "127.0.0.1",
        "is_remote_authentication": False,
    }


def controlled_collector(
    last_record_id=None,
    batch_size=500,
):
    with (root / "collector_calls.txt").open(
        "a", encoding="utf-8"
    ) as output:
        output.write(f"{last_record_id}\n")

    if mode == "blocked":
        (root / "collection-started").touch()

        deadline = time.monotonic() + 30

        while not (root / "release-collection").exists():
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    "Test collection release timed out."
                )

            time.sleep(0.05)

    if mode == "live":
        return original_collector(
            last_record_id=last_record_id,
            batch_size=batch_size,
        )

    if mode == "empty":
        return [], 0

    if mode == "restart":
        available = [100, 101, 102]
    else:
        available = [100, 101]

    selected = [
        record_id
        for record_id in available
        if last_record_id is None
        or record_id > last_record_id
    ][:batch_size]

    return [
        make_event(record_id)
        for record_id in selected
    ], 0


monitor_launcher.collect_restricted_events = (
    controlled_collector
)

raise SystemExit(monitor_launcher.main())
"""


PARENT_SCRIPT = r"""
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

temporary.replace(
    root / "parent-environment.json"
)

deadline = time.monotonic() + 120

while not (root / "release-parent").exists():
    if time.monotonic() >= deadline:
        break

    time.sleep(0.05)
"""


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    root = tmp_path

    database = root / "authentication.db"
    checkpoint = root / "checkpoint.json"
    status_path = root / "monitoring_status.json"

    monkeypatch.setattr(
        health,
        "STATUS_PATH",
        status_path,
    )

    initialize_database(database)

    config = deepcopy(DEFAULT_CONFIG)

    config["monitoring"].update({
        "interval_seconds": 60,
        "max_events": 2,
        "checkpoint_path": str(checkpoint),
    })

    config["notifications"]["email_enabled"] = False

    config_path = root / "config.json"

    config_path.write_text(
        json.dumps(config),
        encoding="utf-8",
    )

    processes = []
    controllers = []

    environment = os.environ.copy()

    for name in (
        "ALLAMSEC_SESSION_ID",
        "ALLAMSEC_SHUTDOWN_SESSION",
        "ALLAMSEC_PARENT_PID",
        "ALLAMSEC_PARENT_CREATED",
    ):
        environment.pop(name, None)

    environment["PYTHONUNBUFFERED"] = "1"

    def launch(script, arguments, env, name):
        log_path = root / f"{name}.log"

        with log_path.open(
            "a", encoding="utf-8"
        ) as output:

            process = subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    "-c",
                    script,
                    *map(str, arguments),
                ],
                cwd=PROJECT_ROOT,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
            )

        processes.append(process)

        return process

    def create_controller():
        controller = ShutdownController(
            str(uuid.uuid4()),
            root=root / "shutdown",
        )

        controllers.append(controller)

        return controller

    def start_monitor(controller, mode="normal", cycles=None):
        env = environment.copy()

        env.update(controller.environment())

        session_id = env["ALLAMSEC_SHUTDOWN_SESSION"]

        env["ALLAMSEC_SESSION_ID"] = session_id

        health.initialize_status(
            session_id,
            {
                "allowed": True,
                "reason": "access_granted",
                "message": "Isolated test session.",
            },
            interval_seconds=60,
        )

        arguments = [
            root,
            mode,
            "--config",
            config_path,
        ]

        if cycles is not None:
            arguments.extend([
                "--cycles",
                str(cycles),
            ])

        return launch(
            MONITOR_SCRIPT,
            arguments,
            env,
            "authentication-monitor",
        )

    def start_parent(session_id):
        return launch(
            PARENT_SCRIPT,
            [root, session_id],
            environment.copy(),
            "test-parent",
        )

    try:
        yield {
            "root": root,
            "database": database,
            "checkpoint": checkpoint,
            "status": status_path,
            "config": config_path,
            "create_controller": create_controller,
            "start_monitor": start_monitor,
            "start_parent": start_parent,
        }

    finally:
        (root / "release-collection").touch()
        (root / "release-parent").touch()

        for controller in controllers:
            controller.request_stop()

        for process in reversed(processes):
            if process.poll() is not None:
                continue

            try:
                process.wait(timeout=15)

            except subprocess.TimeoutExpired:
                try:
                    owned = psutil.Process(process.pid)

                    descendants = owned.children(
                        recursive=True
                    )

                except psutil.NoSuchProcess:
                    descendants = []

                for child in reversed(descendants):
                    try:
                        child.kill()
                    except psutil.NoSuchProcess:
                        pass

                psutil.wait_procs(
                    descendants,
                    timeout=5,
                )

                if process.poll() is None:
                    process.kill()

                process.wait(timeout=10)

        for controller in controllers:
            controller.cleanup()


def diagnostics(runtime):
    output = []

    for path in runtime["root"].glob("*.log"):
        output.append(
            f"\n--- {path.name} ---\n"
            + path.read_text(
                encoding="utf-8",
                errors="replace",
            )[-6000:]
        )

    return "\n".join(output)


def wait_until(predicate, timeout=30):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        result = predicate()

        if result:
            return result

        time.sleep(0.05)

    pytest.fail("Timed out waiting for test condition.")


def wait_for_collection(process, runtime):
    def ready():
        assert process.poll() is None, diagnostics(runtime)

        status = health.read_status()

        if (
            status["collector_status"] == "active"
            and status["completed_cycles"] >= 1
        ):
            return status

        return None

    return wait_until(ready)


def verify_database(runtime, expected_ids):
    connection = sqlite3.connect(
        runtime["database"]
    )

    try:
        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchall() == [("ok",)]

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

        rows = connection.execute("""
            SELECT event_data
            FROM security_events
            WHERE event_source = 'authentication'
        """).fetchall()

        record_ids = sorted(
            int(json.loads(row[0])["windows_record_id"])
            for row in rows
        )

        assert record_ids == sorted(expected_ids)

        assert len(record_ids) == len(set(record_ids))

    finally:
        connection.close()


def test_isolated_authentication_collection(runtime):
    controller = runtime["create_controller"]()

    process = runtime["start_monitor"](
        controller,
        cycles=1,
    )

    assert process.wait(timeout=30) == 0, (
        diagnostics(runtime)
    )

    status = health.read_status()

    assert status["collector_status"] == "inactive"
    assert status["completed_cycles"] == 1
    assert status["collection_errors"] == 0
    assert status["total_saved_events"] == 2

    assert load_checkpoint(
        runtime["checkpoint"]
    ) == 101

    verify_database(runtime, [100, 101])

    print("\nPASS: Isolated authentication collection.")
    print("PASS: Real ingestion engine executed.")
    print("PASS: Checkpoint persisted.")
    print("PASS: Database integrity verified.")


def test_isolated_authentication_restart(runtime):
    first = runtime["create_controller"]()

    process = runtime["start_monitor"](
        first,
        cycles=1,
    )

    assert process.wait(timeout=30) == 0, (
        diagnostics(runtime)
    )

    verify_database(runtime, [100, 101])

    second = runtime["create_controller"]()

    restarted = runtime["start_monitor"](
        second,
        mode="restart",
        cycles=1,
    )

    assert restarted.wait(timeout=30) == 0, (
        diagnostics(runtime)
    )

    status = health.read_status()

    assert status["collector_status"] == "inactive"
    assert status["completed_cycles"] == 1
    assert status["collection_errors"] == 0
    assert status["total_saved_events"] == 1

    assert load_checkpoint(
        runtime["checkpoint"]
    ) == 102

    verify_database(runtime, [100, 101, 102])

    calls = (
        runtime["root"] / "collector_calls.txt"
    ).read_text(
        encoding="utf-8"
    ).splitlines()

    assert calls == ["None", "101", "101"]

    print("\nPASS: Authentication monitor restarted.")
    print("PASS: Previous checkpoint restored.")
    print("PASS: Previous events preserved.")
    print("PASS: No duplicate events inserted.")


def test_isolated_authentication_graceful_shutdown(runtime):
    controller = runtime["create_controller"]()

    process = runtime["start_monitor"](
        controller,
    )

    active = wait_for_collection(
        process,
        runtime,
    )

    assert active["collection_errors"] == 0
    assert active["total_saved_events"] == 2

    started = time.monotonic()

    controller.request_stop()

    assert process.wait(timeout=15) == 0, (
        diagnostics(runtime)
    )

    elapsed = time.monotonic() - started

    status = health.read_status()

    assert status["collector_status"] == "inactive"
    assert status["completed_cycles"] == 1
    assert status["collection_errors"] == 0

    assert load_checkpoint(
        runtime["checkpoint"]
    ) == 101

    verify_database(runtime, [100, 101])

    print(
        f"\nPASS: Authentication monitor stopped "
        f"in {elapsed:.3f}s."
    )

    print("PASS: Final monitoring status persisted.")
    print("PASS: Checkpoint preserved.")
    print("PASS: Database integrity verified.")


def create_managed_test_parent(runtime):
    """Launch and verify an isolated parent process."""

    controller = runtime["create_controller"]()

    session_id = controller.environment()[
        "ALLAMSEC_SHUTDOWN_SESSION"
    ]

    parent = runtime["start_parent"](session_id)

    identity_path = (
        runtime["root"] / "parent-environment.json"
    )

    deadline = time.monotonic() + 30
    last_error = None

    while True:
        assert parent.poll() is None, (
            diagnostics(runtime)
        )

        try:
            identity = json.loads(
                identity_path.read_text(
                    encoding="utf-8"
                )
            )

            break

        except (FileNotFoundError, PermissionError) as exc:
            last_error = exc

        if time.monotonic() >= deadline:
            raise AssertionError(
                "Unable to read parent identity file "
                "within 30 seconds."
                + diagnostics(runtime)
            ) from last_error

        time.sleep(0.05)

    assert (
        identity["ALLAMSEC_SHUTDOWN_SESSION"]
        == session_id
    )

    parent_pid = int(
        identity["ALLAMSEC_PARENT_PID"]
    )

    parent_created = float(
        identity["ALLAMSEC_PARENT_CREATED"]
    )

    launched = psutil.Process(parent.pid)

    owned = [
        launched,
        *launched.children(recursive=True),
    ]

    assert any(
        process.pid == parent_pid
        and abs(
            process.create_time() - parent_created
        ) <= 0.001
        for process in owned
    ), "Reported parent does not belong to this test."

    actual_parent = psutil.Process(parent_pid)

    assert abs(
        actual_parent.create_time() - parent_created
    ) <= 0.001

    controller.parent_pid = parent_pid
    controller.parent_created_at = parent_created

    assert controller.environment() == identity

    return controller, parent, actual_parent


def terminate_test_parent(
    controller,
    parent,
    actual_parent,
):
    """Terminate only the verified temporary parent."""

    from app.shutdown_control import parent_is_alive

    assert parent_is_alive(
        controller.parent_pid,
        controller.parent_created_at,
    )

    assert actual_parent.pid == controller.parent_pid

    assert abs(
        actual_parent.create_time()
        - controller.parent_created_at
    ) <= 0.001

    assert not controller.path.exists()

    actual_parent.kill()

    wait_until(
        lambda: not parent_is_alive(
            controller.parent_pid,
            controller.parent_created_at,
        ),
        timeout=10,
    )

    parent.wait(timeout=10)

    assert not controller.path.exists()


def verify_stopped_authentication(
    runtime,
    process,
    controller,
    expected_ids,
    expected_checkpoint,
):
    """Verify successful parent-loss shutdown."""

    assert process.wait(timeout=15) == 0, (
        diagnostics(runtime)
    )

    assert not controller.path.exists()

    status = health.read_status()

    assert status["collector_status"] == "inactive"
    assert status["collection_errors"] == 0
    assert status["completed_cycles"] == 1

    assert load_checkpoint(
        runtime["checkpoint"]
    ) == expected_checkpoint

    verify_database(
        runtime,
        expected_ids,
    )

    return status


def test_authentication_parent_loss_while_waiting(runtime):
    """Stop after parent loss during the monitoring interval."""

    controller, parent, actual_parent = (
        create_managed_test_parent(runtime)
    )

    process = runtime["start_monitor"](
        controller,
    )

    active = wait_for_collection(
        process,
        runtime,
    )

    assert active["total_saved_events"] == 2
    assert active["collection_errors"] == 0

    verify_database(runtime, [100, 101])

    started = time.monotonic()

    terminate_test_parent(
        controller,
        parent,
        actual_parent,
    )

    stopped = verify_stopped_authentication(
        runtime,
        process,
        controller,
        expected_ids=[100, 101],
        expected_checkpoint=101,
    )

    elapsed = time.monotonic() - started

    assert stopped["total_saved_events"] == 2

    assert (
        stopped["session_id"]
        == active["session_id"]
    )

    calls_path = (
        runtime["root"] / "collector_calls.txt"
    )

    calls = calls_path.read_text(
        encoding="utf-8"
    )

    time.sleep(0.5)

    assert health.read_status() == stopped

    assert calls_path.read_text(
        encoding="utf-8"
    ) == calls

    verify_database(runtime, [100, 101])

    print(
        f"\nPASS: Authentication monitor detected "
        f"parent loss in {elapsed:.3f}s."
    )

    print("PASS: Monitoring interval interrupted.")
    print("PASS: No shutdown marker required.")
    print("PASS: No additional collection after exit.")
    print("PASS: Checkpoint and database preserved.")


def test_authentication_parent_loss_during_collection(
    runtime,
):
    """Finish an active collection before shutting down."""

    controller, parent, actual_parent = (
        create_managed_test_parent(runtime)
    )

    process = runtime["start_monitor"](
        controller,
        mode="blocked",
    )

    started_path = (
        runtime["root"] / "collection-started"
    )

    release_path = (
        runtime["root"] / "release-collection"
    )

    def collection_started():
        assert process.poll() is None, (
            diagnostics(runtime)
        )

        return started_path.exists()

    wait_until(collection_started)

    assert not release_path.exists()

    verify_database(runtime, [])

    print("\nPASS: Authentication collection is in progress.")

    terminate_test_parent(
        controller,
        parent,
        actual_parent,
    )

    # The collector must finish its current operation
    # rather than abandoning the active batch.
    assert process.poll() is None

    assert not controller.path.exists()

    verify_database(runtime, [])

    print("PASS: Parent terminated during collection.")

    release_path.touch()

    stopped = verify_stopped_authentication(
        runtime,
        process,
        controller,
        expected_ids=[100, 101],
        expected_checkpoint=101,
    )

    assert stopped["total_saved_events"] == 2

    calls = (
        runtime["root"] / "collector_calls.txt"
    ).read_text(
        encoding="utf-8"
    ).splitlines()

    assert calls == ["None"]

    print("PASS: Active collection completed safely.")
    print("PASS: Both authentication events saved.")
    print("PASS: Checkpoint advanced correctly.")
    print("PASS: No subsequent collection started.")
    print("PASS: Database integrity verified.")
    print("PASS: Monitor exited without shutdown marker.")


def test_authentication_restart_after_parent_loss(runtime):
    """Resume collection without losing or duplicating events."""

    controller, parent, actual_parent = (
        create_managed_test_parent(runtime)
    )

    process = runtime["start_monitor"](
        controller,
    )

    active = wait_for_collection(
        process,
        runtime,
    )

    assert active["total_saved_events"] == 2

    terminate_test_parent(
        controller,
        parent,
        actual_parent,
    )

    stopped = verify_stopped_authentication(
        runtime,
        process,
        controller,
        expected_ids=[100, 101],
        expected_checkpoint=101,
    )

    replacement = runtime["create_controller"]()

    restarted = runtime["start_monitor"](
        replacement,
        mode="restart",
        cycles=1,
    )

    assert restarted.wait(timeout=30) == 0, (
        diagnostics(runtime)
    )

    recovered = health.read_status()

    assert recovered["collector_status"] == "inactive"
    assert recovered["collection_errors"] == 0
    assert recovered["completed_cycles"] == 1
    assert recovered["total_saved_events"] == 1

    assert (
        recovered["session_id"]
        != stopped["session_id"]
    )

    assert load_checkpoint(
        runtime["checkpoint"]
    ) == 102

    verify_database(
        runtime,
        [100, 101, 102],
    )

    calls = (
        runtime["root"] / "collector_calls.txt"
    ).read_text(
        encoding="utf-8"
    ).splitlines()

    assert calls == ["None", "101", "101"]

    assert not controller.path.exists()
    assert not replacement.path.exists()

    print("\nPASS: Authentication restarted after parent loss.")
    print("PASS: New monitoring session established.")
    print("PASS: Previous checkpoint restored.")
    print("PASS: Existing authentication history preserved.")
    print("PASS: New authentication event saved.")
    print("PASS: No duplicate authentication events.")
    print("PASS: Final database integrity verified.")


@pytest.fixture
def live_authentication_access():
    """Require explicit permission to run live Windows tests."""

    if sys.platform != "win32":
        pytest.skip("Live authentication requires Windows.")

    if os.environ.get("ALLAMSEC_LIVE_AUTH_TESTS") != "1":
        pytest.skip(
            "Live authentication testing is not enabled."
        )

    from app.windows_permissions import (
        check_security_log_access,
    )

    permission = check_security_log_access()

    if not permission["allowed"]:
        pytest.fail(
            "Windows Security log access is unavailable."
        )

    return permission


def read_live_authentication_ids(runtime):
    """Inspect persisted authentication record identities."""

    connection = sqlite3.connect(
        runtime["database"]
    )

    try:
        rows = connection.execute("""
            SELECT event_data
            FROM security_events
            WHERE event_source = 'authentication'
        """).fetchall()

        record_ids = sorted(
            int(json.loads(row[0])["windows_record_id"])
            for row in rows
        )

        assert all(
            record_id > 0
            for record_id in record_ids
        )

        assert len(record_ids) == len(set(record_ids))

        return record_ids

    finally:
        connection.close()


def verify_live_authentication_database(runtime):
    """Verify live event persistence and checkpoint integrity."""

    record_ids = read_live_authentication_ids(
        runtime
    )

    verify_database(
        runtime,
        record_ids,
    )

    if record_ids:
        checkpoint = load_checkpoint(
            runtime["checkpoint"]
        )

        assert type(checkpoint) is int

        assert checkpoint >= max(record_ids)

    return record_ids


def test_live_windows_authentication_collection(
    runtime,
    live_authentication_access,
):
    """Collect actual Windows authentication events."""

    controller = runtime["create_controller"]()

    process = runtime["start_monitor"](
        controller,
        mode="live",
        cycles=1,
    )

    assert process.wait(timeout=90) == 0, (
        "Live authentication monitor failed."
    )

    status = health.read_status()

    assert status["collector_status"] == "inactive"
    assert status["completed_cycles"] == 1
    assert status["collection_errors"] == 0

    record_ids = (
        verify_live_authentication_database(runtime)
    )

    assert status["total_saved_events"] == len(
        record_ids
    )

    if not record_ids:
        pytest.skip(
            "Collection succeeded but returned no "
            "persisted authentication events."
        )

    print("\nPASS: Actual Windows Security log accessed.")
    print("PASS: Restricted event reader executed.")
    print("PASS: Windows authentication events parsed.")

    print(
        f"PASS: {len(record_ids)} real authentication "
        "events persisted."
    )

    print("PASS: No duplicate record identities.")
    print("PASS: Checkpoint verified.")
    print("PASS: SQLite database integrity verified.")
    print("PASS: Authentication monitor exited normally.")


def test_live_windows_authentication_parent_loss(
    runtime,
    live_authentication_access,
):
    """Verify parent-loss shutdown using real Windows events."""

    controller, parent, actual_parent = (
        create_managed_test_parent(runtime)
    )

    process = runtime["start_monitor"](
        controller,
        mode="live",
    )

    def collection_ready():
        assert process.poll() is None, (
            "Live authentication monitor exited early."
        )

        status = health.read_status()

        if (
            status["collector_status"] == "active"
            and status["completed_cycles"] >= 1
        ):
            return status

        return None

    active = wait_until(
        collection_ready,
        timeout=90,
    )

    assert active["collection_errors"] == 0

    before = verify_live_authentication_database(
        runtime
    )

    checkpoint_before = load_checkpoint(
        runtime["checkpoint"]
    )

    started = time.monotonic()

    terminate_test_parent(
        controller,
        parent,
        actual_parent,
    )

    assert process.wait(timeout=15) == 0, (
        "Authentication monitor did not exit cleanly."
    )

    elapsed = time.monotonic() - started

    stopped = health.read_status()

    assert stopped["collector_status"] == "inactive"
    assert stopped["collection_errors"] == 0

    assert (
        stopped["session_id"]
        == active["session_id"]
    )

    assert (
        stopped["completed_cycles"]
        == active["completed_cycles"]
    )

    assert not controller.path.exists()

    after = verify_live_authentication_database(
        runtime
    )

    assert before == after

    assert load_checkpoint(
        runtime["checkpoint"]
    ) == checkpoint_before

    time.sleep(0.5)

    assert health.read_status() == stopped

    if not before:
        pytest.skip(
            "Parent-loss shutdown succeeded, but no "
            "authentication records were available."
        )

    print("\nPASS: Live authentication collection completed.")

    print(
        f"PASS: Parent-loss shutdown completed "
        f"in {elapsed:.3f}s."
    )

    print(
        f"PASS: All {len(before)} authentication "
        "record identities preserved."
    )

    print("PASS: No shutdown marker required.")
    print("PASS: Checkpoint unchanged.")
    print("PASS: Database integrity preserved.")
    print("PASS: Final monitoring status persisted.")
    print("PASS: No subsequent collection occurred.")


def snapshot_live_authentication_events(runtime):
    """Capture persisted events for recovery comparison."""

    connection = sqlite3.connect(
        runtime["database"]
    )

    try:
        rows = connection.execute("""
            SELECT event_data
            FROM security_events
            WHERE event_source = 'authentication'
        """).fetchall()

        events = {}

        for row in rows:
            event = json.loads(row[0])

            record_id = int(
                event["windows_record_id"]
            )

            assert record_id > 0

            assert record_id not in events, (
                "Duplicate authentication record detected."
            )

            events[record_id] = row[0]

        return events

    finally:
        connection.close()


def test_live_windows_authentication_restart_after_parent_loss(
    runtime,
    live_authentication_access,
):
    """Resume actual Windows collection after parent loss."""

    controller, parent, actual_parent = (
        create_managed_test_parent(runtime)
    )

    process = runtime["start_monitor"](
        controller,
        mode="live",
    )

    def collection_ready():
        assert process.poll() is None, (
            "Live authentication monitor exited early."
        )

        status = health.read_status()

        if (
            status["collector_status"] == "active"
            and status["completed_cycles"] >= 1
        ):
            return status

        return None

    active = wait_until(
        collection_ready,
        timeout=90,
    )

    assert active["collection_errors"] == 0

    original_ids = (
        verify_live_authentication_database(runtime)
    )

    original_events = (
        snapshot_live_authentication_events(runtime)
    )

    if not original_ids:
        pytest.skip(
            "No authentication records available "
            "for live recovery verification."
        )

    original_checkpoint = load_checkpoint(
        runtime["checkpoint"]
    )

    assert type(original_checkpoint) is int

    assert original_checkpoint >= max(
        original_ids
    )

    assert set(original_events) == set(
        original_ids
    )

    print(
        f"\nPASS: Initial collection persisted "
        f"{len(original_ids)} authentication events."
    )

    print("PASS: Initial checkpoint verified.")

    terminate_test_parent(
        controller,
        parent,
        actual_parent,
    )

    assert process.wait(timeout=15) == 0

    stopped = health.read_status()

    assert stopped["collector_status"] == "inactive"
    assert stopped["collection_errors"] == 0

    assert (
        stopped["session_id"]
        == active["session_id"]
    )

    assert not controller.path.exists()

    assert load_checkpoint(
        runtime["checkpoint"]
    ) == original_checkpoint

    assert (
        snapshot_live_authentication_events(runtime)
        == original_events
    ), "Existing event contents changed during shutdown."

    verify_live_authentication_database(runtime)

    print("PASS: Parent terminated unexpectedly.")
    print("PASS: Authentication monitor exited safely.")
    print("PASS: Original event contents preserved.")
    print("PASS: Checkpoint preserved after parent loss.")

    calls_path = (
        runtime["root"] / "collector_calls.txt"
    )

    previous_calls = calls_path.read_text(
        encoding="utf-8"
    ).splitlines()

    replacement = runtime["create_controller"]()

    restarted = runtime["start_monitor"](
        replacement,
        mode="live",
        cycles=1,
    )

    assert restarted.wait(timeout=90) == 0, (
        "Live authentication restart failed."
    )

    recovered = health.read_status()

    assert recovered["collector_status"] == "inactive"
    assert recovered["collection_errors"] == 0
    assert recovered["completed_cycles"] == 1

    assert (
        recovered["session_id"]
        != stopped["session_id"]
    )

    assert (
        recovered["session_id"]
        == replacement.environment()[
            "ALLAMSEC_SHUTDOWN_SESSION"
        ]
    )

    all_calls = calls_path.read_text(
        encoding="utf-8"
    ).splitlines()

    restart_calls = all_calls[
        len(previous_calls):
    ]

    assert restart_calls, (
        "No collection calls occurred after restart."
    )

    assert restart_calls[0] == str(
        original_checkpoint
    ), "Restart did not use the saved checkpoint."

    assert all(
        int(record_id) >= original_checkpoint
        for record_id in restart_calls
    ), "Collection moved behind the saved checkpoint."

    final_ids = (
        verify_live_authentication_database(runtime)
    )

    final_events = (
        snapshot_live_authentication_events(runtime)
    )

    final_checkpoint = load_checkpoint(
        runtime["checkpoint"]
    )

    assert type(final_checkpoint) is int

    assert final_checkpoint >= original_checkpoint

    assert final_checkpoint >= max(final_ids)

    assert set(original_ids).issubset(
        final_ids
    )

    assert all(
        final_events.get(record_id) == event_data
        for record_id, event_data
        in original_events.items()
    ), "Previously stored authentication events changed."

    new_ids = set(final_ids) - set(original_ids)

    assert all(
        record_id > original_checkpoint
        for record_id in new_ids
    )

    assert len(final_ids) == (
        len(original_ids) + len(new_ids)
    )

    assert recovered["total_saved_events"] == len(
        new_ids
    )

    assert not controller.path.exists()
    assert not replacement.path.exists()

    time.sleep(0.5)

    assert health.read_status() == recovered

    assert (
        snapshot_live_authentication_events(runtime)
        == final_events
    )

    print("PASS: Authentication monitor restarted.")
    print("PASS: New monitoring session established.")
    print("PASS: Saved checkpoint used for collection.")
    print("PASS: Checkpoint did not move backward.")
    print("PASS: Original authentication records preserved.")

    print(
        f"PASS: {len(new_ids)} additional "
        "authentication events collected."
    )

    print(
        f"PASS: {len(final_ids)} unique authentication "
        "events stored in total."
    )

    print("PASS: No duplicate authentication records.")
    print("PASS: Original event contents unchanged.")
    print("PASS: SQLite integrity and foreign keys verified.")
    print("PASS: Final monitoring status persisted.")
