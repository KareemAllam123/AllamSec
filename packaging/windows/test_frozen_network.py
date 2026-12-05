"""Integration tests for the packaged AllamSec network monitor."""


# Standalone packaging verification, not a pytest module.
__test__ = False

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import tempfile

from contextlib import closing
from copy import deepcopy
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]

sys.path.insert(0, str(PROJECT_ROOT))


from app.config_manager import DEFAULT_CONFIG

from app.monitor_lock import MonitorLock

from app.network_monitoring_status import (
    get_network_status_path,
    read_network_status,
)


def require(condition, message):
    """Raise an explicit verification failure."""

    if not condition:
        raise RuntimeError(message)


def passed(message):
    print(f"PASS: {message}", flush=True)


def prepare_runtime(root, enabled):
    """Create an isolated runtime configuration."""

    root.mkdir(parents=True, exist_ok=False)

    data_root = root / "AllamSec"

    data_root.mkdir()

    config_path = data_root / "config.json"

    db_path = (
        data_root
        / "database"
        / "allamsec.db"
    )

    config = deepcopy(DEFAULT_CONFIG)

    config["network_monitoring"]["enabled"] = enabled

    config["network_monitoring"]["interval_seconds"] = 1

    config_path.write_text(
        json.dumps(config, indent=4),
        encoding="utf-8",
    )

    environment = os.environ.copy()

    environment["LOCALAPPDATA"] = str(root)

    environment.pop("ALLAMSEC_SESSION_ID", None)
    environment.pop("ALLAMSEC_PARENT_LOG_COMPONENT", None)

    return {
        "root": root,
        "data_root": data_root,
        "config_path": config_path,
        "db_path": db_path,
        "environment": environment,
        "log_path": (
            data_root
            / "logs"
            / "network-monitor.log"
        ),
    }


def run_monitor(exe, runtime, cycles):
    """Run a bounded frozen monitoring session."""

    command = [
        str(exe),
        "--network-monitor",
        "--config",
        str(runtime["config_path"]),
        "--db",
        str(runtime["db_path"]),
        "--cycles",
        str(cycles),
        "--stop-on-error",
    ]

    result = subprocess.run(
        command,
        cwd=str(exe.parent),
        env=runtime["environment"],
        stdin=subprocess.DEVNULL,
        timeout=120,
        check=False,
    )

    require(
        result.returncode == 0,
        f"Unexpected process exit code: {result.returncode}",
    )

    passed("Frozen network process exited successfully")


def verify_health(runtime, expected_cycles):
    """Verify persisted network monitoring health."""

    db_path = runtime["db_path"]

    status_path = get_network_status_path(db_path)

    require(
        status_path.is_file(),
        "Network health file missing",
    )

    status = read_network_status(
        db_path=db_path,
    )

    require(
        status["collector_status"] == "stopped",
        "Collector did not stop normally",
    )

    require(
        status["attempted_cycles"] == expected_cycles,
        "Unexpected attempted cycle count",
    )

    require(
        status["completed_cycles"] == expected_cycles,
        "Unexpected completed cycle count",
    )

    require(
        status["failed_cycles"] == 0,
        "Network collection failures detected",
    )

    require(
        status["retention"]["completed_cleanups"] >= 1,
        "Automatic retention did not complete",
    )

    require(
        status["retention"]["failed_cleanups"] == 0,
        "Automatic retention failed",
    )

    passed("Collector stopped normally")

    passed(
        f"All {expected_cycles} collection cycles completed"
    )

    passed("Automatic retention completed")

    return status


def verify_database(runtime, expected_snapshots):
    """Verify network persistence and database integrity."""

    db_path = runtime["db_path"]

    require(
        db_path.is_file(),
        "Expected database missing",
    )

    with closing(
        sqlite3.connect(str(db_path))
    ) as connection:

        snapshots = connection.execute(
            "SELECT COUNT(*) FROM network_snapshots"
        ).fetchone()[0]

        observations = connection.execute(
            "SELECT COUNT(*) FROM network_observations"
        ).fetchone()[0]

        lifecycles = connection.execute(
            "SELECT COUNT(*) FROM network_lifecycles"
        ).fetchone()[0]

        require(
            snapshots == expected_snapshots,
            f"Unexpected snapshot count: {snapshots}",
        )

        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchall()

        require(
            integrity == [("ok",)],
            "SQLite integrity check failed",
        )

        foreign_keys = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        require(
            not foreign_keys,
            "Database foreign key violations detected",
        )

    passed(
        f"{snapshots} network snapshots persisted"
    )

    passed("SQLite integrity verified")

    passed("Foreign key integrity verified")

    print("Network observations:", observations)

    print("Connection lifecycles:", lifecycles)

    return {
        "snapshots": snapshots,
        "observations": observations,
        "lifecycles": lifecycles,
    }


def verify_lock(runtime):
    """Confirm the monitoring lock can be reacquired."""

    with MonitorLock(runtime["db_path"]) as lock:

        require(
            lock.acquired,
            "Monitoring lock could not be reacquired",
        )

    passed("Monitoring lock released")


def verify_runtime_files(runtime):
    """Verify expected files exist in isolated runtime."""

    db_path = runtime["db_path"]

    paths = [
        runtime["config_path"],
        runtime["log_path"],
        db_path,
        get_network_status_path(db_path),
    ]

    for path in paths:

        require(
            path.is_file(),
            f"Missing runtime file: {path.name}",
        )

        require(
            path.resolve().is_relative_to(
                runtime["data_root"].resolve()
            ),
            f"Unexpected runtime file location: {path}",
        )

    passed("Dedicated network runtime log exists")

    passed("Expected runtime files are isolated")


def verify_enabled_monitor(exe, root):
    """Test real frozen network collection."""

    print("\n===== ENABLED NETWORK MONITOR =====")

    runtime = prepare_runtime(
        root / "enabled",
        enabled=True,
    )

    run_monitor(
        exe,
        runtime,
        cycles=3,
    )

    first_status = verify_health(
        runtime,
        expected_cycles=3,
    )

    first_database = verify_database(
        runtime,
        expected_snapshots=3,
    )

    verify_runtime_files(runtime)

    verify_lock(runtime)

    return runtime, first_status, first_database


def verify_monitor_restart(
    exe,
    runtime,
    first_status,
    first_database,
):
    """Verify another session can reuse the same database."""

    print("\n===== NETWORK MONITOR RESTART =====")

    run_monitor(
        exe,
        runtime,
        cycles=2,
    )

    second_status = verify_health(
        runtime,
        expected_cycles=2,
    )

    require(
        first_status["session_id"]
        != second_status["session_id"],
        "Monitoring session identifier was reused",
    )

    passed("New monitoring session initialized")

    second_database = verify_database(
        runtime,
        expected_snapshots=5,
    )

    require(
        second_database["observations"]
        >= first_database["observations"],
        "Previously collected observations were lost",
    )

    require(
        second_database["lifecycles"]
        >= first_database["lifecycles"],
        "Previously stored lifecycles were lost",
    )

    passed("Existing network history preserved")

    verify_runtime_files(runtime)

    verify_lock(runtime)


def verify_disabled_monitor(exe, root):
    """Verify disabled monitoring performs no collection."""

    print("\n===== DISABLED NETWORK MONITOR =====")

    runtime = prepare_runtime(
        root / "disabled",
        enabled=False,
    )

    run_monitor(
        exe,
        runtime,
        cycles=1,
    )

    db_path = runtime["db_path"]

    require(
        not db_path.exists(),
        "Disabled monitoring created a database",
    )

    require(
        not get_network_status_path(db_path).exists(),
        "Disabled monitoring created a health file",
    )

    passed("Disabled monitoring respected")

    passed("No network database created")

    passed("No network health file created")


def show_diagnostics(root):
    """Report available runtime logs after a failure."""

    print("\n===== FAILURE DIAGNOSTICS =====")

    for path in sorted(root.rglob("*.log")):

        print(
            f"Log: {path.relative_to(root)}"
        )

        lines = path.read_text(
            encoding="utf-8",
            errors="replace",
        ).splitlines()

        for line in lines[-30:]:
            print(line)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
    )

    parser.add_argument(
        "--exe",
        required=True,
        type=Path,
        help="Path to the packaged AllamSec executable",
    )

    args = parser.parse_args()

    exe = args.exe.resolve()

    require(
        os.name == "nt",
        "Frozen network verification requires Windows",
    )

    require(
        exe.is_file(),
        f"Executable not found: {exe}",
    )

    print("===== ALLAMSEC FROZEN NETWORK TESTS =====")

    print("Executable:", exe)

    with tempfile.TemporaryDirectory(
        prefix="AllamSec-FrozenNetwork-",
    ) as directory:

        root = Path(directory)

        try:

            runtime, status, database = (
                verify_enabled_monitor(exe, root)
            )

            verify_monitor_restart(
                exe,
                runtime,
                status,
                database,
            )

            verify_disabled_monitor(
                exe,
                root,
            )

        except Exception:

            show_diagnostics(root)

            raise

    print("\n===== FINAL RESULTS =====")

    passed("Enabled monitoring scenario")

    passed("Monitoring restart scenario")

    passed("Disabled monitoring scenario")

    passed("Temporary runtime cleanup")

    print("\nALL FROZEN NETWORK TESTS PASSED.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
