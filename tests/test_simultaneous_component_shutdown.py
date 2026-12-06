"""Concurrent component shutdown and recovery integration tests."""

import time

from copy import deepcopy

import pytest

from app import monitoring_status as health
from app.config_manager import DEFAULT_CONFIG
from app.network_monitoring_status import read_network_status
from app.shutdown_control import parent_is_alive
from app.windows_checkpoint import load_checkpoint

import test_authentication_shutdown_process as authentication
import test_dashboard_shutdown_process as dashboard
import test_network_shutdown_process as network

from test_authentication_shutdown_process import (
    runtime as authentication_runtime,
)


@pytest.fixture
def combined_runtime(authentication_runtime):
    auth = authentication_runtime
    root = auth["root"]

    network_root = root / "network"
    network_root.mkdir()

    config = deepcopy(DEFAULT_CONFIG)

    config["network_monitoring"].update({
        "enabled": True,
        "interval_seconds": 60,
        "max_monitoring_gap": 180,
    })

    config["notifications"]["email_enabled"] = False

    import json

    config_path = network_root / "config.json"

    config_path.write_text(
        json.dumps(config),
        encoding="utf-8",
    )

    return {
        "root": root,
        "authentication": auth,
        "network": {
            "config": config_path,
            "database": network_root / "network.db",
            "shutdown": root / "shutdown",
            "log": network_root / "monitor.log",
        },
    }


def launch_dashboard(root, controller, port, name):
    import subprocess
    import sys

    environment = dashboard.clean_environment()
    environment.update(controller.environment())

    environment["ALLAMSEC_SESSION_ID"] = (
        controller.environment()["ALLAMSEC_SHUTDOWN_SESSION"]
    )

    log_path = root / f"{name}.log"

    with log_path.open("w", encoding="utf-8") as output:
        return subprocess.Popen(
            [
                sys.executable,
                "-u",
                "-c",
                dashboard.SERVER_SCRIPT,
                str(root),
                str(port),
            ],
            cwd=dashboard.PROJECT_ROOT,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
        )


def wait_for_exit(process, deadline, name):
    remaining = max(
        0,
        deadline - time.monotonic(),
    )

    assert process.wait(timeout=remaining) == 0, (
        f"{name} returned an unsuccessful exit code."
    )


def cleanup_processes(processes, controllers):
    import subprocess
    import psutil

    errors = []

    for controller in controllers:
        try:
            controller.request_stop()
        except Exception as exc:
            errors.append(str(exc))

    for process in reversed(processes):
        try:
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

                _, remaining = psutil.wait_procs(
                    descendants,
                    timeout=5,
                )

                if remaining:
                    errors.append(
                        "Test descendants remained active."
                    )

                if process.poll() is None:
                    process.kill()

                process.wait(timeout=10)

        except Exception as exc:
            errors.append(str(exc))

    for controller in controllers:
        try:
            controller.cleanup()
        except Exception as exc:
            errors.append(str(exc))

    assert not errors, (
        "Integration cleanup errors: "
        + "; ".join(errors)
    )


def test_simultaneous_component_parent_loss_and_recovery(
    combined_runtime,
):
    root = combined_runtime["root"]
    auth = combined_runtime["authentication"]
    net = combined_runtime["network"]

    processes = []
    controllers = []

    port = dashboard.choose_port()

    try:
        controller, parent, actual_parent = (
            authentication.create_managed_test_parent(
                auth
            )
        )

        controllers.append(controller)

        shared_session = controller.environment()[
            "ALLAMSEC_SHUTDOWN_SESSION"
        ]

        # Launch all three components before waiting
        # for their readiness conditions.

        dashboard_process = launch_dashboard(
            root,
            controller,
            port,
            "combined-dashboard",
        )

        processes.append(dashboard_process)

        network_process = network.start_monitor(
            net,
            controller,
        )

        processes.append(network_process)

        auth_process = auth["start_monitor"](
            controller,
        )

        processes.append(auth_process)

        dashboard.wait_for_dashboard(
            dashboard_process,
            port,
        )

        network_active = network.wait_for_collection(
            network_process,
            net,
        )

        auth_active = authentication.wait_for_collection(
            auth_process,
            auth,
        )

        assert network_active["failed_cycles"] == 0

        assert auth_active["collection_errors"] == 0
        assert auth_active["total_saved_events"] == 2
        assert auth_active["session_id"] == shared_session

        assert load_checkpoint(
            auth["checkpoint"]
        ) == 101

        authentication.verify_database(
            auth,
            [100, 101],
        )

        assert dashboard.fetch(port) == (
            b"AllamSec dashboard test"
        )

        assert all(
            process.poll() is None
            for process in processes
        )

        assert parent_is_alive(
            controller.parent_pid,
            controller.parent_created_at,
        )

        assert not controller.path.exists()

        print("\nPASS: Dashboard is running.")
        print("PASS: Network monitoring is active.")
        print("PASS: Authentication monitoring is active.")
        print("PASS: All components share one parent identity.")

        # Terminate only the verified temporary parent.

        started = time.monotonic()

        authentication.terminate_test_parent(
            controller,
            parent,
            actual_parent,
        )

        deadline = started + 20

        wait_for_exit(
            dashboard_process,
            deadline,
            "Dashboard",
        )

        wait_for_exit(
            network_process,
            deadline,
            "Network monitor",
        )

        wait_for_exit(
            auth_process,
            deadline,
            "Authentication monitor",
        )

        elapsed = time.monotonic() - started

        assert not controller.path.exists()

        dashboard.wait_until(
            lambda: dashboard.port_is_closed(port),
            5,
            "combined dashboard port release",
        )

        network_stopped = read_network_status(
            net["database"]
        )

        assert (
            network_stopped["collector_status"]
            == "stopped"
        )

        assert network_stopped["failed_cycles"] == 0
        assert network_stopped["stopped_at"] is not None

        assert (
            network_stopped["session_id"]
            == network_active["session_id"]
        )

        first_network_cycles = (
            network_stopped["completed_cycles"]
        )

        assert first_network_cycles >= (
            network_active["completed_cycles"]
        )

        network.verify_database(
            net,
            first_network_cycles,
        )

        auth_stopped = (
            authentication.verify_stopped_authentication(
                auth,
                auth_process,
                controller,
                expected_ids=[100, 101],
                expected_checkpoint=101,
            )
        )

        assert auth_stopped["session_id"] == shared_session
        assert auth_stopped["total_saved_events"] == 2

        calls_path = root / "collector_calls.txt"

        original_calls = calls_path.read_text(
            encoding="utf-8"
        )

        assert original_calls.splitlines() == [
            "None",
            "101",
        ]

        time.sleep(0.5)

        assert health.read_status() == auth_stopped

        assert read_network_status(
            net["database"]
        ) == network_stopped

        assert calls_path.read_text(
            encoding="utf-8"
        ) == original_calls

        print("PASS: Shared parent terminated unexpectedly.")

        print(
            f"PASS: All three components exited "
            f"in {elapsed:.3f}s."
        )

        print("PASS: No shutdown marker was required.")
        print("PASS: Dashboard port released.")
        print("PASS: Network database integrity verified.")
        print("PASS: Network monitoring lock released.")
        print("PASS: Authentication checkpoint preserved.")
        print("PASS: No additional collection after exit.")

        # Restart all three components using the same
        # runtime files and a new shared controller.

        replacement = auth["create_controller"]()
        controllers.append(replacement)

        replacement_session = replacement.environment()[
            "ALLAMSEC_SHUTDOWN_SESSION"
        ]

        assert replacement_session != shared_session

        restarted_dashboard = launch_dashboard(
            root,
            replacement,
            port,
            "combined-dashboard-restart",
        )

        processes.append(restarted_dashboard)

        restarted_network = network.start_monitor(
            net,
            replacement,
            cycles=1,
        )

        processes.append(restarted_network)

        restarted_auth = auth["start_monitor"](
            replacement,
            mode="restart",
            cycles=1,
        )

        processes.append(restarted_auth)

        dashboard.wait_for_dashboard(
            restarted_dashboard,
            port,
        )

        restart_deadline = time.monotonic() + 45

        wait_for_exit(
            restarted_network,
            restart_deadline,
            "Restarted network monitor",
        )

        wait_for_exit(
            restarted_auth,
            restart_deadline,
            "Restarted authentication monitor",
        )

        recovered_network = read_network_status(
            net["database"]
        )

        assert (
            recovered_network["collector_status"]
            == "stopped"
        )

        assert recovered_network["completed_cycles"] == 1
        assert recovered_network["failed_cycles"] == 0

        assert (
            recovered_network["session_id"]
            != network_stopped["session_id"]
        )

        network.verify_database(
            net,
            first_network_cycles + 1,
        )

        recovered_auth = health.read_status()

        assert (
            recovered_auth["collector_status"]
            == "inactive"
        )

        assert recovered_auth["completed_cycles"] == 1
        assert recovered_auth["collection_errors"] == 0
        assert recovered_auth["total_saved_events"] == 1

        assert (
            recovered_auth["session_id"]
            == replacement_session
        )

        assert load_checkpoint(
            auth["checkpoint"]
        ) == 102

        authentication.verify_database(
            auth,
            [100, 101, 102],
        )

        assert calls_path.read_text(
            encoding="utf-8"
        ).splitlines() == [
            "None",
            "101",
            "101",
        ]

        assert dashboard.fetch(port) == (
            b"AllamSec dashboard test"
        )

        assert not replacement.path.exists()

        replacement.request_stop()

        dashboard.verify_shutdown(
            restarted_dashboard,
            port,
        )

        replacement.cleanup()

        assert not controller.path.exists()
        assert not replacement.path.exists()

        print("PASS: All three components restarted.")
        print("PASS: Dashboard reused its original port.")
        print("PASS: New monitoring sessions established.")
        print("PASS: Previous network history preserved.")
        print("PASS: Additional network snapshot saved.")
        print("PASS: Authentication checkpoint advanced.")
        print("PASS: No duplicate authentication events.")
        print("PASS: Both databases remain valid.")
        print("PASS: Final dashboard shutdown completed.")

    finally:
        cleanup_processes(
            processes,
            controllers,
        )
