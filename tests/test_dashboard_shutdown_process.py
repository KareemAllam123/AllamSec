"""Live integration tests for dashboard graceful shutdown."""

import os
import socket
import subprocess
import sys
import time
import uuid

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

import pytest

from app.shutdown_control import ShutdownController


PROJECT_ROOT = Path(__file__).resolve().parents[1]
OPENER = build_opener(ProxyHandler({}))

SERVER_SCRIPT = r"""
import logging
import sys
import time

from pathlib import Path
from app import shutdown_control
from app.shutdown_control import ShutdownSignal
from dashboard.managed_server import serve_managed

logging.basicConfig(level=logging.INFO)

root = Path(sys.argv[1])
port = int(sys.argv[2])

shutdown_control.SHUTDOWN_DIR = root / "shutdown"


def application(environ, start_response):
    if environ["PATH_INFO"] == "/slow":
        (root / "request-started").touch()

        deadline = time.monotonic() + 8

        while not (root / "release-request").exists():
            if time.monotonic() >= deadline:
                raise RuntimeError("Request release timed out.")

            time.sleep(0.05)

        body = b"slow request completed"

    else:
        body = b"AllamSec dashboard test"

    start_response(
        "200 OK",
        [
            ("Content-Type", "text/plain"),
            ("Content-Length", str(len(body))),
        ],
    )

    return [body]


serve_managed(
    application,
    host="127.0.0.1",
    port=port,
    shutdown_signal=ShutdownSignal.from_environment(),
    threads=4,
)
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

temporary.replace(root / "parent-environment.json")

deadline = time.monotonic() + 90

while not (root / "exit-parent").exists():
    if time.monotonic() >= deadline:
        break

    time.sleep(0.05)
"""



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


def choose_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def fetch(port, path="/", timeout=3):
    with OPENER.open(
        f"http://127.0.0.1:{port}{path}",
        timeout=timeout,
    ) as response:
        assert response.status == 200
        return response.read()


def wait_until(predicate, timeout, description):
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if predicate():
            return

        time.sleep(0.05)

    raise AssertionError(
        f"Timed out waiting for {description}."
    )


def port_is_closed(port):
    with socket.socket() as connection:
        connection.settimeout(0.25)

        return connection.connect_ex(
            ("127.0.0.1", port)
        ) != 0


def wait_for_dashboard(process, port):
    deadline = time.monotonic() + 30

    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(
                f"Dashboard exited early: {process.returncode}"
            )

        try:
            if fetch(port) == b"AllamSec dashboard test":
                return

        except OSError:
            pass

        time.sleep(0.1)

    raise AssertionError("Dashboard did not become ready.")


def clean_environment():
    environment = os.environ.copy()

    for key in (
        "ALLAMSEC_SHUTDOWN_SESSION",
        "ALLAMSEC_PARENT_PID",
        "ALLAMSEC_PARENT_CREATED",
    ):
        environment.pop(key, None)

    environment["PYTHONUNBUFFERED"] = "1"

    return environment


@pytest.fixture
def runtime(tmp_path):
    processes = []
    controllers = []
    logs = []

    def launch(script, arguments, environment, name):
        log_path = tmp_path / f"{name}.log"

        with log_path.open("w", encoding="utf-8") as log:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-u",
                    "-c",
                    script,
                    *map(str, arguments),
                ],
                cwd=PROJECT_ROOT,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
            )

        processes.append(process)
        logs.append(log_path)

        return process

    def controller():
        instance = ShutdownController(
            str(uuid.uuid4()),
            root=tmp_path / "shutdown",
        )

        controllers.append(instance)
        return instance

    def start_dashboard(environment, port, name):
        process = launch(
            SERVER_SCRIPT,
            [tmp_path, port],
            environment,
            name,
        )

        wait_for_dashboard(process, port)

        return process

    yield {
        "root": tmp_path,
        "launch": launch,
        "controller": controller,
        "start_dashboard": start_dashboard,
    }

    (tmp_path / "release-request").touch()
    (tmp_path / "exit-parent").touch()

    for instance in controllers:
        instance.request_stop()

    for process in reversed(processes):
        if process.poll() is None:
            try:
                process.wait(timeout=15)

            except subprocess.TimeoutExpired:
                import psutil

                try:
                    parent = psutil.Process(process.pid)
                    children = parent.children(recursive=True)

                    for child in reversed(children):
                        try:
                            child.kill()
                        except psutil.NoSuchProcess:
                            pass

                    psutil.wait_procs(children, timeout=5)

                except psutil.NoSuchProcess:
                    pass

                if process.poll() is None:
                    process.kill()

                process.wait(timeout=5)

    for instance in controllers:
        instance.cleanup()

    for log_path in logs:
        print(f"\n===== {log_path.name} =====")

        print(
            log_path.read_text(
                encoding="utf-8",
                errors="replace",
            )
        )


def verify_shutdown(process, port):
    assert process.wait(timeout=15) == 0

    wait_until(
        lambda: port_is_closed(port),
        5,
        "dashboard port release",
    )


def test_live_dashboard_shutdown(runtime):
    controller = runtime["controller"]()

    environment = clean_environment()
    environment.update(controller.environment())

    port = choose_port()

    process = runtime["start_dashboard"](
        environment,
        port,
        "dashboard",
    )

    assert fetch(port) == b"AllamSec dashboard test"

    started = time.monotonic()

    controller.request_stop()

    verify_shutdown(process, port)

    elapsed = time.monotonic() - started

    print(f"Dashboard shutdown: {elapsed:.3f}s")

    assert elapsed < 15


def test_active_request_finishes_during_shutdown(runtime):
    controller = runtime["controller"]()

    environment = clean_environment()
    environment.update(controller.environment())

    port = choose_port()

    process = runtime["start_dashboard"](
        environment,
        port,
        "active-request",
    )

    root = runtime["root"]

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            fetch,
            port,
            "/slow",
            12,
        )

        try:
            wait_until(
                lambda: (root / "request-started").exists(),
                5,
                "active HTTP request",
            )

            assert not future.done()

            controller.request_stop()

            time.sleep(0.75)

            assert process.poll() is None
            assert not future.done()

        finally:
            (root / "release-request").touch()

        assert future.result(timeout=10) == (
            b"slow request completed"
        )

    verify_shutdown(process, port)


def test_dashboard_restarts_on_same_port(runtime):
    port = choose_port()

    for index in range(2):
        controller = runtime["controller"]()

        environment = clean_environment()
        environment.update(controller.environment())

        process = runtime["start_dashboard"](
            environment,
            port,
            f"restart-{index}",
        )

        assert fetch(port) == b"AllamSec dashboard test"

        controller.request_stop()

        verify_shutdown(process, port)

        controller.cleanup()


def test_dashboard_detects_parent_exit(runtime):
    import json

    root = runtime["root"]

    parent = runtime["launch"](
        PARENT_SCRIPT,
        [root, str(uuid.uuid4())],
        clean_environment(),
        "parent",
    )

    identity_path = root / "parent-environment.json"

    identity = read_parent_identity(
        parent,
        identity_path,
    )

    environment = clean_environment()
    environment.update(identity)

    port = choose_port()

    process = runtime["start_dashboard"](
        environment,
        port,
        "parent-exit",
    )

    assert parent.poll() is None
    assert fetch(port) == b"AllamSec dashboard test"

    (root / "exit-parent").touch()

    assert parent.wait(timeout=10) == 0

    verify_shutdown(process, port)

    assert not list(
        (root / "shutdown").glob("*.stop")
    )


def test_dashboard_detects_forced_parent_termination(runtime):
    """Verify dashboard shutdown after abrupt parent termination."""

    import json
    import psutil

    from app.shutdown_control import (
        PARENT_PID_ENV,
        PARENT_CREATED_ENV,
        parent_is_alive,
    )

    root = runtime["root"]
    session_id = str(uuid.uuid4())

    parent = runtime["launch"](
        PARENT_SCRIPT,
        [root, session_id],
        clean_environment(),
        "forced-parent",
    )

    identity_path = root / "parent-environment.json"

    identity = read_parent_identity(
        parent,
        identity_path,
    )

    parent_pid = int(identity[PARENT_PID_ENV])
    parent_created = float(identity[PARENT_CREATED_ENV])

    actual_parent = psutil.Process(parent_pid)

    assert abs(
        actual_parent.create_time() - parent_created
    ) <= 0.001

    # Verify ownership before terminating the test process.
    launched_parent = psutil.Process(parent.pid)

    owned_processes = [
        launched_parent,
        *launched_parent.children(recursive=True),
    ]

    assert any(
        process.pid == parent_pid
        and abs(
            process.create_time() - parent_created
        ) <= 0.001
        for process in owned_processes
    )

    environment = clean_environment()
    environment.update(identity)

    port = choose_port()

    dashboard = runtime["start_dashboard"](
        environment,
        port,
        "forced-parent-dashboard",
    )

    assert parent_is_alive(
        parent_pid,
        parent_created,
    )

    assert dashboard.poll() is None
    assert fetch(port) == b"AllamSec dashboard test"

    marker = root / "shutdown" / f"{session_id}.stop"

    assert not marker.exists()

    started = time.monotonic()

    # Terminate the actual Python parent, not merely
    # the Windows virtual environment redirector.
    actual_parent.kill()

    wait_until(
        lambda: not parent_is_alive(
            parent_pid,
            parent_created,
        ),
        10,
        "forced parent termination",
    )

    parent.wait(timeout=10)

    verify_shutdown(dashboard, port)

    elapsed = time.monotonic() - started

    assert not marker.exists()
    assert dashboard.returncode == 0
    assert port_is_closed(port)

    print(
        f"\nPASS: Dashboard exited after forced parent "
        f"termination in {elapsed:.3f}s."
    )

    print("PASS: No shutdown marker was required.")
    print("PASS: Dashboard port released.")

    # Verify that the dashboard can restart on the same port.
    replacement = runtime["controller"]()

    replacement_environment = clean_environment()
    replacement_environment.update(
        replacement.environment()
    )

    restarted = runtime["start_dashboard"](
        replacement_environment,
        port,
        "forced-parent-recovery",
    )

    assert fetch(port) == b"AllamSec dashboard test"

    replacement.request_stop()

    verify_shutdown(restarted, port)

    replacement.cleanup()

    print("PASS: Dashboard restarted on the same port.")
