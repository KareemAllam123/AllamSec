"""Standalone integration verification for the frozen dashboard."""

__test__ = False

import argparse
import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import time

from contextlib import closing
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    Request,
    ProxyHandler,
    build_opener,
)

from test_frozen_network import (
    require,
    passed,
    prepare_runtime,
    run_monitor,
    verify_health,
    verify_database,
    verify_lock,
    show_diagnostics,
    get_network_status_path,
)


NETWORK_ENDPOINT = "/api/network-monitoring-status"

AUTH_ENDPOINT = "/api/monitoring-status"

HTTP = build_opener(ProxyHandler({}))


class StaticAssetParser(HTMLParser):
    """Discover local stylesheet and JavaScript resources."""

    def __init__(self):
        super().__init__()
        self.stylesheets = set()
        self.scripts = set()

    def handle_starttag(self, tag, attrs):

        attributes = dict(attrs)

        if tag == "link":

            path = attributes.get("href", "")

            if (
                "stylesheet" in attributes.get(
                    "rel", ""
                ).lower().split()
                and path.startswith("/static/")
            ):
                self.stylesheets.add(path)

        if tag == "script":

            path = attributes.get("src", "")

            if path.startswith("/static/"):
                self.scripts.add(path)


def choose_port():
    """Select an available local TCP port."""

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as listener:

        listener.bind(("127.0.0.1", 0))

        return listener.getsockname()[1]


def configure_dashboard(runtime, port):
    """Configure an isolated loopback dashboard."""

    path = runtime["config_path"]

    config = json.loads(
        path.read_text(encoding="utf-8")
    )

    config["dashboard"]["host"] = "127.0.0.1"

    config["dashboard"]["port"] = port

    path.write_text(
        json.dumps(config, indent=4),
        encoding="utf-8",
    )

    passed("Isolated dashboard configuration created")


def http_request(base_url, path, method="GET"):
    """Perform a bounded local HTTP request."""

    require(
        path.startswith("/")
        and not path.startswith("//"),
        "Invalid local HTTP path",
    )

    request = Request(
        base_url + path,
        method=method,
    )

    try:

        with HTTP.open(
            request,
            timeout=5,
        ) as response:

            return (
                response.status,
                response.headers,
                response.read(),
            )

    except HTTPError as exc:

        with closing(exc):

            return (
                exc.code,
                exc.headers,
                exc.read(),
            )


def get_json(base_url, path, no_store=False):
    """Read and validate a JSON endpoint."""

    status, headers, body = http_request(
        base_url,
        path,
    )

    require(
        status == 200,
        f"{path} returned HTTP {status}",
    )

    require(
        headers.get_content_type()
        == "application/json",
        f"{path} did not return JSON",
    )

    if no_store:

        require(
            headers.get("Cache-Control")
            == "no-store",
            f"{path} has incorrect cache policy",
        )

    data = json.loads(
        body.decode("utf-8")
    )

    require(
        isinstance(data, dict),
        f"{path} returned an invalid JSON object",
    )

    return data


def start_dashboard(exe, runtime):
    """Start the packaged dashboard process."""

    command = [
        str(exe),
        "--dashboard",
        "--config",
        str(runtime["config_path"]),
    ]

    process = subprocess.Popen(
        command,
        cwd=str(exe.parent),
        env=runtime["environment"],
        stdin=subprocess.DEVNULL,
    )

    passed("Frozen dashboard process launched")

    return process


def wait_for_dashboard(
    process,
    base_url,
    expected_version,
):
    """Wait for the expected dashboard to become available."""

    deadline = time.monotonic() + 60

    while time.monotonic() < deadline:

        require(
            process.poll() is None,
            f"Dashboard exited with code {process.returncode}",
        )

        try:

            health = get_json(
                base_url,
                "/health",
            )

        except (
            URLError,
            TimeoutError,
            ConnectionError,
        ):

            time.sleep(0.5)

            continue

        require(
            health["application"] == "AllamSec",
            "Unexpected application identity",
        )

        require(
            health["status"] == "online",
            "Dashboard is not online",
        )

        require(
            health["version"] == expected_version,
            "Unexpected application version",
        )

        require(
            process.poll() is None,
            "Dashboard exited during readiness check",
        )

        passed("Dashboard HTTP server is available")

        passed("Application identity verified")

        passed(
            f"Application version {expected_version} verified"
        )

        return

    raise RuntimeError(
        "Dashboard readiness timed out"
    )


def verify_homepage(base_url):
    """Verify packaged templates and static resources."""

    status, headers, body = http_request(
        base_url,
        "/",
    )

    require(
        status == 200,
        f"Dashboard homepage returned HTTP {status}",
    )

    require(
        headers.get_content_type() == "text/html",
        "Homepage did not return HTML",
    )

    html = body.decode("utf-8")

    require(
        "AllamSec" in html,
        "Dashboard application name missing",
    )

    passed("Packaged dashboard homepage rendered")

    parser = StaticAssetParser()

    parser.feed(html)

    require(
        bool(parser.stylesheets),
        "No local stylesheets discovered",
    )

    require(
        bool(parser.scripts),
        "No local JavaScript resources discovered",
    )

    for path in sorted(
        parser.stylesheets | parser.scripts
    ):

        parsed = urlsplit(path)

        require(
            not parsed.scheme
            and not parsed.netloc,
            "Unexpected external static resource",
        )

        status, headers, content = http_request(
            base_url,
            path,
        )

        require(
            status == 200 and bool(content),
            f"Static resource unavailable: {path}",
        )

        content_type = headers.get_content_type()

        if path in parser.stylesheets:

            require(
                content_type == "text/css",
                f"Invalid stylesheet content type: {path}",
            )

        else:

            require(
                content_type in {
                    "text/javascript",
                    "application/javascript",
                    "application/x-javascript",
                },
                f"Invalid JavaScript content type: {path}",
            )

        passed(f"Packaged resource available: {path}")


def verify_inactive_monitor(base_url, runtime):
    """Verify dashboard behavior before network collection."""

    status_path = get_network_status_path(
        runtime["db_path"]
    )

    require(
        not status_path.exists(),
        "Unexpected pre-existing network health file",
    )

    health = get_json(
        base_url,
        NETWORK_ENDPOINT,
        no_store=True,
    )

    require(
        health["collector_status"] == "inactive",
        "Expected inactive network monitoring",
    )

    require(
        health["dashboard_status"] == "online",
        "Dashboard health is incorrect",
    )

    require(
        health["completed_cycles"] == 0,
        "Unexpected completed collection cycles",
    )

    require(
        health["session_id"] is None,
        "Unexpected network session identifier",
    )

    require(
        not status_path.exists(),
        "Read-only API created a health file",
    )

    passed("Inactive network health verified")

    passed("Inactive API did not create status data")

    passed("Network health cache prevention verified")


def verify_collected_health(
    base_url,
    runtime,
    persisted,
):
    """Compare dashboard health with actual monitor output."""

    status_path = get_network_status_path(
        runtime["db_path"]
    )

    original = status_path.read_bytes()

    health = get_json(
        base_url,
        NETWORK_ENDPOINT,
        no_store=True,
    )

    require(
        health["dashboard_status"] == "online",
        "Dashboard status is incorrect",
    )

    for key, value in persisted.items():

        require(
            key in health,
            f"Missing network health field: {key}",
        )

        require(
            health[key] == value,
            f"Network health mismatch: {key}",
        )

    require(
        health["collector_status"] == "stopped",
        "Completed monitoring session not reported",
    )

    require(
        health["completed_cycles"] == 3,
        "Incorrect completed cycle count",
    )

    require(
        health["failed_cycles"] == 0,
        "Unexpected network collection failures",
    )

    require(
        health["is_stale"] is False,
        "Stopped session incorrectly marked stale",
    )

    require(
        health["retention"]["completed_cleanups"] >= 1,
        "Retention statistics missing",
    )

    require(
        status_path.read_bytes() == original,
        "Dashboard modified persisted network health",
    )

    passed("Dashboard reports actual network collection")

    passed("All persisted health fields match")

    passed("Network session identifier matches")

    passed("Retention statistics match")

    passed("Network health API is read-only")


def verify_authentication_api(base_url):
    """Verify existing authentication monitoring compatibility."""

    health = get_json(
        base_url,
        AUTH_ENDPOINT,
        no_store=True,
    )

    require(
        health["dashboard_status"] == "online",
        "Authentication dashboard status is incorrect",
    )

    require(
        "collector_status" in health,
        "Authentication collector status missing",
    )

    require(
        "permission_granted" in health,
        "Authentication permission status missing",
    )

    passed("Authentication monitoring API remains compatible")


def verify_method_rejection(base_url):
    """Verify network health is a read-only HTTP endpoint."""

    for method in ("POST", "PUT", "DELETE"):

        status, _, _ = http_request(
            base_url,
            NETWORK_ENDPOINT,
            method=method,
        )

        require(
            status == 405,
            f"Unexpected HTTP {status} for {method}",
        )

        passed(f"Unsupported HTTP method rejected: {method}")


def stop_dashboard(process):
    """Ensure the verification server cannot remain running."""

    if process.poll() is None:

        process.terminate()

        try:

            process.wait(timeout=15)

        except subprocess.TimeoutExpired:

            process.kill()

            process.wait(timeout=10)

    require(
        process.poll() is not None,
        "Dashboard process did not terminate",
    )

    passed("Dashboard verification process terminated")


def verify_port_released(port):
    """Confirm no server remains on the verification port."""

    deadline = time.monotonic() + 10

    while time.monotonic() < deadline:

        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM,
        ) as connection:

            connection.settimeout(0.5)

            if connection.connect_ex(
                ("127.0.0.1", port)
            ) != 0:

                passed("Dashboard listening port released")

                return

        time.sleep(0.25)

    raise RuntimeError(
        "Dashboard port remains occupied"
    )


def verify_dashboard(
    exe,
    root,
    expected_version,
):
    """Run the complete frozen dashboard scenario."""

    runtime = prepare_runtime(
        root / "dashboard",
        enabled=True,
    )

    port = choose_port()

    configure_dashboard(runtime, port)

    base_url = f"http://127.0.0.1:{port}"

    print("Dashboard verification URL:", base_url)

    process = start_dashboard(
        exe,
        runtime,
    )

    try:

        print("\n===== DASHBOARD STARTUP =====")

        wait_for_dashboard(
            process,
            base_url,
            expected_version,
        )

        verify_homepage(base_url)

        print("\n===== INACTIVE MONITORING =====")

        verify_inactive_monitor(
            base_url,
            runtime,
        )

        verify_authentication_api(base_url)

        print("\n===== ACTUAL NETWORK COLLECTION =====")

        run_monitor(
            exe,
            runtime,
            cycles=3,
        )

        persisted = verify_health(
            runtime,
            expected_cycles=3,
        )

        verify_database(
            runtime,
            expected_snapshots=3,
        )

        verify_lock(runtime)

        print("\n===== DASHBOARD INTEGRATION =====")

        verify_collected_health(
            base_url,
            runtime,
            persisted,
        )

        verify_authentication_api(base_url)

        verify_method_rejection(base_url)

        verify_homepage(base_url)

        require(
            process.poll() is None,
            "Dashboard exited during integration testing",
        )

        passed("Dashboard remained available during collection")

        log_path = (
            runtime["data_root"]
            / "logs"
            / "dashboard.log"
        )

        require(
            log_path.is_file(),
            "Dashboard runtime log missing",
        )

        passed("Dedicated dashboard runtime log exists")

    finally:

        stop_dashboard(process)

        verify_port_released(port)

    print("\n===== FINAL DATABASE VERIFICATION =====")

    verify_database(
        runtime,
        expected_snapshots=3,
    )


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

    parser.add_argument(
        "--expected-version",
        default="1.2.0",
        help="Expected dashboard application version",
    )

    args = parser.parse_args()

    exe = args.exe.resolve()

    require(
        os.name == "nt",
        "Frozen dashboard verification requires Windows",
    )

    require(
        exe.is_file(),
        f"Executable not found: {exe}",
    )

    print("===== ALLAMSEC FROZEN DASHBOARD TESTS =====")

    print("Executable:", exe)

    with tempfile.TemporaryDirectory(
        prefix="AllamSec-FrozenDashboard-",
    ) as directory:

        root = Path(directory)

        try:

            verify_dashboard(
                exe,
                root,
                args.expected_version,
            )

        except Exception:

            show_diagnostics(root)

            raise

    passed("Temporary runtime cleanup")

    print("\nALL FROZEN DASHBOARD TESTS PASSED.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
