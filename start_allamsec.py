"""AllamSec desktop application launcher."""

import ctypes
import logging
import os
import socket
import subprocess
import sys
import time
import urllib.request
import json
import uuid

from app.config_manager import (
    DEFAULT_CONFIG_PATH,
    load_config,
)

from app.paths import (
    INSTALL_ROOT,
    IS_FROZEN,
    DATA_ROOT,
)

from app.windows_permissions import (
    check_security_log_access,
)

from app.monitoring_status import (
    initialize_status,
    update_status,
)

from app.runtime_logging import (
    configure_runtime_streams,
)


from app.component_process_tracker import (
    ComponentProcessTracker,
)

from app.shutdown_control import (
    ShutdownController,
    SESSION_ENV,
    PARENT_PID_ENV,
    PARENT_CREATED_ENV,
)


COOPERATIVE_SHUTDOWN_TIMEOUT = 75

APP_VERSION = "1.3.0"
PROJECT_ROOT = INSTALL_ROOT
LOG_DIR = DATA_ROOT / "logs"

LOGGER = logging.getLogger(__name__)


def show_error(message):
    """Display a native Windows error dialog."""

    if os.name == "nt":
        ctypes.windll.user32.MessageBoxW(
            None,
            str(message),
            "AllamSec - Startup Error",
            0x10,
        )
    else:
        print(message, file=sys.stderr)


def start_process(
    module,
    session_id,
    shutdown_controller=None,
):
    """Start an AllamSec background component."""

    modes = {
        "dashboard.server": "--dashboard",
        "app.monitor_launcher": "--monitor",
        "app.network_monitor_launcher": "--network-monitor",
    }

    if module not in modes:
        raise ValueError(
            f"Unsupported component: {module}"
        )

    if IS_FROZEN:
        command = [
            sys.executable,
            modes[module],
        ]
    else:
        command = [
            sys.executable,
            "-m",
            module,
        ]

    LOG_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    log_names = {
        "dashboard.server": "dashboard.log",
        "app.monitor_launcher": "monitor.log",
        "app.network_monitor_launcher": "network-monitor.log",
    }

    log_name = log_names[module]

    environment = os.environ.copy()

    for key in (
        SESSION_ENV,
        PARENT_PID_ENV,
        PARENT_CREATED_ENV,
    ):
        environment.pop(key, None)

    if shutdown_controller is not None:
        if shutdown_controller.session_id != session_id:
            raise ValueError(
                "Shutdown controller session mismatch."
            )

        environment.update(
            shutdown_controller.environment()
        )

    environment["ALLAMSEC_SESSION_ID"] = session_id
    environment["ALLAMSEC_PARENT_LOG_COMPONENT"] = log_name.removesuffix(".log")

    options = {}

    if os.name == "nt":
        options["creationflags"] = (
            subprocess.CREATE_NO_WINDOW
        )

    with (LOG_DIR / log_name).open(
        "a", encoding="utf-8"
    ) as log_file:

        return subprocess.Popen(
            command,
            cwd=PROJECT_ROOT,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            **options,
        )


def start_optional_monitor(
    module,
    session_id,
    shutdown_controller=None,
):
    """Start a collector without making its failure fatal."""

    try:
        process = start_process(
            module,
            session_id,
            shutdown_controller=shutdown_controller,
        )

    except (OSError, RuntimeError):
        LOGGER.exception(
            "Unable to start monitoring component: %s",
            module,
        )

        return None

    return process


def check_optional_monitor(process, module):
    """Detect a collector that exited during startup."""

    if process is None:
        return None

    exit_code = process.poll()

    if exit_code is not None:

        LOGGER.error(
            "Monitoring component %s exited with code %s.",
            module,
            exit_code,
        )

        return None

    return process


def report_auth_startup_failure(session_id):
    """Report authentication startup failure safely."""

    try:
        update_status(
            session_id,
            collector_status="error",
            message=(
                "The Windows collector could not start. "
                "Check monitoring logs."
            ),
        )

    except (OSError, RuntimeError, ValueError):
        LOGGER.exception(
            "Unable to publish authentication startup failure."
        )


def stop_process(process, name):
    """Stop a background component using bounded waits."""

    if process is None:
        return True

    try:
        if process.poll() is not None:
            return True

        LOGGER.info(
            "Stopping %s using termination fallback.",
            name,
        )

        try:
            process.terminate()

        except OSError:
            LOGGER.warning(
                "Termination request failed for %s.",
                name,
                exc_info=True,
            )

        try:
            process.wait(timeout=10)
            return True

        except subprocess.TimeoutExpired:
            LOGGER.warning(
                "%s exceeded termination timeout.",
                name,
            )

        except OSError:
            LOGGER.warning(
                "Unable to wait for %s after termination.",
                name,
                exc_info=True,
            )

        if process.poll() is not None:
            return True

        try:
            process.kill()

        except OSError:
            LOGGER.warning(
                "Forced termination request failed for %s.",
                name,
                exc_info=True,
            )

        try:
            process.wait(timeout=5)
            return True

        except subprocess.TimeoutExpired:
            LOGGER.error(
                "%s exceeded forced termination timeout.",
                name,
            )

        except OSError:
            LOGGER.exception(
                "Unable to wait for %s after forced termination.",
                name,
            )

        if process.poll() is not None:
            return True

        LOGGER.error(
            "%s remains active after shutdown attempts.",
            name,
        )

        return False

    except OSError:
        LOGGER.exception(
            "Unable to determine shutdown state for %s.",
            name,
        )

        return False



def request_cooperative_shutdown(
    shutdown_controller,
    components,
):
    """Broadcast shutdown and wait using one shared deadline."""

    if shutdown_controller is None:
        return

    try:
        shutdown_controller.request_stop()

    except (OSError, RuntimeError):
        LOGGER.exception(
            "Unable to publish cooperative shutdown request."
        )
        return

    deadline = (
        time.monotonic()
        + COOPERATIVE_SHUTDOWN_TIMEOUT
    )

    for process, name in components:

        if process is None:
            continue

        if process.poll() is not None:
            continue

        remaining = max(
            0,
            deadline - time.monotonic(),
        )

        try:
            exit_code = process.wait(
                timeout=remaining,
            )

            LOGGER.info(
                "%s exited with code %s.",
                name,
                exit_code,
            )

        except subprocess.TimeoutExpired:
            LOGGER.warning(
                "%s exceeded cooperative shutdown deadline.",
                name,
            )

        except OSError:
            LOGGER.exception(
                "Unable to wait for %s.",
                name,
            )


def cleanup_shutdown_controller(
    shutdown_controller,
    components,
):
    """Remove the marker only after all components exit."""

    if shutdown_controller is None:
        return True

    try:
        if any(
            process is not None
            and process.poll() is None
            for process, _ in components
        ):
            LOGGER.warning(
                "Shutdown marker retained because "
                "a background component remains active."
            )
            return False

        shutdown_controller.cleanup()
        return True

    except (OSError, RuntimeError):
        LOGGER.exception(
            "Unable to clean up shutdown controller."
        )
        return False


def shutdown_components(
    shutdown_controller,
    components,
    process_tracker=None,
):
    """Stop all components and report cleanup success."""

    components = tuple(components)
    successful = True

    try:
        request_cooperative_shutdown(
            shutdown_controller,
            components,
        )

    except Exception:
        LOGGER.exception(
            "Cooperative shutdown encountered an error."
        )

    for process, name in components:

        try:
            stopped = stop_process(process, name)

            if stopped is not True:
                successful = False

                LOGGER.error(
                    "Shutdown could not be confirmed for %s.",
                    name,
                )

        except Exception:
            successful = False

            LOGGER.exception(
                "Unexpected shutdown failure for %s.",
                name,
            )

    if process_tracker is not None:

        try:
            if process_tracker.cleanup() is not True:
                successful = False

                LOGGER.error(
                    "Descendant cleanup could not be confirmed."
                )

        except Exception:
            successful = False

            LOGGER.exception(
                "Unexpected descendant cleanup failure."
            )

    if successful:
        successful = cleanup_shutdown_controller(
            shutdown_controller,
            components,
        )

    else:
        LOGGER.warning(
            "Shutdown marker retained because "
            "component cleanup was incomplete."
        )

    return successful



def check_port(host, port):
    """Ensure the dashboard port is available."""

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM,
    ) as connection:

        connection.settimeout(1)

        if connection.connect_ex(
            (host, port)
        ) == 0:

            raise RuntimeError(
                f"Port {port} is already in use.\n\n"
                "Close any existing AllamSec instance "
                "and try again."
            )


def wait_for_dashboard(
    url,
    process,
    timeout=30,
):
    """Wait until the dashboard is ready."""

    deadline = time.monotonic() + timeout

    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({})
    )

    while time.monotonic() < deadline:

        if process.poll() is not None:
            raise RuntimeError(
                "The dashboard stopped unexpectedly.\n\n"
                f"Check the logs in:\n{LOG_DIR}"
            )

        try:
            with opener.open(
                f"{url}/health",
                timeout=2,
            ) as response:

                data = json.loads(
                    response.read()
                )

                if (
                    response.status == 200
                    and data.get("application") == "AllamSec"
                    and process.poll() is None
                ):
                    return

        except (OSError, ValueError):
            pass

        time.sleep(0.5)

    raise RuntimeError(
        "The dashboard did not start within "
        "30 seconds.\n\n"
        f"Check the logs in:\n{LOG_DIR}"
    )


def main():
    """Launch the AllamSec desktop application."""

    dashboard_process = None
    monitor_process = None
    network_process = None
    session_id = None
    shutdown_controller = None
    process_tracker = None
    exit_code = 0

    try:
        import webview

        os.chdir(PROJECT_ROOT)

        LOG_DIR.mkdir(
            parents=True,
            exist_ok=True,
        )

        config = load_config(
            DEFAULT_CONFIG_PATH
        )

        host = config["dashboard"]["host"]
        port = config["dashboard"]["port"]

        if host != "127.0.0.1":
            raise ValueError(
                "Desktop mode requires the dashboard "
                "host to be 127.0.0.1."
            )

        interval = config["monitoring"][
            "interval_seconds"
        ]

        dashboard_url = (
            f"http://{host}:{port}"
        )

        check_port(host, port)

        permission = check_security_log_access()

        session_id = str(uuid.uuid4())

        shutdown_controller = ShutdownController(
            session_id
        )

        initialize_status(
            session_id=session_id,
            permission=permission,
            interval_seconds=interval,
        )

        process_tracker = ComponentProcessTracker()
        process_tracker.start()

        dashboard_process = start_process(
            "dashboard.server",
            session_id,
            shutdown_controller=shutdown_controller,
        )

        process_tracker.register(
            dashboard_process,
            "Security dashboard",
        )

        wait_for_dashboard(
            dashboard_url,
            dashboard_process,
        )

        if permission["allowed"]:

            monitor_process = start_optional_monitor(
                "app.monitor_launcher",
                session_id,
                shutdown_controller=shutdown_controller,
            )

        if monitor_process is not None:
            process_tracker.register(
                monitor_process,
                "Windows monitor",
            )

        if config["network_monitoring"]["enabled"]:

            network_process = start_optional_monitor(
                "app.network_monitor_launcher",
                session_id,
                shutdown_controller=shutdown_controller,
            )

        if network_process is not None:
            process_tracker.register(
                network_process,
                "Network monitor",
            )

        monitor_process = check_optional_monitor(
            monitor_process,
            "app.monitor_launcher",
        )

        network_process = check_optional_monitor(
            network_process,
            "app.network_monitor_launcher",
        )

        if permission["allowed"] and monitor_process is None:
            report_auth_startup_failure(session_id)

        window_title = (
            f"AllamSec {APP_VERSION} - "
            "Security Operations Center"
        )

        if (
            monitor_process is None
            and network_process is None
        ):
            window_title += " | Monitoring inactive"

        elif monitor_process is None:
            window_title += " | Authentication inactive"

        webview.create_window(
            title=window_title,
            url=dashboard_url,
            width=1400,
            height=900,
            min_size=(1000, 650),
            resizable=True,
            background_color="#0B1220",
        )

        webview.start(
            gui="edgechromium",
            debug=False,
            private_mode=True,
        )

    except KeyboardInterrupt:
        pass

    except Exception as exc:

        show_error(
            f"AllamSec could not start.\n\n{exc}"
        )

        exit_code = 1

    finally:

        components = (
            (network_process, "Network monitor"),
            (monitor_process, "Windows monitor"),
            (dashboard_process, "Security dashboard"),
        )

        shutdown_successful = shutdown_components(
            shutdown_controller,
            components,
            process_tracker=process_tracker,
        )

        if not shutdown_successful and exit_code == 0:
            exit_code = 2

        if session_id:
            try:
                update_status(
                    session_id,
                    collector_status=(
                        "inactive"
                        if shutdown_successful
                        else "error"
                    ),
                    message=(
                        "AllamSec desktop session closed."
                        if shutdown_successful
                        else (
                            "AllamSec desktop shutdown "
                            "was incomplete. Check the logs."
                        )
                    ),
                )

            except Exception:
                LOGGER.exception(
                    "Unable to publish final desktop status."
                )

                if exit_code == 0:
                    exit_code = 2

    return exit_code


def run_component():
    """Route packaged executable arguments."""

    if IS_FROZEN and len(sys.argv) > 1:

        if sys.argv[1] == "--dashboard":

            configure_runtime_streams("dashboard")

            from dashboard.server import (
                main as dashboard_main,
            )

            sys.argv = [
                sys.argv[0]
            ] + sys.argv[2:]

            return dashboard_main()

        if sys.argv[1] == "--network-monitor":

            configure_runtime_streams("network-monitor")

            from app.network_monitor_launcher import (
                main as network_monitor_main,
            )

            sys.argv = [
                sys.argv[0]
            ] + sys.argv[2:]

            return network_monitor_main()

        if sys.argv[1] == "--monitor":

            configure_runtime_streams("monitor")

            from app.monitor_launcher import (
                main as monitor_main,
            )

            sys.argv = [
                sys.argv[0]
            ] + sys.argv[2:]

            return monitor_main()

    configure_runtime_streams("desktop")

    return main()


if __name__ == "__main__":
    sys.exit(run_component())