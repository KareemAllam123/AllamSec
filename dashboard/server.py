"""Production-oriented local dashboard server for AllamSec."""

import argparse
import logging
import sys

from waitress import serve

from app.config_manager import (
    DEFAULT_CONFIG_PATH,
    load_config,
)
from app.shutdown_control import ShutdownSignal
from dashboard.managed_server import serve_managed
from dashboard.web_app import app


logger = logging.getLogger("AllamSec.dashboard")


def main():
    parser = argparse.ArgumentParser(
        description="Start the AllamSec local dashboard."
    )

    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to the AllamSec configuration file.",
    )

    args = parser.parse_args()

    try:
        config = load_config(args.config)
        dashboard = config["dashboard"]

        host = dashboard["host"]
        port = dashboard["port"]

        shutdown_signal = ShutdownSignal.from_environment()

        print("=" * 55)
        print("ALLAMSEC SECURITY DASHBOARD")
        print("=" * 55)
        print(f"Dashboard: http://{host}:{port}")
        print("Server: Waitress")

        if shutdown_signal.managed:
            print("Mode: Desktop managed")
        else:
            print("Press CTRL+C to stop.")

        print("=" * 55, flush=True)

        if shutdown_signal.managed:
            serve_managed(
                app,
                host=host,
                port=port,
                threads=4,
                shutdown_signal=shutdown_signal,
            )

        else:
            serve(
                app,
                host=host,
                port=port,
                threads=4,
            )

    except (ValueError, OSError, RuntimeError) as exc:
        logger.error("Dashboard server failed: %s", exc)

        print(
            f"AllamSec dashboard error: {exc}",
            file=sys.stderr,
        )

        return 1

    except KeyboardInterrupt:
        print("\nAllamSec dashboard stopped.")
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
