"""Dedicated network monitoring entry point for AllamSec."""

import logging

from app.network_monitor import main as run_network_monitor


LOGGER = logging.getLogger(__name__)


def main():
    """Launch the existing network monitoring engine."""

    try:
        return run_network_monitor()

    except KeyboardInterrupt:
        LOGGER.info(
            "Network monitoring interrupted."
        )

        return 0

    except Exception:
        LOGGER.exception(
            "Unable to launch AllamSec network monitoring."
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())
