"""Cooperative lifecycle management for the AllamSec dashboard."""

import logging
import time

from waitress import create_server, wasyncore
from waitress.server import BaseWSGIServer
from waitress.channel import HTTPChannel
from waitress.task import ThreadedTaskDispatcher


logger = logging.getLogger("AllamSec.dashboard.lifecycle")

POLL_INTERVAL = 0.25
DRAIN_TIMEOUT = 5.0
WORKER_TIMEOUT = 5.0


def poll_server(socket_map, timeout=POLL_INTERVAL):
    """Run one iteration of the dedicated socket event loop."""

    wasyncore.loop(
        timeout=timeout,
        map=socket_map,
        count=1,
    )


def stop_accepting(socket_map):
    """Prevent listening sockets from accepting more connections."""

    for connection in list(socket_map.values()):
        if isinstance(connection, BaseWSGIServer):
            connection.accepting = False


def requests_pending(socket_map, dispatcher):
    """Check for active tasks and buffered HTTP responses."""

    with dispatcher.lock:
        if dispatcher.queue or dispatcher.active_count:
            return True

    for connection in list(socket_map.values()):
        if isinstance(connection, HTTPChannel):
            if connection.requests:
                return True

            if connection.total_outbufs_len:
                return True

    return False


def drain_requests(socket_map, dispatcher):
    """Give existing requests a bounded opportunity to finish."""

    deadline = time.monotonic() + DRAIN_TIMEOUT

    while socket_map:
        if not requests_pending(
            socket_map,
            dispatcher,
        ):
            return True

        remaining = deadline - time.monotonic()

        if remaining <= 0:
            logger.warning(
                "Dashboard request drain deadline reached."
            )
            return False

        poll_server(
            socket_map,
            min(POLL_INTERVAL, remaining),
        )

    return True


def close_connections(socket_map):
    """Close HTTP channels before their listening sockets."""

    for connection in list(socket_map.values()):
        if isinstance(connection, HTTPChannel):
            connection.handle_close()

    wasyncore.close_all(socket_map)


def serve_managed(
    application,
    host,
    port,
    shutdown_signal,
    threads=4,
):
    """Serve the dashboard until cooperative shutdown is requested."""

    if shutdown_signal.is_set():
        logger.info(
            "Dashboard shutdown requested before startup."
        )
        return

    socket_map = {}
    dispatcher = ThreadedTaskDispatcher()

    try:
        dispatcher.set_thread_count(threads)

        server = create_server(
            application,
            host=host,
            port=port,
            threads=threads,
            map=socket_map,
            _dispatcher=dispatcher,
        )

        logger.info(
            "Managed dashboard server started."
        )

        while socket_map:
            if shutdown_signal.is_set():
                break

            poll_server(socket_map)

    except KeyboardInterrupt:
        logger.info(
            "Dashboard interrupted by user."
        )

    finally:
        logger.info(
            "Dashboard shutdown initiated."
        )

        try:
            stop_accepting(socket_map)

            drain_requests(
                socket_map,
                dispatcher,
            )

        finally:
            try:
                close_connections(socket_map)

            finally:
                dispatcher.shutdown(
                    cancel_pending=True,
                    timeout=WORKER_TIMEOUT,
                )

        with dispatcher.lock:
            workers_remaining = len(
                dispatcher.threads
            )

        if workers_remaining:
            raise RuntimeError(
                "Dashboard worker shutdown deadline exceeded."
            )

        logger.info(
            "Dashboard shutdown completed."
        )
