"""Live subprocess verification for desktop process tracking."""

import subprocess
import sys
import time

import psutil
import pytest

import start_allamsec as desktop

from app.process_tree import ProcessTree
from app.component_process_tracker import ComponentProcessTracker


SLEEP_CODE = "import time; time.sleep(120)"

CHILD_CODE = """
import subprocess
import sys
import time

child = subprocess.Popen([
    sys.executable,
    "-c",
    "import time; time.sleep(120)",
])

print(child.pid, flush=True)

time.sleep(120)
"""

GRANDCHILD_CODE = """
import subprocess
import sys
import time

child = subprocess.Popen([
    sys.executable,
    "-c",
    %r,
])

print(child.pid, flush=True)

time.sleep(120)
""" % CHILD_CODE


def wait_until(condition, timeout=10):

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:

        if condition():
            return True

        time.sleep(0.05)

    return bool(condition())


def is_alive(process):

    try:

        return (
            process.is_running()
            and process.status() != psutil.STATUS_ZOMBIE
        )

    except psutil.NoSuchProcess:
        return False


@pytest.fixture
def live_processes():

    roots = []
    identities = {}

    def remember(process):

        try:

            identity = (
                process.pid,
                process.create_time(),
            )

            identities[identity] = process

        except psutil.NoSuchProcess:
            pass

    def discover(root):

        try:

            process = psutil.Process(root.pid)

            remember(process)

            for child in process.children(recursive=True):
                remember(child)

        except psutil.NoSuchProcess:
            pass

    def launch(code):

        process = subprocess.Popen(
            [sys.executable, "-c", code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        roots.append(process)

        discover(process)

        return process

    try:

        yield launch, discover

    finally:

        for root in roots:

            if root.poll() is None:
                discover(root)

        for root in roots:

            if root.poll() is None:

                try:
                    root.terminate()
                    root.wait(timeout=5)

                except subprocess.TimeoutExpired:
                    root.kill()
                    root.wait(timeout=5)

        for process in reversed(
            tuple(identities.values())
        ):

            try:

                if is_alive(process):
                    process.kill()

            except psutil.NoSuchProcess:
                pass

        _, remaining = psutil.wait_procs(
            list(identities.values()),
            timeout=5,
        )

        assert not [
            process
            for process in remaining
            if is_alive(process)
        ], "Test subprocess cleanup was incomplete."


def discover_tree(tree, root, discover, minimum):

    def ready():

        discover(root)

        tree.refresh()

        return tree.tracked_count >= minimum

    assert wait_until(ready)

    return tree.active_descendants()


def test_live_child_discovery(live_processes):

    launch, discover = live_processes

    root = launch(CHILD_CODE)

    tree = ProcessTree(root.pid)

    descendants = discover_tree(
        tree,
        root,
        discover,
        minimum=1,
    )

    assert descendants

    assert all(
        process.pid != root.pid
        for process in descendants
    )

    assert all(
        is_alive(process)
        for process in descendants
    )


def test_live_grandchild_discovery(live_processes):

    launch, discover = live_processes

    root = launch(GRANDCHILD_CODE)

    tree = ProcessTree(root.pid)

    descendants = discover_tree(
        tree,
        root,
        discover,
        minimum=2,
    )

    assert len(descendants) >= 2

    identities = {
        (process.pid, process.create_time())
        for process in descendants
    }

    assert len(identities) == len(descendants)


def test_live_cleanup_after_root_exit(live_processes):

    launch, discover = live_processes

    root = launch(CHILD_CODE)

    tree = ProcessTree(root.pid)

    descendants = discover_tree(
        tree,
        root,
        discover,
        minimum=1,
    )

    root.terminate()
    root.wait(timeout=5)

    result = tree.stop_descendants()

    assert wait_until(
        lambda: not any(
            is_alive(process)
            for process in descendants
        )
    )

    assert not tree.active_descendants()

    assert result is True


def test_live_cleanup_preserves_unrelated_process(
    live_processes,
):

    launch, discover = live_processes

    unrelated = launch(SLEEP_CODE)

    unrelated_identity = psutil.Process(
        unrelated.pid
    )

    root = launch(CHILD_CODE)

    tree = ProcessTree(root.pid)

    descendants = discover_tree(
        tree,
        root,
        discover,
        minimum=1,
    )

    root.terminate()
    root.wait(timeout=5)

    tree.stop_descendants()

    assert wait_until(
        lambda: not any(
            is_alive(process)
            for process in descendants
        )
    )

    assert unrelated.poll() is None
    assert is_alive(unrelated_identity)


def test_live_desktop_shutdown_coordinator(
    live_processes,
):

    launch, discover = live_processes

    root = launch(CHILD_CODE)

    tracker = ComponentProcessTracker()

    # Independently record descendants for test verification.
    tree = ProcessTree(root.pid)

    try:

        tracker.start()

        tracker.register(
            root,
            "Live test component",
        )

        descendants = discover_tree(
            tree,
            root,
            discover,
            minimum=1,
        )

        tracker.refresh()

        result = desktop.shutdown_components(
            None,
            (
                (root, "Live test component"),
            ),
            process_tracker=tracker,
        )

        assert root.poll() is not None

        assert wait_until(
            lambda: not any(
                is_alive(process)
                for process in descendants
            )
        )

        assert result is True

    finally:
        tracker.stop(timeout=5)
