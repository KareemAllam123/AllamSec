"""Unit tests for desktop component process tracking."""

import threading
from unittest.mock import Mock

import pytest

from app import component_process_tracker as module
from app.component_process_tracker import ComponentProcessTracker


def make_process(pid=100):

    process = Mock()
    process.pid = pid
    process.poll.return_value = None

    return process


def make_tree():

    tree = Mock()
    tree.refresh.return_value = 0
    tree.inspection_failed = False
    tree.stop_descendants.return_value = True

    return tree


@pytest.fixture
def environment(monkeypatch):

    tree = make_tree()
    factory = Mock(return_value=tree)

    monkeypatch.setattr(
        module,
        "ProcessTree",
        factory,
    )

    tracker = ComponentProcessTracker()

    yield tracker, factory, tree

    tracker.stop()


@pytest.mark.parametrize(
    "interval",
    [
        None,
        True,
        False,
        0,
        -1,
        "1",
        float("inf"),
        float("-inf"),
        float("nan"),
    ],
)
def test_invalid_refresh_interval(interval):

    with pytest.raises(ValueError):
        ComponentProcessTracker(
            refresh_interval=interval,
        )


@pytest.mark.parametrize(
    "interval",
    [0.1, 1, 5.0],
)
def test_valid_refresh_interval(interval):

    tracker = ComponentProcessTracker(
        refresh_interval=interval,
    )

    assert tracker.tracked_components == 0
    assert tracker.tracking_failed is False


def test_initial_state(environment):

    tracker, _, _ = environment

    assert tracker.tracked_components == 0
    assert tracker.tracking_failed is False
    assert tracker._thread is None


def test_register_component(environment):

    tracker, factory, tree = environment

    process = make_process(100)

    assert tracker.register(
        process,
        "Dashboard",
    ) is True

    assert tracker.tracked_components == 1

    factory.assert_called_once_with(100)
    tree.refresh.assert_called_once_with()


def test_register_missing_process(environment):

    tracker, factory, _ = environment

    assert tracker.register(
        None,
        "Missing component",
    ) is False

    assert tracker.tracked_components == 0
    assert tracker.tracking_failed is False

    factory.assert_not_called()


@pytest.mark.parametrize(
    "pid",
    [None, True, 0, -1, "100", 1.5],
)
def test_register_invalid_pid(environment, pid):

    tracker, factory, _ = environment

    assert tracker.register(
        make_process(pid),
        "Invalid component",
    ) is False

    assert tracker.tracked_components == 0
    assert tracker.tracking_failed is True

    factory.assert_not_called()


def test_duplicate_registration(environment):

    tracker, factory, _ = environment

    assert tracker.register(
        make_process(100),
        "Dashboard",
    ) is True

    assert tracker.register(
        make_process(100),
        "Duplicate",
    ) is False

    assert tracker.tracked_components == 1
    assert tracker.tracking_failed is True

    factory.assert_called_once_with(100)


def test_component_already_exited(environment):

    tracker, factory, _ = environment

    process = make_process()
    process.poll.return_value = 0

    assert tracker.register(
        process,
        "Exited component",
    ) is False

    assert tracker.tracking_failed is True
    assert tracker.tracked_components == 0

    factory.assert_not_called()


def test_component_exits_during_registration(environment):

    tracker, factory, tree = environment

    process = make_process()

    process.poll.side_effect = [
        None,
        0,
    ]

    assert tracker.register(
        process,
        "Exited component",
    ) is False

    assert tracker.tracked_components == 0
    assert tracker.tracking_failed is True

    factory.assert_called_once_with(100)
    tree.refresh.assert_not_called()


def test_tree_creation_failure(environment):

    tracker, factory, _ = environment

    factory.side_effect = OSError(
        "Process inspection failed."
    )

    assert tracker.register(
        make_process(),
        "Component",
    ) is False

    assert tracker.tracking_failed is True
    assert tracker.tracked_components == 0


def test_initial_refresh_failure(environment):

    tracker, _, tree = environment

    tree.refresh.side_effect = RuntimeError(
        "Initial discovery failed."
    )

    assert tracker.register(
        make_process(),
        "Component",
    ) is False

    assert tracker.tracking_failed is True

    # Preserve the registered tree for later cleanup.
    assert tracker.tracked_components == 1


def test_register_multiple_components(environment):

    tracker, factory, _ = environment

    trees = [
        make_tree(),
        make_tree(),
        make_tree(),
    ]

    factory.side_effect = trees

    for pid in (100, 200, 300):

        assert tracker.register(
            make_process(pid),
            f"Component {pid}",
        ) is True

    assert tracker.tracked_components == 3
    assert tracker.tracking_failed is False


def test_register_after_stop(environment):

    tracker, factory, _ = environment

    assert tracker.stop() is True

    with pytest.raises(RuntimeError):

        tracker.register(
            make_process(),
            "Component",
        )

    factory.assert_not_called()


def test_refresh_empty_tracker(environment):

    tracker, _, _ = environment

    assert tracker.refresh() == 0


def test_refresh_registered_tree(environment):

    tracker, _, tree = environment

    tracker.register(
        make_process(),
        "Component",
    )

    tree.refresh.return_value = 3

    assert tracker.refresh() == 3
    assert tree.refresh.call_count == 2


def test_refresh_multiple_trees(environment):

    tracker, factory, _ = environment

    first = make_tree()
    second = make_tree()

    factory.side_effect = [
        first,
        second,
    ]

    tracker.register(make_process(100), "First")
    tracker.register(make_process(200), "Second")

    first.refresh.return_value = 2
    second.refresh.return_value = 4

    assert tracker.refresh() == 6


def test_refresh_failure_isolated(environment):

    tracker, factory, _ = environment

    first = make_tree()
    second = make_tree()

    factory.side_effect = [
        first,
        second,
    ]

    tracker.register(make_process(100), "First")
    tracker.register(make_process(200), "Second")

    first.refresh.side_effect = RuntimeError(
        "Discovery failure."
    )

    second.refresh.return_value = 5

    assert tracker.refresh() == 5
    assert tracker.tracking_failed is True

    assert second.refresh.call_count == 2


def test_tree_inspection_failure_propagates(environment):

    tracker, _, tree = environment

    tracker.register(
        make_process(),
        "Component",
    )

    tree.inspection_failed = True

    assert tracker.tracking_failed is True


def test_background_thread_start(environment):

    tracker, _, _ = environment

    tracker.start()

    assert tracker._thread.is_alive()

    assert (
        tracker._thread.name
        == "AllamSec-ProcessTracker"
    )

    assert tracker._thread.daemon is True


def test_repeated_start(environment):

    tracker, _, _ = environment

    tracker.start()

    original = tracker._thread

    tracker.start()

    assert tracker._thread is original


def test_background_periodic_refresh(monkeypatch):

    tracker = ComponentProcessTracker(
        refresh_interval=0.01,
    )

    refreshed = threading.Event()

    monkeypatch.setattr(
        tracker,
        "refresh",
        refreshed.set,
    )

    try:
        tracker.start()

        assert refreshed.wait(timeout=3)

    finally:
        assert tracker.stop() is True


def test_stop_before_start(environment):

    tracker, _, _ = environment

    assert tracker.stop() is True


def test_stop_running_thread(environment):

    tracker, _, _ = environment

    tracker.start()

    assert tracker.stop() is True
    assert not tracker._thread.is_alive()


def test_repeated_stop(environment):

    tracker, _, _ = environment

    tracker.start()

    assert tracker.stop() is True
    assert tracker.stop() is True


def test_restart_after_stop_rejected(environment):

    tracker, _, _ = environment

    tracker.start()
    tracker.stop()

    with pytest.raises(RuntimeError):
        tracker.start()


@pytest.mark.parametrize(
    "timeout",
    [
        None,
        True,
        -1,
        "5",
        float("inf"),
        float("nan"),
    ],
)
def test_invalid_stop_timeout(environment, timeout):

    tracker, _, _ = environment

    with pytest.raises(ValueError):
        tracker.stop(timeout=timeout)


def test_thread_stop_timeout(monkeypatch):

    tracker = ComponentProcessTracker()

    thread = Mock()
    thread.is_alive.return_value = True

    monkeypatch.setattr(
        tracker,
        "_thread",
        thread,
    )

    assert tracker.stop(timeout=0.5) is False

    thread.join.assert_called_once_with(
        timeout=0.5,
    )

    assert tracker.tracking_failed is True


def test_cleanup_empty_tracker(environment):

    tracker, _, _ = environment

    assert tracker.cleanup() is True


def test_cleanup_registered_tree(environment):

    tracker, _, tree = environment

    tracker.register(
        make_process(),
        "Component",
    )

    assert tracker.cleanup() is True

    tree.stop_descendants.assert_called_once_with()


def test_cleanup_multiple_trees(environment):

    tracker, factory, _ = environment

    first = make_tree()
    second = make_tree()

    factory.side_effect = [
        first,
        second,
    ]

    tracker.register(make_process(100), "First")
    tracker.register(make_process(200), "Second")

    assert tracker.cleanup() is True

    first.stop_descendants.assert_called_once_with()
    second.stop_descendants.assert_called_once_with()


def test_cleanup_failure_isolated(environment):

    tracker, factory, _ = environment

    first = make_tree()
    second = make_tree()

    factory.side_effect = [
        first,
        second,
    ]

    tracker.register(make_process(100), "First")
    tracker.register(make_process(200), "Second")

    first.stop_descendants.return_value = False

    assert tracker.cleanup() is False

    second.stop_descendants.assert_called_once_with()


def test_cleanup_exception_isolated(environment):

    tracker, factory, _ = environment

    first = make_tree()
    second = make_tree()

    factory.side_effect = [
        first,
        second,
    ]

    tracker.register(make_process(100), "First")
    tracker.register(make_process(200), "Second")

    first.stop_descendants.side_effect = RuntimeError(
        "Cleanup failed."
    )

    assert tracker.cleanup() is False

    second.stop_descendants.assert_called_once_with()


def test_cleanup_invalid_result(environment):

    tracker, _, tree = environment

    tracker.register(
        make_process(),
        "Component",
    )

    tree.stop_descendants.return_value = None

    assert tracker.cleanup() is False


def test_cleanup_preserves_tracking_failure(environment):

    tracker, _, tree = environment

    tracker.register(
        make_process(),
        "Component",
    )

    tree.inspection_failed = True

    assert tracker.cleanup() is False

    tree.stop_descendants.assert_called_once_with()


def test_cleanup_stops_tracking_first(
    environment,
    monkeypatch,
):

    tracker, _, tree = environment

    tracker.register(
        make_process(),
        "Component",
    )

    tracker.start()

    def cleanup_tree():

        assert not tracker._thread.is_alive()

        return True

    tree.stop_descendants.side_effect = cleanup_tree

    assert tracker.cleanup() is True


def test_cleanup_skipped_if_thread_cannot_stop(
    monkeypatch,
):

    tracker = ComponentProcessTracker()

    tree = make_tree()

    tracker._trees[100] = tree

    monkeypatch.setattr(
        tracker,
        "stop",
        Mock(return_value=False),
    )

    assert tracker.cleanup() is False

    tree.stop_descendants.assert_not_called()


def test_refresh_after_stop_skips_discovery(environment):

    tracker, _, tree = environment

    tracker.register(
        make_process(),
        "Component",
    )

    assert tracker.stop() is True

    tree.refresh.reset_mock()

    assert tracker.refresh() == 0

    tree.refresh.assert_not_called()


def test_refresh_stops_between_components(environment):

    tracker, factory, _ = environment

    first = make_tree()
    second = make_tree()

    factory.side_effect = [
        first,
        second,
    ]

    tracker.register(make_process(100), "First")
    tracker.register(make_process(200), "Second")

    second.refresh.reset_mock()

    def request_stop():

        tracker._stop_event.set()

        return 1

    first.refresh.side_effect = request_stop

    assert tracker.refresh() == 1

    second.refresh.assert_not_called()


def test_excessive_refresh_interval_rejected():

    with pytest.raises(ValueError):

        ComponentProcessTracker(
            refresh_interval=threading.TIMEOUT_MAX * 2,
        )


def test_excessive_stop_timeout_rejected(environment):

    tracker, _, _ = environment

    with pytest.raises(ValueError):

        tracker.stop(
            timeout=threading.TIMEOUT_MAX * 2,
        )


def test_concurrent_start_calls(environment):

    tracker, _, _ = environment

    barrier = threading.Barrier(5)

    threads = []
    errors = []
    observed = []

    def start_tracker():

        try:
            barrier.wait(timeout=3)

            tracker.start()

            observed.append(tracker._thread)

        except Exception as exc:
            errors.append(exc)

    try:

        for _ in range(5):

            thread = threading.Thread(
                target=start_tracker,
                daemon=True,
            )

            threads.append(thread)
            thread.start()

        for thread in threads:
            thread.join(timeout=5)

        assert all(
            not thread.is_alive()
            for thread in threads
        )

        assert not errors
        assert len(observed) == 5

        assert all(
            thread is tracker._thread
            for thread in observed
        )

    finally:
        assert tracker.stop() is True


def test_known_failure_does_not_wait_for_tree_lock(
    environment,
):

    tracker, _, _ = environment

    tracker._tracking_failed = True

    completed = threading.Event()
    results = []

    def read_failure():

        results.append(tracker.tracking_failed)

        completed.set()

    with tracker._lock:

        thread = threading.Thread(
            target=read_failure,
            daemon=True,
        )

        thread.start()

        finished = completed.wait(timeout=2)

    thread.join(timeout=3)

    assert finished is True
    assert results == [True]


def test_stalled_discovery_reports_stop_failure(
    environment,
):

    tracker, _, tree = environment

    tracker._refresh_interval = 0.01

    tracker.register(
        make_process(),
        "Component",
    )

    entered = threading.Event()
    release = threading.Event()

    def blocked_refresh():

        entered.set()

        release.wait(timeout=10)

        return 0

    tree.refresh.side_effect = blocked_refresh

    try:

        tracker.start()

        assert entered.wait(timeout=3)

        assert tracker.stop(timeout=0.05) is False

        assert tracker._tracking_failed is True

    finally:

        release.set()

        assert tracker.stop(timeout=3) is True

    assert tracker.tracking_failed is True


def test_concurrent_start_and_stop(environment):

    tracker, _, _ = environment

    barrier = threading.Barrier(2)
    errors = []
    stop_results = []

    def start_tracker():

        try:

            barrier.wait(timeout=3)

            tracker.start()

        except RuntimeError:
            # Stop may legitimately win the race.
            if not tracker._stop_event.is_set():
                errors.append("Unexpected startup failure.")

        except Exception as exc:
            errors.append(exc)

    def stop_tracker():

        try:

            barrier.wait(timeout=3)

            stop_results.append(
                tracker.stop(timeout=3)
            )

        except Exception as exc:
            errors.append(exc)

    starter = threading.Thread(
        target=start_tracker,
        daemon=True,
    )

    stopper = threading.Thread(
        target=stop_tracker,
        daemon=True,
    )

    try:

        starter.start()
        stopper.start()

        starter.join(timeout=5)
        stopper.join(timeout=5)

        assert not starter.is_alive()
        assert not stopper.is_alive()

        assert not errors
        assert stop_results == [True]

        assert tracker._stop_event.is_set()

        assert (
            tracker._thread is None
            or not tracker._thread.is_alive()
        )

    finally:
        assert tracker.stop() is True
