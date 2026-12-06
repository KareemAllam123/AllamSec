"""Unit tests for identity-aware component process tracking."""

from unittest.mock import Mock

import psutil
import pytest

from app import process_tree
from app.process_tree import ProcessTree


def make_process(pid, created_at=100.0):

    process = Mock(spec=psutil.Process)

    process.pid = pid
    process.create_time.return_value = created_at
    process.is_running.return_value = True
    process.status.return_value = psutil.STATUS_RUNNING
    process.children.return_value = []

    return process


@pytest.fixture
def environment(monkeypatch):

    root = make_process(100)
    child = make_process(200, 101.0)
    grandchild = make_process(300, 102.0)

    factory = Mock(return_value=root)

    monkeypatch.setattr(
        process_tree.psutil,
        "Process",
        factory,
    )

    tree = ProcessTree(100)

    return tree, root, child, grandchild


@pytest.mark.parametrize(
    "pid",
    [None, True, False, 0, -1, 1.5, "100"],
)
def test_invalid_root_pid(pid):

    with pytest.raises(ValueError):
        ProcessTree(pid)


def test_initial_state(environment):

    tree, root, _, _ = environment

    assert tree.root_pid == 100
    assert tree.tracked_count == 0
    assert tree.inspection_failed is False
    assert tree.active_descendants() == ()


def test_empty_process_tree(environment):

    tree, root, _, _ = environment

    assert tree.refresh() == 0

    root.children.assert_called_once_with(
        recursive=True,
    )


def test_discover_child(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]

    assert tree.refresh() == 1
    assert tree.tracked_count == 1
    assert tree.active_descendants() == (child,)


def test_discover_nested_descendants(environment):

    tree, root, child, grandchild = environment

    root.children.return_value = [
        child,
        grandchild,
    ]

    assert tree.refresh() == 2
    assert tree.tracked_count == 2

    assert tree.active_descendants() == (
        child,
        grandchild,
    )


def test_duplicate_discovery(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child, child]

    assert tree.refresh() == 1
    assert tree.refresh() == 0
    assert tree.tracked_count == 1


def test_preserve_descendant_after_root_exit(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]

    tree.refresh()

    root.is_running.return_value = False
    root.children.return_value = []

    assert tree.refresh() == 0
    assert tree.tracked_count == 1
    assert tree.active_descendants() == (child,)


def test_discover_from_tracked_descendant(environment):

    tree, root, child, grandchild = environment

    root.children.return_value = [child]

    tree.refresh()

    root.is_running.return_value = False
    child.children.return_value = [grandchild]

    assert tree.refresh() == 1
    assert tree.tracked_count == 2


def test_root_is_never_tracked(environment):

    tree, root, _, _ = environment

    root.children.return_value = [root]

    assert tree.refresh() == 0
    assert tree.tracked_count == 0


def test_ignore_exited_child(environment):

    tree, root, child, _ = environment

    child.is_running.return_value = False
    root.children.return_value = [child]

    assert tree.refresh() == 0
    assert tree.tracked_count == 0


def test_ignore_zombie_child(environment):

    tree, root, child, _ = environment

    child.status.return_value = psutil.STATUS_ZOMBIE
    root.children.return_value = [child]

    assert tree.refresh() == 0


def test_child_disappears_during_inspection(environment):

    tree, root, child, _ = environment

    child.create_time.side_effect = (
        psutil.NoSuchProcess(child.pid)
    )

    root.children.return_value = [child]

    assert tree.refresh() == 0
    assert tree.inspection_failed is True


def test_root_disappears_during_inspection(environment):

    tree, root, _, _ = environment

    root.children.side_effect = (
        psutil.NoSuchProcess(root.pid)
    )

    assert tree.refresh() == 0
    assert tree.inspection_failed is True


def test_root_identity_mismatch(environment):

    tree, root, child, _ = environment

    root.create_time.return_value = 999.0
    root.children.return_value = [child]

    assert tree.refresh() == 0

    root.children.assert_not_called()
    assert tree.inspection_failed is True


def test_root_exits_during_discovery(environment):

    tree, root, child, _ = environment

    root.is_running.side_effect = [
        True,
        False,
    ]

    root.children.return_value = [child]

    assert tree.refresh() == 0
    assert tree.tracked_count == 0
    assert tree.inspection_failed is True


def test_root_access_denied(environment):

    tree, root, _, _ = environment

    root.children.side_effect = (
        psutil.AccessDenied(root.pid)
    )

    assert tree.refresh() == 0
    assert tree.inspection_failed is True


def test_child_access_denied(environment):

    tree, root, child, _ = environment

    child.create_time.side_effect = (
        psutil.AccessDenied(child.pid)
    )

    root.children.return_value = [child]

    assert tree.refresh() == 0
    assert tree.inspection_failed is True


def test_inspection_os_error(environment):

    tree, root, _, _ = environment

    root.children.side_effect = OSError(
        "Simulated inspection failure."
    )

    assert tree.refresh() == 0
    assert tree.inspection_failed is True


def test_exited_descendant_is_not_active(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    child.is_running.return_value = False

    assert tree.active_descendants() == ()
    assert tree.tracked_count == 1


def test_unknown_descendant_state_is_retained(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    child.status.side_effect = (
        psutil.AccessDenied(child.pid)
    )

    assert tree.active_descendants() == (child,)
    assert tree.inspection_failed is True


def test_wait_without_descendants(environment):

    tree, _, _, _ = environment

    assert tree.wait_for_exit(timeout=0) is True


def test_wait_for_successful_exit(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    def finish(timeout):
        child.is_running.return_value = False
        return 0

    child.wait.side_effect = finish

    assert tree.wait_for_exit(timeout=5) is True

    timeout = child.wait.call_args.kwargs["timeout"]

    assert 0 <= timeout <= 5


def test_wait_timeout(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    child.wait.side_effect = psutil.TimeoutExpired(
        seconds=1,
        pid=child.pid,
    )

    assert tree.wait_for_exit(timeout=1) is False


def test_shared_wait_deadline(environment, monkeypatch):

    tree, root, child, grandchild = environment

    root.children.return_value = [
        child,
        grandchild,
    ]

    tree.refresh()

    monkeypatch.setattr(
        process_tree.time,
        "monotonic",
        Mock(side_effect=[100.0, 101.0, 104.0]),
    )

    assert tree.wait_for_exit(timeout=5) is False

    child.wait.assert_called_once_with(timeout=4.0)
    grandchild.wait.assert_called_once_with(timeout=1.0)


@pytest.mark.parametrize(
    "timeout",
    [-1, None, True, "5", float("inf"), float("nan")],
)
def test_invalid_wait_timeout(environment, timeout):

    tree, _, _, _ = environment

    with pytest.raises(ValueError):
        tree.wait_for_exit(timeout=timeout)


def test_cleanup_empty_tree(environment):

    tree, root, _, _ = environment

    assert tree.stop_descendants() is True

    root.terminate.assert_not_called()
    root.kill.assert_not_called()


def test_successful_descendant_termination(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]

    def terminate():
        child.is_running.return_value = False

    child.terminate.side_effect = terminate

    assert tree.stop_descendants() is True

    child.terminate.assert_called_once_with()
    child.kill.assert_not_called()

    root.terminate.assert_not_called()
    root.kill.assert_not_called()


def test_forced_termination_fallback(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]

    child.wait.side_effect = psutil.TimeoutExpired(
        seconds=1,
        pid=child.pid,
    )

    def kill():
        child.is_running.return_value = False

    child.kill.side_effect = kill

    assert tree.stop_descendants(
        terminate_timeout=1,
        kill_timeout=1,
    ) is True

    child.terminate.assert_called_once_with()
    child.kill.assert_called_once_with()


def test_surviving_descendant_reports_failure(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]

    child.wait.side_effect = psutil.TimeoutExpired(
        seconds=0,
        pid=child.pid,
    )

    assert tree.stop_descendants(
        terminate_timeout=0,
        kill_timeout=0,
    ) is False

    child.terminate.assert_called_once_with()
    child.kill.assert_called_once_with()


def test_termination_access_denied(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]

    child.terminate.side_effect = (
        psutil.AccessDenied(child.pid)
    )

    child.kill.side_effect = (
        psutil.AccessDenied(child.pid)
    )

    assert tree.stop_descendants(
        terminate_timeout=0,
        kill_timeout=0,
    ) is False


def test_reused_process_identity_not_terminated(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]

    tree.refresh()

    root.children.return_value = []
    child.is_running.return_value = False

    assert tree.stop_descendants() is True

    child.terminate.assert_not_called()
    child.kill.assert_not_called()


def test_unknown_identity_not_terminated(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    child.status.side_effect = (
        psutil.AccessDenied(child.pid)
    )

    assert tree.stop_descendants(
        terminate_timeout=0,
        kill_timeout=0,
    ) is False

    child.terminate.assert_not_called()
    child.kill.assert_not_called()


def test_incomplete_inspection_reports_failure(environment):

    tree, root, _, _ = environment

    root.children.side_effect = (
        psutil.AccessDenied(root.pid)
    )

    assert tree.stop_descendants() is False
    assert tree.inspection_failed is True


def test_inspection_failure_remains_recorded(environment):

    tree, root, _, _ = environment

    root.children.side_effect = (
        psutil.AccessDenied(root.pid)
    )

    tree.refresh()

    root.children.side_effect = None
    root.children.return_value = []

    tree.refresh()

    assert tree.inspection_failed is True
    assert tree.stop_descendants() is False


def test_invalid_cleanup_timeout(environment):

    tree, root, _, _ = environment

    with pytest.raises(ValueError):
        tree.stop_descendants(
            terminate_timeout=-1,
        )

    root.children.assert_not_called()


def test_invalid_forced_cleanup_timeout(environment):

    tree, root, _, _ = environment

    with pytest.raises(ValueError):
        tree.stop_descendants(
            kill_timeout=-1,
        )

    root.children.assert_not_called()


def test_prune_confirmed_exited_descendant(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    child.is_running.return_value = False

    assert tree.prune_exited() == 1
    assert tree.tracked_count == 0
    assert tree.active_descendants() == ()


def test_prune_preserves_live_descendant(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    assert tree.prune_exited() == 0
    assert tree.tracked_count == 1
    assert tree.active_descendants() == (child,)


def test_prune_preserves_unknown_descendant(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    child.status.side_effect = (
        psutil.AccessDenied(child.pid)
    )

    assert tree.prune_exited() == 0
    assert tree.tracked_count == 1
    assert tree.inspection_failed is True


def test_prune_mixed_process_states(environment):

    tree, root, child, grandchild = environment

    root.children.return_value = [
        child,
        grandchild,
    ]

    tree.refresh()

    child.is_running.return_value = False

    assert tree.prune_exited() == 1
    assert tree.tracked_count == 1
    assert tree.active_descendants() == (grandchild,)


def test_refresh_automatically_prunes(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    child.is_running.return_value = False
    root.children.return_value = []

    assert tree.refresh() == 0
    assert tree.tracked_count == 0


def test_repeated_pruning_is_safe(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    child.is_running.return_value = False

    assert tree.prune_exited() == 1
    assert tree.prune_exited() == 0
    assert tree.prune_exited() == 0


def test_repeated_process_churn(environment):

    tree, root, child, _ = environment

    for index in range(1000):

        child.pid = 200 + index
        child.create_time.return_value = 101.0 + index
        child.is_running.return_value = True

        root.children.return_value = [child]

        assert tree.refresh() == 1
        assert tree.tracked_count == 1

        child.is_running.return_value = False
        root.children.return_value = []

        tree.refresh()

        assert tree.tracked_count == 0

    assert tree.inspection_failed is False


def test_pruning_preserves_discovery_failure(environment):

    tree, root, child, _ = environment

    root.children.return_value = [child]
    tree.refresh()

    root.children.side_effect = (
        psutil.AccessDenied(root.pid)
    )

    tree.refresh()

    child.is_running.return_value = False

    assert tree.prune_exited() == 1
    assert tree.tracked_count == 0
    assert tree.inspection_failed is True
    assert tree.stop_descendants() is False
