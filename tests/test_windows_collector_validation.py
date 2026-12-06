"""Security tests for Windows collector input validation."""

from unittest.mock import patch

import pytest

from app.windows_event_collector import (
    collect_windows_events,
    collect_windows_events_since,
)


INVALID_COUNTS = [
    None,
    True,
    False,
    0,
    -1,
    10001,
    1.5,
    "500",
    [],
    {},
]


@pytest.mark.parametrize("value", INVALID_COUNTS)
def test_invalid_max_events_rejected(value):
    with patch(
        "app.windows_event_collector.subprocess.run"
    ) as run:
        with pytest.raises(ValueError):
            collect_windows_events(value)

        run.assert_not_called()


@pytest.mark.parametrize("value", INVALID_COUNTS)
def test_invalid_batch_size_rejected(value):
    with patch(
        "app.windows_event_collector.subprocess.run"
    ) as run:
        with pytest.raises(ValueError):
            collect_windows_events_since(
                last_record_id=100,
                batch_size=value,
            )

        run.assert_not_called()


@pytest.mark.parametrize(
    "value",
    [-1, True, False, 1.5, "100", [], {}],
)
def test_invalid_checkpoint_rejected(value):
    with patch(
        "app.windows_event_collector.subprocess.run"
    ) as run:
        with pytest.raises(ValueError):
            collect_windows_events_since(
                last_record_id=value,
                batch_size=500,
            )

        run.assert_not_called()
