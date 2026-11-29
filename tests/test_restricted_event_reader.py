"""Security tests for the restricted Windows event reader."""

import pytest

from app.restricted_event_reader import (
    MAX_BATCH_SIZE,
    MAX_RECORD_ID,
    build_query,
    validate_request,
)


def test_default_query():
    assert build_query() == (
        "*[System[(EventID=4624 or EventID=4625)]]"
    )


def test_checkpoint_query():
    assert build_query(100, 500) == (
        "*[System[(EventID=4624 or EventID=4625)"
        " and EventRecordID>100]]"
    )


@pytest.mark.parametrize(
    "record_id",
    [None, 0, 1, 100, MAX_RECORD_ID],
)
def test_valid_record_ids(record_id):
    validate_request(record_id, 500)


@pytest.mark.parametrize(
    "record_id",
    [
        -1,
        MAX_RECORD_ID + 1,
        "100",
        1.5,
        True,
        False,
        [],
        {},
    ],
)
def test_invalid_record_ids(record_id):
    with pytest.raises(
        ValueError,
        match="Invalid Windows record ID",
    ):
        build_query(record_id, 500)


@pytest.mark.parametrize(
    "batch_size",
    [1, 500, MAX_BATCH_SIZE],
)
def test_valid_batch_sizes(batch_size):
    validate_request(100, batch_size)


@pytest.mark.parametrize(
    "batch_size",
    [
        0,
        -1,
        MAX_BATCH_SIZE + 1,
        "500",
        1.5,
        True,
        False,
        None,
    ],
)
def test_invalid_batch_sizes(batch_size):
    with pytest.raises(
        ValueError,
        match="Invalid event batch size",
    ):
        build_query(100, batch_size)


@pytest.mark.parametrize(
    "payload",
    [
        "100 or EventID=4688",
        "0] or *",
        "100; whoami",
        "100 & dir",
        "100 | powershell",
    ],
)
def test_query_injection_rejected(payload):
    with pytest.raises(ValueError):
        build_query(payload, 500)


def test_zero_checkpoint_is_preserved():
    assert "EventRecordID>0" in build_query(0)


def test_maximum_checkpoint_is_preserved():
    assert (
        f"EventRecordID>{MAX_RECORD_ID}"
        in build_query(MAX_RECORD_ID)
    )


def test_query_without_checkpoint():
    assert "EventRecordID" not in build_query()