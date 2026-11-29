"""Connect restricted event reading to AllamSec event processing."""

from app.restricted_event_reader import (
    read_authentication_events,
    validate_request,
)

from app.windows_event_collector import (
    parse_windows_xml,
)


def collect_restricted_events(
    last_record_id=None,
    batch_size=500,
    reader=None,
):
    """Collect and normalize restricted authentication events."""

    validate_request(last_record_id, batch_size)

    if reader is None:
        reader = read_authentication_events

    raw_xml = reader(
        last_record_id=last_record_id,
        batch_size=batch_size,
    )

    if not isinstance(raw_xml, str):
        raise RuntimeError(
            "Event reader returned an invalid response."
        )

    events, invalid = parse_windows_xml(raw_xml)

    if len(events) > batch_size:
        raise RuntimeError(
            "Event reader exceeded the requested batch size."
        )

    try:
        events.sort(
            key=lambda event: int(
                event.get("windows_record_id") or 0
            )
        )

    except (TypeError, ValueError) as exc:
        raise RuntimeError(
            "Event reader returned an invalid record ID."
        ) from exc

    return events, invalid