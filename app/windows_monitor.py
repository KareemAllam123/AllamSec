"""Checkpoint-based Windows Security monitoring for AllamSec."""

import argparse
import logging
import os
import time
from pathlib import Path

from app.monitoring_status import (
    update_status,
    record_collection_success,
    record_collection_failure,
)

from app.windows_checkpoint import (
    DEFAULT_CHECKPOINT_PATH,
    load_checkpoint,
    save_checkpoint,
)
from app.windows_event_collector import (
    collect_windows_events_since,
)

from app.windows_ingest import (
    ingest_windows_events,
    recover_windows_detection,
)



logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger("AllamSec")


def process_windows_batch(
    checkpoint_path=DEFAULT_CHECKPOINT_PATH,
    max_events=500,
    detection_threshold=5,
    detection_window=60,
    email_enabled=False,
    minimum_severity="HIGH",
    collector=None,
    shutdown_signal=None,
):
    """Collect and ingest all available batches up to a safety limit."""

    if collector is None:
        collector = collect_windows_events_since

    checkpoint = load_checkpoint(checkpoint_path)

    total_collected = 0
    total_new = 0
    total_remote = 0
    total_alerts = 0
    total_invalid = 0
    batches = 0

    max_batches = 100

    while batches < max_batches:
        if (
            shutdown_signal is not None
            and shutdown_signal.is_set()
        ):
            break

        events, invalid = collector(
            last_record_id=checkpoint,
            batch_size=max_events,
        )

        total_invalid += invalid

        if invalid:
            raise RuntimeError(
                "Malformed Windows event XML encountered. "
                "Checkpoint was not advanced for this batch."
            )

        if not events:
            break

        record_ids = []

        for event in events:
            record_id = event.get("windows_record_id")

            try:
                parsed_id = int(record_id)
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    "Windows event is missing a valid record ID."
                ) from exc

            if parsed_id < 0:
                raise RuntimeError(
                    "Windows event has a negative record ID."
                )

            if checkpoint is not None and parsed_id <= checkpoint:
                raise RuntimeError(
                    "Collector returned a record at or before "
                    "the current checkpoint."
                )

            record_ids.append(parsed_id)

        if record_ids != sorted(set(record_ids)):
            raise RuntimeError(
                "Windows record IDs are not strictly increasing."
            )

        # This function must finish successfully before we
        # advance the checkpoint.

        results = ingest_windows_events(
    events,
    threshold=detection_threshold,
    window_seconds=detection_window,
    email_enabled=email_enabled,
    minimum_severity=minimum_severity,
)

        # Recheck the persisted event window before advancing
        # the checkpoint. This catches alerts that may have
        # been missed during a previous interrupted run.
        recovery = recover_windows_detection(
    events,
    threshold=detection_threshold,
    window_seconds=detection_window,
)

        if recovery["recovered_alerts"]:
            logger.warning(
                "Recovered %s previously missing alert(s).",
                recovery["recovered_alerts"],
            )


        new_checkpoint = record_ids[-1]

        save_checkpoint(
            new_checkpoint,
            path=checkpoint_path,
        )

        checkpoint = new_checkpoint
        batches += 1

        total_collected += results["collected_events"]
        total_new += results["saved_events"]
        total_remote += results["remote_events"]
        total_alerts += results["saved_alerts"]

        logger.info(
            "Batch %s | Collected=%s | New=%s | "
            "Checkpoint=%s",
            batches,
            results["collected_events"],
            results["saved_events"],
            checkpoint,
        )

        if len(events) < max_events:
            break

    if batches >= max_batches:
        logger.warning(
            "Batch safety limit reached. Remaining events "
            "will be collected in the next monitoring cycle."
        )

    return {
        "collected_events": total_collected,
        "saved_events": total_new,
        "remote_events": total_remote,
        "saved_alerts": total_alerts,
        "invalid_lines": total_invalid,
        "batches": batches,
        "checkpoint": checkpoint,
    }


def monitor_windows(
    interval=60,
    max_events=500,
    max_cycles=None,
    checkpoint_path=DEFAULT_CHECKPOINT_PATH,
    detection_threshold=5,
    detection_window=60,
    email_enabled=False,
    minimum_severity="HIGH",
    collector=None,
    shutdown_signal=None,
):
    """Continuously monitor Windows authentication events."""

    if interval < 5:
        raise ValueError(
            "Monitoring interval must be at least 5 seconds."
        )

    if not 1 <= max_events <= 10000:
        raise ValueError(
            "max_events must be between 1 and 10000."
        )

    if max_cycles is not None and max_cycles < 1:
        raise ValueError(
            "max_cycles must be at least 1."
        )

    session_id = os.environ.get(
        "ALLAMSEC_SESSION_ID"
    )

    logger.info("AllamSec Windows monitoring started.")
    logger.info("Collection interval: %s seconds", interval)
    logger.info("Checkpoint: %s", checkpoint_path)

    cycles = 0

    update_status(
        session_id,
        collector_status="starting",
        interval_seconds=interval,
        message="Windows monitoring is starting.",
    )

    try:
        while (
            shutdown_signal is None
            or not shutdown_signal.is_set()
        ):
            cycles += 1

            logger.info(
                "Starting collection cycle %s...",
                cycles,
            )

            update_status(
                session_id,
                collector_status="collecting",
                message="Collecting Windows Security events.",
            )

            try:
                batch_options = {
                    "checkpoint_path": checkpoint_path,
                    "max_events": max_events,
                }

                if (
                    detection_threshold != 5
                    or detection_window != 60
                    or email_enabled
                    or minimum_severity != "HIGH"
                ):
                    batch_options.update({
                        "detection_threshold": detection_threshold,
                        "detection_window": detection_window,
                        "email_enabled": email_enabled,
                        "minimum_severity": minimum_severity,
                    })

                if collector is not None:
                    batch_options["collector"] = collector

                if shutdown_signal is not None:
                    batch_options["shutdown_signal"] = (
                        shutdown_signal
                    )

                    if shutdown_signal.is_set():
                        break

                results = process_windows_batch(
                    **batch_options
                )

                if (
                    shutdown_signal is not None
                    and shutdown_signal.is_set()
                    and results["batches"] == 0
                ):
                    break

                record_collection_success(
                    session_id,
                    results,
                )

                logger.info(
                    "Collected=%s | New=%s | "
                    "Remote=%s | Alerts=%s | "
                    "Invalid=%s | Batches=%s | "
                    "Checkpoint=%s",
                    results["collected_events"],
                    results["saved_events"],
                    results["remote_events"],
                    results["saved_alerts"],
                    results["invalid_lines"],
                    results["batches"],
                    results["checkpoint"],
                )

            except (RuntimeError, OSError, ValueError):
                logger.exception(
                    "Windows event collection failed."
                )

                record_collection_failure(
                    session_id
                )

                if max_cycles is not None:
                    raise

            if (
                max_cycles is not None
                and cycles >= max_cycles
            ):
                break

            if shutdown_signal is None:
                time.sleep(interval)
            elif shutdown_signal.wait(interval):
                break

    except KeyboardInterrupt:
        logger.info(
            "Monitoring stopped by user."
        )

    finally:
        update_status(
            session_id,
            collector_status="inactive",
            message="Monitoring has stopped.",
        )

    logger.info(
        "AllamSec monitoring finished after %s cycles.",
        cycles,
    )



def main():
    parser = argparse.ArgumentParser(
        description="Checkpoint-based Windows Security monitoring."
    )

    parser.add_argument(
        "--interval",
        type=int,
        default=60,
        help="Seconds between collection cycles.",
    )

    parser.add_argument(
        "--max-events",
        type=int,
        default=500,
        help="Events retrieved per batch.",
    )

    parser.add_argument(
        "--cycles",
        type=int,
        default=None,
        help="Stop after a number of cycles.",
    )

    parser.add_argument(
        "--checkpoint",
        type=Path,
        default=DEFAULT_CHECKPOINT_PATH,
        help="Checkpoint JSON file location.",
    )

    args = parser.parse_args()

    monitor_windows(
        interval=args.interval,
        max_events=args.max_events,
        max_cycles=args.cycles,
        checkpoint_path=args.checkpoint,
    )


if __name__ == "__main__":
    main()