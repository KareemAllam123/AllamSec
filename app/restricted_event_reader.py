"""Restricted Windows Security event reader for AllamSec."""

import subprocess

from app.windows_system import resolve_wevtutil


MAX_BATCH_SIZE = 10000
QUERY_TIMEOUT = 60
MAX_RECORD_ID = (2 ** 64) - 1


def validate_request(last_record_id=None, batch_size=500):
    """Validate event collection parameters."""

    if last_record_id is not None:
        if (
            type(last_record_id) is not int
            or not 0 <= last_record_id <= MAX_RECORD_ID
        ):
            raise ValueError("Invalid Windows record ID.")

    if (
        type(batch_size) is not int
        or not 1 <= batch_size <= MAX_BATCH_SIZE
    ):
        raise ValueError("Invalid event batch size.")


def build_query(last_record_id=None, batch_size=500):
    """Build a restricted authentication event query."""

    validate_request(last_record_id, batch_size)

    condition = "(EventID=4624 or EventID=4625)"

    if last_record_id is not None:
        condition += f" and EventRecordID>{last_record_id}"

    return f"*[System[{condition}]]"


def read_authentication_events(
    last_record_id=None,
    batch_size=500,
):
    """Read raw Windows authentication event XML."""

    query = build_query(last_record_id, batch_size)

    try:
        executable = resolve_wevtutil()
    except OSError as exc:
        raise RuntimeError(str(exc)) from exc

    command = [
        executable,
        "qe",
        "Security",
        f"/q:{query}",
        "/rd:false",
        f"/c:{batch_size}",
        "/f:xml",
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=QUERY_TIMEOUT,
            check=False,
            shell=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "Windows event collection timed out."
        ) from exc

    except OSError as exc:
        raise RuntimeError(
            "Unable to start the Windows event reader."
        ) from exc

    if result.returncode != 0:
        error = result.stderr.strip()

        if "no events" in error.lower():
            return ""

        raise RuntimeError(
            "Unable to read Windows Security events: "
            + error[:500]
        )

    return result.stdout