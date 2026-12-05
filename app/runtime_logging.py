"""Standard stream compatibility for desktop applications."""

import sys

from app.paths import DATA_ROOT


LOG_DIR = DATA_ROOT / "logs"


def configure_runtime_streams(component="desktop"):
    """Restore missing output streams in windowed builds."""

    if component not in {
        "desktop",
        "dashboard",
        "monitor",
        "network-monitor",
    }:
        raise ValueError("Invalid logging component.")

    if sys.stdout is not None and sys.stderr is not None:
        return

    LOG_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    log_path = LOG_DIR / f"{component}.log"

    if sys.stdout is None:
        sys.stdout = log_path.open(
            "a",
            encoding="utf-8",
            buffering=1,
        )

    if sys.stderr is None:
        sys.stderr = log_path.open(
            "a",
            encoding="utf-8",
            buffering=1,
        )
