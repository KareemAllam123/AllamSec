"""Standard stream compatibility for desktop applications."""

import os
import sys

from app.paths import DATA_ROOT, IS_FROZEN


LOG_DIR = DATA_ROOT / "logs"

PARENT_LOG_ENV = "ALLAMSEC_PARENT_LOG_COMPONENT"

VALID_COMPONENTS = {
    "desktop",
    "dashboard",
    "monitor",
    "network-monitor",
}


class MirroredStream:
    """Write text to an existing stream and a runtime log."""

    def __init__(self, stream, log_path):
        self._stream = stream
        self.log_path = log_path

        self._log = log_path.open(
            "a",
            encoding="utf-8",
            buffering=1,
        )

    def write(self, text):
        self._log.write(text)
        self._log.flush()

        return self._stream.write(text)

    def flush(self):
        self._log.flush()
        self._stream.flush()

    def close(self):
        if not self._log.closed:
            self._log.close()

    @property
    def closed(self):
        return self._log.closed

    def __getattr__(self, name):
        return getattr(self._stream, name)


def configure_runtime_streams(component="desktop"):
    """Configure runtime streams without duplicating parent logs."""

    if component not in VALID_COMPONENTS:
        raise ValueError("Invalid logging component.")

    parent_managed = (
        os.environ.get(PARENT_LOG_ENV) == component
    )

    mirror_existing = (
        IS_FROZEN and not parent_managed
    )

    if (
        sys.stdout is not None
        and sys.stderr is not None
        and not mirror_existing
    ):
        return

    LOG_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    log_path = LOG_DIR / f"{component}.log"

    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)

        if stream is None:
            replacement = log_path.open(
                "a",
                encoding="utf-8",
                buffering=1,
            )

            setattr(sys, name, replacement)

        elif mirror_existing:
            if isinstance(stream, MirroredStream):
                if stream.log_path == log_path:
                    continue

                raise RuntimeError(
                    "Runtime stream already configured "
                    "for another component."
                )

            replacement = MirroredStream(
                stream,
                log_path,
            )

            setattr(sys, name, replacement)
