
"""Windows Security event log permission checks."""

import ctypes
import os
import subprocess

from app.windows_system import resolve_wevtutil


def is_administrator():
    """Determine whether the current process is elevated."""

    if os.name != "nt":
        return False

    try:
        return bool(
            ctypes.windll.shell32.IsUserAnAdmin()
        )
    except (AttributeError, OSError):
        return False


def check_security_log_access():
    """Check actual access to the Windows Security log."""

    if os.name != "nt":
        return {
            "allowed": False,
            "reason": "unsupported_platform",
            "message": "Windows monitoring requires Windows.",
        }

    try:
        command = [
            resolve_wevtutil(),
            "qe",
            "Security",
            "/c:1",
            "/rd:true",
            "/f:xml",
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
            shell=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

    except FileNotFoundError:
        return {
            "allowed": False,
            "reason": "utility_missing",
            "message": "Windows Event Log utility was not found.",
        }

    except subprocess.TimeoutExpired:
        return {
            "allowed": False,
            "reason": "timeout",
            "message": "Windows Security log access check timed out.",
        }

    except OSError as exc:
        return {
            "allowed": False,
            "reason": "system_error",
            "message": str(exc),
        }

    if result.returncode == 0:
        return {
            "allowed": True,
            "reason": "access_granted",
            "message": "Windows Security log access confirmed.",
        }

    error = result.stderr.strip()

    if (
        "access is denied" in error.lower()
        or "access denied" in error.lower()
        or result.returncode == 5
    ):
        return {
            "allowed": False,
            "reason": "permission_denied",
            "message": (
                "Additional Windows permissions are required "
                "to collect Security events."
            ),
        }

    return {
        "allowed": False,
        "reason": "query_failed",
        "message": error[:500] or "Security log query failed.",
    }


if __name__ == "__main__":
    import json

    print(
        json.dumps(
            {
                "administrator": is_administrator(),
                "security_log": check_security_log_access(),
            },
            indent=4,
        )
    )
