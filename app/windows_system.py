"""Trusted Windows system executable resolution."""

import ctypes
import os
from pathlib import Path


def get_windows_system_directory():
    """Resolve the Windows system directory using the OS API."""

    if os.name != "nt":
        raise OSError(
            "Windows event collection requires Windows."
        )

    buffer = ctypes.create_unicode_buffer(32768)

    length = ctypes.windll.kernel32.GetSystemDirectoryW(
        buffer,
        len(buffer),
    )

    if not length or length >= len(buffer):
        raise OSError(
            "Unable to locate the Windows system directory."
        )

    directory = Path(buffer.value)

    if not directory.is_absolute():
        raise OSError(
            "Windows system directory is not absolute."
        )

    return directory


def resolve_wevtutil():
    """Return the trusted Windows Event Log executable."""

    directory = get_windows_system_directory()

    executable = directory / "wevtutil.exe"

    if not executable.is_absolute():
        raise OSError(
            "Windows Event Log utility path is not absolute."
        )

    if not executable.is_file():
        raise FileNotFoundError(
            "Windows Event Log utility was not found."
        )

    return str(executable)
