"""Collect third-party license notices for AllamSec builds."""

import sys
from pathlib import Path
from importlib.metadata import distributions


PROJECT_ROOT = Path(__file__).resolve().parents[2]
OUTPUT = PROJECT_ROOT / "THIRD_PARTY_NOTICES.txt"

LICENSE_PREFIXES = (
    "license",
    "licence",
    "copying",
    "notice",
    "copyright",
)


def main():
    sections = [
        "ALLAMSEC - THIRD-PARTY LICENSE NOTICES",
        "=" * 70,
        "",
        "This document contains notices collected from",
        "the Python environment used to build AllamSec.",
        "",
        f"Python version: {sys.version}",
        "",
        "The inclusion of a package does not necessarily",
        "mean that it is distributed with AllamSec.",
        "",
    ]

    package_count = 0
    license_count = 0
    missing = []

    packages = sorted(
        distributions(),
        key=lambda dist: dist.metadata.get(
            "Name", ""
        ).lower(),
    )

    for dist in packages:
        name = dist.metadata.get("Name", "Unknown")
        version = dist.version

        sections.extend([
            "=" * 70,
            f"Package: {name}",
            f"Version: {version}",
            "=" * 70,
            "",
        ])

        package_count += 1
        found = False

        for entry in sorted(
            dist.files or [],
            key=str,
        ):
            filename = Path(str(entry)).name.lower()

            if not filename.startswith(
                LICENSE_PREFIXES
            ):
                continue

            path = Path(dist.locate_file(entry))

            if not path.is_file():
                continue

            try:
                content = path.read_text(
                    encoding="utf-8-sig",
                    errors="replace",
                )
            except OSError:
                continue

            sections.extend([
                f"Source: {entry}",
                "-" * 70,
                content,
                "",
            ])

            found = True
            license_count += 1

        if not found:
            license_text = dist.metadata.get("License")

            if license_text:
                sections.extend([
                    "License metadata:",
                    license_text,
                    "",
                ])

            missing.append(name)

            sections.extend([
                "No separate license file located.",
                "Manual license review required.",
                "",
            ])

    sections.extend([
        "=" * 70,
        "COLLECTION SUMMARY",
        "=" * 70,
        f"Packages inspected: {package_count}",
        f"License files collected: {license_count}",
        "",
        "Packages requiring manual review:",
        *missing,
    ])

    python_root = Path(sys.base_prefix)

    python_licenses = sorted(
        python_root.glob("LICENSE*")
    )

    sections.extend([
        "=" * 70,
        "PYTHON RUNTIME LICENSE",
        "=" * 70,
        "",
    ])

    for path in python_licenses:
        if path.is_file():
            sections.extend([
                f"Source: {path.name}",
                "",
                path.read_text(
                    encoding="utf-8-sig",
                    errors="replace",
                ),
                "",
            ])

    if not python_licenses:
        sections.append(
            "Python runtime license requires manual review."
        )

    OUTPUT.write_text(
        "\n".join(sections),
        encoding="utf-8",
    )

    print("Third-party notices generated successfully.")
    print(f"Output: {OUTPUT}")
    print(f"Packages inspected: {package_count}")
    print(f"License files collected: {license_count}")
    print(f"File size: {OUTPUT.stat().st_size} bytes")

    if missing:
        print("Packages requiring manual review:")

        for name in missing:
            print(f"  - {name}")


if __name__ == "__main__":
    main()
