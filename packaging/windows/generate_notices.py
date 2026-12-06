"""Collect third-party license notices for AllamSec builds."""

import sys
from pathlib import Path
from importlib.metadata import distributions


PROJECT_ROOT = Path(__file__).resolve().parents[2]
OUTPUT = PROJECT_ROOT / "THIRD_PARTY_NOTICES.txt"
SUPPLEMENTARY_DIR = PROJECT_ROOT / "packaging" / "licenses"

LICENSE_PREFIXES = (
    "license",
    "licence",
    "copying",
    "notice",
    "copyright",
)

REQUIRED_SUPPLEMENTARY_FILES = (
    "Chart.js-4.4.8-LICENSE.txt",
    "kurkle-color-0.3.2-LICENSE.txt",
    "proxy_tools-LICENSE.txt",
    "WebView2-1.0.3856.49-LICENSE.txt",
    "WebView2-1.0.3856.49-NOTICE.txt",
)


def read_license(path):
    """Read license text without modifying its contents."""
    return path.read_text(encoding="utf-8-sig")


def main():
    sections = [
        "ALLAMSEC - THIRD-PARTY LICENSE NOTICES",
        "=" * 70,
        "",
        "This document contains third-party license notices",
        "collected from the AllamSec build environment.",
        "",
        f"Python version: {sys.version}",
        "",
        "The inclusion of a package does not necessarily",
        "mean that it is distributed with AllamSec.",
        "",
        "Third-party components remain subject to their",
        "respective licenses and copyright notices.",
        "",
    ]

    package_count = 0
    license_count = 0
    supplementary_count = 0
    missing = []
    review_notes = []

    for filename in REQUIRED_SUPPLEMENTARY_FILES:
        path = SUPPLEMENTARY_DIR / filename

        if not path.is_file():
            raise FileNotFoundError(
                f"Required supplementary license missing: {path}"
            )

        if not path.stat().st_size:
            raise ValueError(
                f"Supplementary license is empty: {path}"
            )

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

        license_expression = dist.metadata.get(
            "License-Expression"
        )

        if license_expression:
            sections.extend([
                f"License expression: {license_expression}",
                "",
            ])

        for entry in sorted(
            dist.files or [],
            key=str,
        ):
            filename = Path(str(entry)).name.lower()

            if not filename.startswith(LICENSE_PREFIXES):
                continue

            path = Path(dist.locate_file(entry))

            if not path.is_file():
                continue

            try:
                content = read_license(path)
            except (OSError, UnicodeError):
                continue

            sections.extend([
                f"Source: {entry}",
                "-" * 70,
                content,
                "",
            ])

            found = True
            license_count += 1

        normalized_name = name.lower().replace("-", "_")

        if normalized_name == "proxy_tools":
            sections.extend([
                "Published package license metadata:",
                dist.metadata.get("License") or "Unavailable",
                "",
                "The upstream repository provides a BSD license.",
                "The published package metadata identifies MIT.",
                "Both records are retained for transparency.",
                "",
                "See the supplementary upstream license below.",
                "",
            ])

            review_notes.append(
                f"{name} {version}: MIT/BSD metadata discrepancy."
            )

        if not found:
            license_text = dist.metadata.get("License")

            if license_text:
                sections.extend([
                    "License metadata:",
                    license_text,
                    "",
                ])

            if normalized_name == "proxy_tools":
                sections.extend([
                    "Supplementary upstream license available.",
                    "License discrepancy requires review.",
                    "",
                ])
            else:
                missing.append(name)

                sections.extend([
                    "No separate license file located.",
                    "Manual license review required.",
                    "",
                ])

    sections.extend([
        "=" * 70,
        "SUPPLEMENTARY THIRD-PARTY LICENSES",
        "=" * 70,
        "",
    ])

    sources = {
        "Chart.js-4.4.8-LICENSE.txt": (
            "https://registry.npmjs.org/chart.js/-/"
            "chart.js-4.4.8.tgz"
        ),
        "kurkle-color-0.3.2-LICENSE.txt": (
            "https://registry.npmjs.org/"
            "@kurkle/color/-/color-0.3.2.tgz"
        ),
        "proxy_tools-LICENSE.txt": (
            "https://github.com/jtushman/proxy_tools"
            "/blob/master/LICENSE.txt"
        ),
        "WebView2-1.0.3856.49-LICENSE.txt": (
            "https://www.nuget.org/packages/"
            "Microsoft.Web.WebView2/1.0.3856.49"
        ),
        "WebView2-1.0.3856.49-NOTICE.txt": (
            "https://www.nuget.org/packages/"
            "Microsoft.Web.WebView2/1.0.3856.49"
        ),
    }

    for filename in REQUIRED_SUPPLEMENTARY_FILES:
        path = SUPPLEMENTARY_DIR / filename

        sections.extend([
            "-" * 70,
            f"File: {filename}",
            f"Source: {sources[filename]}",
            "-" * 70,
            "",
            read_license(path),
            "",
        ])

        supplementary_count += 1

    python_root = Path(sys.base_prefix)

    python_licenses = sorted(
        path for path in python_root.glob("LICENSE*")
        if path.is_file()
    )

    sections.extend([
        "=" * 70,
        "PYTHON RUNTIME LICENSE",
        "=" * 70,
        "",
    ])

    for path in python_licenses:
        sections.extend([
            f"Source: {path.name}",
            "",
            read_license(path),
            "",
        ])

    if not python_licenses:
        review_notes.append(
            "Python runtime license was not located."
        )

    sections.extend([
        "=" * 70,
        "COLLECTION SUMMARY",
        "=" * 70,
        "",
        f"Packages inspected: {package_count}",
        f"Package license files collected: {license_count}",
        f"Supplementary files collected: {supplementary_count}",
        f"Python runtime license files: {len(python_licenses)}",
        "",
        "Packages without separate license files or supplements:",
        *(missing or ["None"]),
        "",
        "Outstanding review notes:",
        *(review_notes or ["None"]),
        "",
        "This document is an automated collection of notices.",
        "It is not a certification of licensing compliance.",
        "",
    ])

    OUTPUT.write_text(
        "\n".join(sections),
        encoding="utf-8",
    )

    print("Third-party notices generated successfully.")
    print(f"Output: {OUTPUT}")
    print(f"Packages inspected: {package_count}")
    print(f"Package license files collected: {license_count}")
    print(f"Supplementary files collected: {supplementary_count}")
    print(f"Python runtime license files: {len(python_licenses)}")
    print(f"File size: {OUTPUT.stat().st_size} bytes")

    if missing:
        print("Packages requiring additional license files:")

        for name in missing:
            print(f"  - {name}")

    if review_notes:
        print("Outstanding review notes:")

        for note in review_notes:
            print(f"  - {note}")


if __name__ == "__main__":
    main()