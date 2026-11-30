"""Generate the AllamSec Windows application icon."""

from pathlib import Path
from PIL import Image

PROJECT_ROOT = Path(__file__).resolve().parents[2]

SOURCE = PROJECT_ROOT / "packaging" / "msix" / "StoreAssets" / "AppIcon_300x300.png"

OUTPUT = PROJECT_ROOT / "packaging" / "windows" / "AllamSec.ico"

ICON_SIZES = [
    (16, 16),
    (24, 24),
    (32, 32),
    (48, 48),
    (64, 64),
    (128, 128),
    (256, 256),
]


def main():
    if not SOURCE.is_file():
        raise FileNotFoundError(f"Source logo not found: {SOURCE}")

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    with Image.open(SOURCE) as source:
        image = source.convert("RGBA")
        image = image.resize(
            (256, 256),
            Image.Resampling.LANCZOS,
        )
        image.save(
            OUTPUT,
            format="ICO",
            sizes=ICON_SIZES,
        )

    with Image.open(OUTPUT) as icon:
        sizes = icon.ico.sizes()

        if not set(ICON_SIZES).issubset(sizes):
            raise RuntimeError("Generated icon is missing required sizes.")

    print("AllamSec icon generated successfully.")
    print(f"Output: {OUTPUT}")
    print(f"Icon sizes: {sorted(sizes)}")
    print(f"File size: {OUTPUT.stat().st_size} bytes")


if __name__ == "__main__":
    main()
