
"""Generate AllamSec Microsoft Store packaging assets."""

from pathlib import Path
from PIL import Image, ImageDraw


ASSETS = Path(__file__).resolve().parent / "Assets"
ASSETS.mkdir(parents=True, exist_ok=True)


def create_logo(filename, width, height):
    scale = 4

    image = Image.new(
        "RGBA",
        (width * scale, height * scale),
        "#0B1220",
    )

    draw = ImageDraw.Draw(image)

    size = min(width, height) * scale
    cx = width * scale / 2
    cy = height * scale / 2

    shield = [
        (cx, cy - size * 0.35),
        (cx + size * 0.29, cy - size * 0.23),
        (cx + size * 0.25, cy + size * 0.12),
        (cx + size * 0.15, cy + size * 0.25),
        (cx, cy + size * 0.36),
        (cx - size * 0.15, cy + size * 0.25),
        (cx - size * 0.25, cy + size * 0.12),
        (cx - size * 0.29, cy - size * 0.23),
    ]

    draw.polygon(
        shield,
        fill="#2563EB",
        outline="#60A5FA",
        width=max(1, int(size * 0.025)),
    )

    checkmark = [
        (cx - size * 0.13, cy),
        (cx - size * 0.035, cy + size * 0.10),
        (cx + size * 0.15, cy - size * 0.12),
    ]

    draw.line(
        checkmark,
        fill="#FFFFFF",
        width=max(1, int(size * 0.055)),
        joint="curve",
    )

    image = image.resize(
        (width, height),
        Image.Resampling.LANCZOS,
    )

    image.save(ASSETS / filename)
    print(f"Created {filename}: {width}x{height}")


def main():
    create_logo("StoreLogo.png", 50, 50)
    create_logo("Square44x44Logo.png", 44, 44)
    create_logo("Square150x150Logo.png", 150, 150)
    create_logo("Wide310x150Logo.png", 310, 150)
    create_logo("Square310x310Logo.png", 310, 310)

    print("\nAllamSec packaging assets generated successfully.")


if __name__ == "__main__":
    main()
