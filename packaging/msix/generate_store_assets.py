from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

BASE = Path(__file__).resolve().parent
OUTPUT = BASE / "StoreAssets"
OUTPUT.mkdir(parents=True, exist_ok=True)

BG = "#0B1220"
BLUE = "#2563EB"
LIGHT_BLUE = "#60A5FA"
WHITE = "#FFFFFF"
GRAY = "#94A3B8"

logo = Image.open(
    BASE / "Assets" / "Square310x310Logo.png"
).convert("RGB")

def font(size, bold=False):
    name = "segoeuib.ttf" if bold else "segoeui.ttf"
    return ImageFont.truetype(
        str(Path("C:/Windows/Fonts") / name), size
    )

def centered(draw, text, y, width, size, color, bold=False):
    draw.text(
        (width / 2, y),
        text,
        font=font(size, bold),
        fill=color,
        anchor="mm"
    )

def background(width, height):
    image = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(image)

    for x in range(0, width, 60):
        draw.line((x, 0, x, height), fill="#111D30")

    for y in range(0, height, 60):
        draw.line((0, y, width, y), fill="#111D30")

    return image

def shield(image, cx, cy, size):
    draw = ImageDraw.Draw(image)

    points = [
        (cx, cy - size * .35),
        (cx + size * .29, cy - size * .23),
        (cx + size * .25, cy + size * .12),
        (cx + size * .15, cy + size * .25),
        (cx, cy + size * .36),
        (cx - size * .15, cy + size * .25),
        (cx - size * .25, cy + size * .12),
        (cx - size * .29, cy - size * .23),
    ]

    draw.polygon(
        points,
        fill=BLUE,
        outline=LIGHT_BLUE,
        width=max(1, int(size * .025))
    )

    draw.line(
        [
            (cx - size * .13, cy),
            (cx - size * .035, cy + size * .10),
            (cx + size * .15, cy - size * .12)
        ],
        fill=WHITE,
        width=max(1, int(size * .055)),
        joint="curve"
    )

def save(image, name):
    image.save(OUTPUT / name)
    print(f"Created {name}: {image.size}")

# Store display icons
for size in (300, 150, 71):
    image = Image.new("RGB", (size * 4, size * 4), BG)
    shield(image, size * 2, size * 2, size * 4)
    image = image.resize(
        (size, size), Image.Resampling.LANCZOS
    )
    save(image, f"AppIcon_{size}x{size}.png")

# Portrait poster
image = background(720, 1080)
shield(image, 360, 350, 570)
draw = ImageDraw.Draw(image)

centered(draw, "AllamSec", 650, 720, 86, WHITE, True)
centered(draw, "Cybersecurity Monitoring", 735, 720, 35, LIGHT_BLUE)
centered(draw, "Detect. Analyze. Monitor.", 815, 720, 30, GRAY)
centered(draw, "OPEN-SOURCE SECURITY", 985, 720, 23, GRAY, True)

save(image, "Poster_720x1080.png")

# Square box art
image = background(1080, 1080)
shield(image, 540, 390, 750)
draw = ImageDraw.Draw(image)

centered(draw, "AllamSec", 760, 1080, 115, WHITE, True)
centered(draw, "Cybersecurity Monitoring", 875, 1080, 45, LIGHT_BLUE)
centered(draw, "OPEN-SOURCE SECURITY", 990, 1080, 28, GRAY, True)

save(image, "BoxArt_1080x1080.png")

# Hero promotional image
# No product title, as required by the Store.
image = background(1920, 1080)
draw = ImageDraw.Draw(image)

for radius in (250, 350, 450, 550):
    draw.ellipse(
        (960-radius, 540-radius, 960+radius, 540+radius),
        outline="#1E3A5F",
        width=3
    )

shield(image, 960, 540, 900)

save(image, "Hero_1920x1080.png")

print(f"\nAll Store assets saved to: {OUTPUT}")
