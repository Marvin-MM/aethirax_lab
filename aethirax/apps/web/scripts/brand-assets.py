#!/usr/bin/env python3
"""
Derives the web app's brand assets (public/brand/) from the source artwork in
public/ (requires Pillow):

    python3 apps/web/scripts/brand-assets.py

- Logos at 2x their display height (the sources are 230-450 KB each).
- Icons: the white mark (android-chrome-512x512.png) on a dark rounded tile,
  so the favicon stays visible on light and dark tab strips, plus an opaque
  apple-touch icon and a maskable Android icon with the required safe zone.
"""
from pathlib import Path
from PIL import Image, ImageDraw

PUBLIC = Path(__file__).resolve().parent.parent / "public"
OUT = PUBLIC / "brand"
OUT.mkdir(exist_ok=True)
TILE = (11, 12, 17, 255)  # the wordmark's ink, #0b0c11

def trim(im: Image.Image) -> Image.Image:
    return im.crop(im.getbbox())

def logo(src: str, dst: str, height: int) -> None:
    im = trim(Image.open(PUBLIC / src).convert("RGBA"))
    width = round(im.width * height / im.height)
    im.resize((width, height), Image.LANCZOS).save(OUT / dst, optimize=True)
    print(f"{dst}: {width}x{height}")

def tile(size: int, mark_ratio: float, radius_ratio: float) -> Image.Image:
    mark = trim(Image.open(PUBLIC / "android-chrome-512x512.png").convert("RGBA"))
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ImageDraw.Draw(canvas).rounded_rectangle((0, 0, size - 1, size - 1), radius=round(size * radius_ratio), fill=TILE)
    scale = size * mark_ratio / max(mark.width, mark.height)
    m = mark.resize((max(1, round(mark.width * scale)), max(1, round(mark.height * scale))), Image.LANCZOS)
    canvas.alpha_composite(m, ((size - m.width) // 2, (size - m.height) // 2))
    return canvas

# Logos: wordmark shown 28-32 px high, the mark 32-40 px high.
logo("aethirax.png", "wordmark-light.png", 64)
logo("aethirax-dark.png", "wordmark-dark.png", 64)
logo("aethirax-logo.png", "mark-light.png", 80)
logo("aethirax-logo-dark.png", "mark-dark.png", 80)

# Icons.
for size in (16, 32, 48):
    tile(size, 0.72, 0.2).save(OUT / f"icon-{size}.png", optimize=True)
tile(48, 0.72, 0.2).save(OUT / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)])
# Apple ignores transparency: full-bleed opaque tile, iOS rounds the corners.
tile(180, 0.62, 0).convert("RGB").save(OUT / "apple-touch-icon.png", optimize=True)
for size in (192, 512):
    tile(size, 0.66, 0.2).save(OUT / f"icon-{size}.png", optimize=True)
# Maskable: content inside the central 80% circle, full-bleed background.
tile(512, 0.5, 0).save(OUT / "icon-maskable-512.png", optimize=True)
print("icons written")
