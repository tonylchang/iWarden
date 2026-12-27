#!/usr/bin/env python3
"""Regenerate the rendered app-icon PNGs from the checked-in art.

The layered icons (AppIcon.icon and the AppIcon-<Accent>.icon alternates)
are data: a linear gradient plus the white key glyph, compiled by Xcode.
This script rebuilds the *rasterized* set that isn't derived at build time —
the App Store 1024, the mac sizes, and the watch 1024 — by compositing
scripts/AppIconArt.png (the key glyph with its drop shadow baked in; source
art only, not bundled) over the primary accent's gradient.

Run after changing the key art or the primary accent's colors (keep GRADIENT
in sync with AccentChoice.hexes in iWarden/Theme.swift and with the fill in
AppIcon.icon/icon.json — gradient runs dark variant → light variant,
top-left to bottom-right):

    python3 scripts/render_app_icons.py

Requires Pillow (pip install Pillow).
"""

import os
import shutil

from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIZE = 1024

# The primary (graphite) icon gradient: dark variant (bright, top-left)
# to light variant (deep, bottom-right).
GRADIENT = (0x9AA6B8, 0x4A5568)

ART = os.path.join(ROOT, "scripts/AppIconArt.png")
APPICONSET = os.path.join(ROOT, "iWarden/Assets.xcassets/AppIcon.appiconset")
WATCH_ICON = os.path.join(
    ROOT, "iWardenWatch Watch App/Assets.xcassets/AppIcon.appiconset/iWarden-Watch-1024.png"
)


def rgb(hex_value):
    return tuple((hex_value >> shift) & 0xFF for shift in (16, 8, 0))


def gradient(c1, c2, size=SIZE):
    im = Image.new("RGB", (size, size))
    px = im.load()
    for y in range(size):
        for x in range(size):
            t = (x + y) / (2 * (size - 1))
            px[x, y] = tuple(round(a + (b - a) * t) for a, b in zip(c1, c2))
    return im


def main():
    art = Image.open(ART).convert("RGBA")
    icon = gradient(rgb(GRADIENT[0]), rgb(GRADIENT[1])).convert("RGBA")
    icon.alpha_composite(art)
    # RGB, not RGBA: App Store Connect rejects a 1024 marketing icon
    # that carries an alpha channel.
    icon = icon.convert("RGB")

    appstore = os.path.join(APPICONSET, "iWarden-AppStore-1024.png")
    icon.save(appstore)
    shutil.copyfile(appstore, WATCH_ICON)
    for size in (16, 32, 64, 128, 256, 512):
        icon.resize((size, size), Image.LANCZOS).save(
            os.path.join(APPICONSET, f"mac-{size}.png")
        )
    print("Rendered App Store 1024, watch 1024, and mac sizes.")


if __name__ == "__main__":
    main()
