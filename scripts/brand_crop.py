#!/usr/bin/env python3
"""Make the Scout pictures of KSC from docs/brand/scout-card.webp, the picture in Scout's card on the HackNyang home page.

usage: python3 scripts/brand_crop.py        needs Pillow (system python3-pil is enough; not a runtime dependency of KSC)
  ksc/static/img/scout/scout-176.png   the card: Scout at the desk in a blue ring, for the menu and the KSC node of the diagrams
  ksc/static/img/scout/scout-352.png   the same, large: the guide panels, empty screens, the sign-in, About and report pages
  ksc/static/img/scout/scout-32.png    the same picture, closer to the face, for the browser tab
The ring has the measures of the home page (css/site.css, .ring). Where the picture comes from: docs/brand/PROVENANCE.md.
"""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
RING, INK = "#1e9bff", "#3b2519"        # --c of .c-scout and --ink of the home page
FACE = (40, 2, 260, 222)                # the whole head with both ears and the headset, centred, inside a circle
BIG = 1408                              # work size: every picture below is a downscale of it


def disc(margin):
    m = Image.new("L", (BIG, BIG), 0)
    ImageDraw.Draw(m).ellipse((margin, margin, BIG - 1 - margin, BIG - 1 - margin), fill=255)
    return m


def card(picture, ink=2.5 / 124, ring=.045):
    """The picture in a ring; ink and ring are widths as a share of the whole."""
    ink, edge = BIG * ink, BIG * (ink + ring)
    side = round(BIG - 2 * edge)
    c = Image.new("RGBA", (BIG, BIG), RING)
    c.paste(picture.resize((side, side), Image.LANCZOS), (round(edge), round(edge)), disc(edge).crop((round(edge), round(edge), round(edge) + side, round(edge) + side)))
    out = Image.new("RGBA", (BIG, BIG), INK)
    out.paste(c, (0, 0), disc(ink))
    out.putalpha(disc(0))
    return out


def main() -> None:
    picture = Image.open(ROOT / "docs/brand/scout-card.webp").convert("RGB")
    whole, tab = card(picture), card(picture.crop(FACE), ink=0, ring=.06)
    img = ROOT / "ksc/static/img/scout"
    for im, size, path in ((whole, 176, img / "scout-176.png"), (whole, 352, img / "scout-352.png"), (tab, 32, img / "scout-32.png")):
        im.resize((size, size), Image.LANCZOS).save(path, optimize=True)
        print(path.relative_to(ROOT), size)


if __name__ == "__main__":
    main()
