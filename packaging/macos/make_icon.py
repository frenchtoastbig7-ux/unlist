"""Draw the app icon (a page of text with one line redacted) as a 1024px PNG.

Pure standard library, so the build needs no image package: shapes are signed-distance
rounded rectangles, anti-aliased by coverage, written as a PNG by hand. build.sh turns
the PNG into an .icns with sips and iconutil.

    python make_icon.py out.png
"""

from __future__ import annotations

import struct
import sys
import zlib

SIZE = 1024
BODY = (100.0, 100.0, 924.0, 924.0)  # Apple's icon grid: an 824px tile on a 1024 canvas
RADIUS = 185.0
UNIT = (BODY[2] - BODY[0]) / 32.0  # the mark is drawn on a 32-unit grid

TOP = (0x66, 0xD9, 0xE8)
BOTTOM = (0x0B, 0x72, 0x85)
INK = (0x0A, 0x12, 0x14)
WHITE = (0xFF, 0xFF, 0xFF)


def u(v: float) -> float:
    return BODY[0] + v * UNIT


def coverage(px: float, py: float, box: tuple[float, float, float, float], r: float) -> float:
    """How much of the pixel centred at (px, py) lies inside the rounded rectangle."""
    x0, y0, x1, y1 = box
    cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
    qx = abs(px - cx) - ((x1 - x0) / 2 - r)
    qy = abs(py - cy) - ((y1 - y0) / 2 - r)
    outside = (max(qx, 0.0) ** 2 + max(qy, 0.0) ** 2) ** 0.5
    d = outside + min(max(qx, qy), 0.0) - r
    return min(1.0, max(0.0, 0.5 - d))


# (box, corner radius, colour, opacity), back to front, in mark units
SHAPES = [
    ((u(7.9), u(9.4), u(24.1), u(11.6)), 1.1 * UNIT, WHITE, 0.62),
    ((u(7.9), u(21.4), u(19.1), u(23.6)), 1.1 * UNIT, WHITE, 0.62),
    ((u(8.0), u(14.0), u(24.0), u(19.0)), 1.4 * UNIT, INK, 1.0),
]


def render() -> bytes:
    rows = bytearray()
    span = (BODY[2] - BODY[0]) * 2
    for y in range(SIZE):
        rows.append(0)  # PNG filter type: none
        py = y + 0.5
        for x in range(SIZE):
            px = x + 0.5
            alpha = coverage(px, py, BODY, RADIUS)
            if alpha <= 0.0:
                rows += b"\x00\x00\x00\x00"
                continue
            t = min(1.0, max(0.0, ((px - BODY[0]) + (py - BODY[1])) / span))
            r, g, b = (TOP[i] + (BOTTOM[i] - TOP[i]) * t for i in range(3))
            if y < BODY[1] + 16 * UNIT:  # a soft highlight on the upper half
                lift = 0.10 * (1 - (py - BODY[1]) / (16 * UNIT))
                r, g, b = (c + (255 - c) * lift for c in (r, g, b))
            for box, radius, colour, opacity in SHAPES:
                if box[1] - 1 <= py <= box[3] + 1 and box[0] - 1 <= px <= box[2] + 1:
                    a = coverage(px, py, box, radius) * opacity
                    if a > 0.0:
                        r = r + (colour[0] - r) * a
                        g = g + (colour[1] - g) * a
                        b = b + (colour[2] - b) * a
            rows += bytes((round(r), round(g), round(b), round(alpha * 255)))
    return bytes(rows)


def chunk(kind: bytes, data: bytes) -> bytes:
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))


def png(pixels: bytes) -> bytes:
    header = struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0)  # 8-bit RGBA
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(pixels, 9))
        + chunk(b"IEND", b"")
    )


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "icon-1024.png"
    with open(out, "wb") as fh:
        fh.write(png(render()))
    print(out)
