"""Draw the AEGIS app icon (packaging/aegis.ico) with the standard library only.

The mark matches the product: a dark rounded tile, a light diamond outline and a brand-blue inner diamond.
Each size is rendered separately with 4x4 supersampling and stored as PNG inside the .ico (Windows Vista+).
Run: python packaging/make_icon.py  (writes packaging/aegis.ico and packaging/aegis-256.png)
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)
BG = (22, 22, 22)
LINE = (237, 237, 237)
BRAND = (128, 152, 255)
SS = 4


def _inside_rounded(x: float, y: float, r: float) -> bool:
    cx = min(max(x, r), 1 - r)
    cy = min(max(y, r), 1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r


def _pixel(x: float, y: float) -> tuple[int, int, int, int]:
    """Colour at a point of the unit square (0..1)."""
    if not _inside_rounded(x, y, 0.22):
        return (0, 0, 0, 0)
    d = abs(x - 0.5) + abs(y - 0.5)  # L1 distance from the centre: diamonds are its level sets
    if d <= 0.13:
        return (*BRAND, 255)
    if 0.27 <= d <= 0.34:
        return (*LINE, 255)
    return (*BG, 255)


def render(size: int) -> bytes:
    rows = []
    for py in range(size):
        row = bytearray([0])  # PNG filter type 0
        for px in range(size):
            acc = [0, 0, 0, 0]
            for sy in range(SS):
                for sx in range(SS):
                    r, g, b, a = _pixel((px + (sx + 0.5) / SS) / size, (py + (sy + 0.5) / SS) / size)
                    acc[0] += r * a
                    acc[1] += g * a
                    acc[2] += b * a
                    acc[3] += a
            alpha = acc[3] / (SS * SS)
            if acc[3]:
                row += bytes(
                    [round(acc[0] / acc[3]), round(acc[1] / acc[3]), round(acc[2] / acc[3]), round(alpha)]
                )
            else:
                row += b"\x00\x00\x00\x00"
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def build_ico(images: list[tuple[int, bytes]]) -> bytes:
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries, blobs = b"", b""
    for size, png in images:
        dim = 0 if size >= 256 else size
        entries += struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset)
        blobs += png
        offset += len(png)
    return header + entries + blobs


def main() -> None:
    here = Path(__file__).resolve().parent
    images = [(s, render(s)) for s in SIZES]
    (here / "aegis.ico").write_bytes(build_ico(images))
    (here / "aegis-256.png").write_bytes(images[-1][1])
    print(f"wrote {here / 'aegis.ico'} ({len(images)} sizes)")


if __name__ == "__main__":
    main()
