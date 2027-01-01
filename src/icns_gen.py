"""Pure-Python PNG to Apple .icns converter using Pillow."""

from __future__ import annotations

import io
import shutil
import struct
from pathlib import Path
from typing import Sequence

# Standard PNG-encoded Apple ICNS OSType chunks and target square dimensions.
ICNS_PNG_SLOTS: tuple[tuple[bytes, int], ...] = (
    (b"ic11", 32),    # 16x16@2x
    (b"ic12", 64),    # 32x32@2x
    (b"ic07", 128),   # 128x128
    (b"ic13", 256),   # 128x128@2x
    (b"ic08", 256),   # 256x256
    (b"ic14", 512),   # 256x256@2x
    (b"ic09", 512),   # 512x512
    (b"ic10", 1024),  # 512x512@2x
)

ICNS_MAGIC = b"icns"


def _square_rgba(image: "Image.Image") -> "Image.Image":
    """Convert an image to a centered square RGBA canvas without distorting aspect ratio."""
    from PIL import Image

    rgba = image.convert("RGBA")
    w, h = rgba.size
    if w == h:
        return rgba
    side = max(w, h)
    canvas = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    canvas.paste(rgba, ((side - w) // 2, (side - h) // 2))
    return canvas


def generate_icns(
    input_path: str | Path,
    output_path: str | Path,
    *,
    slots: Sequence[tuple[bytes, int]] = ICNS_PNG_SLOTS,
) -> Path:
    """Create a multi-resolution Apple .icns file from a source PNG (or copy an existing .icns).

    Writes an 'icns' container containing PNG-compressed chunks for
    ic07, ic08, ic09, ic10, ic11, ic12, ic13, and ic14.
    """
    src = Path(input_path)
    dst = Path(output_path)
    if not src.is_file():
        raise FileNotFoundError(f"Icon source not found: {src}")

    dst.parent.mkdir(parents=True, exist_ok=True)

    # Pass through an existing .icns file after verifying its header magic.
    if src.suffix.lower() == ".icns":
        header = src.read_bytes()[:4]
        if header != ICNS_MAGIC:
            raise ValueError(f"Invalid .icns file (bad magic {header!r}): {src}")
        shutil.copy2(src, dst)
        return dst

    if tuple(slots) == ICNS_PNG_SLOTS and src.suffix.lower() == ".png":
        try:
            from src.rust_core import invoke_rust_core_json
            rep = invoke_rust_core_json(
                ["icon-gen", "--mode", "icns", "--input", str(src), "--output", str(dst)],
                timeout=30,
            )
            if isinstance(rep, dict) and rep.get("ok") and dst.is_file():
                return dst
        except Exception:
            pass

    try:
        from PIL import Image
    except ImportError:
        png_bytes = src.read_bytes()
        if len(png_bytes) < 24 or png_bytes[:8] != b"\x89PNG\r\n\x1a\n":
            raise ValueError(f"Unsupported non-PNG icon source without Pillow: {src}")
        w, h = struct.unpack_from(">II", png_bytes, 16)
        side = max(w, h)
        if side >= 1024:
            ostype = b"ic10"
        elif side >= 512:
            ostype = b"ic09"
        elif side >= 256:
            ostype = b"ic08"
        else:
            ostype = b"ic07"
        entry = ostype + struct.pack(">I", 8 + len(png_bytes)) + png_bytes
        dst.write_bytes(ICNS_MAGIC + struct.pack(">I", 8 + len(entry)) + entry)
        return dst

    resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS")

    with Image.open(src) as img:
        base = _square_rgba(img)
        encoded_cache: dict[int, bytes] = {}
        chunks: list[bytes] = []

        for ostype, size in slots:
            if len(ostype) != 4:
                raise ValueError(f"ICNS OSType must be 4 bytes, got {ostype!r}")
            png_bytes = encoded_cache.get(size)
            if png_bytes is None:
                resized = (
                    base
                    if base.size == (size, size)
                    else base.resize((size, size), resample=resample)
                )
                buf = io.BytesIO()
                resized.save(buf, format="PNG", optimize=True)
                png_bytes = buf.getvalue()
                encoded_cache[size] = png_bytes

            chunk_len = 8 + len(png_bytes)
            chunks.append(ostype + struct.pack(">I", chunk_len) + png_bytes)

    body = b"".join(chunks)
    total_size = 8 + len(body)
    payload = ICNS_MAGIC + struct.pack(">I", total_size) + body
    dst.write_bytes(payload)
    return dst


def parse_icns_chunks(icns_path: str | Path) -> dict[bytes, bytes]:
    """Parse an .icns file and return a mapping of 4-byte OSType -> raw chunk payload."""
    data = Path(icns_path).read_bytes()
    if len(data) < 8:
        raise ValueError(f"ICNS file too short ({len(data)} bytes): {icns_path}")
    magic, declared_size = struct.unpack(">4sI", data[:8])
    if magic != ICNS_MAGIC:
        raise ValueError(f"Invalid ICNS magic: {magic!r}")
    if declared_size != len(data):
        raise ValueError(
            f"ICNS declared length {declared_size} does not match file size {len(data)}"
        )

    chunks: dict[bytes, bytes] = {}
    offset = 8
    while offset < len(data):
        if offset + 8 > len(data):
            raise ValueError(f"Truncated ICNS chunk header at offset {offset}")
        ostype, chunk_len = struct.unpack(">4sI", data[offset : offset + 8])
        if chunk_len < 8 or offset + chunk_len > len(data):
            raise ValueError(
                f"Invalid ICNS chunk length {chunk_len} for {ostype!r} at offset {offset}"
            )
        chunks[ostype] = data[offset + 8 : offset + chunk_len]
        offset += chunk_len
    return chunks
