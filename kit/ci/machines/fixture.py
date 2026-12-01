"""Generated public-only resources for synthetic native build probes."""

import struct


def windows_icon(app):
    """Write a tiny solid-colour ICO; no product or brand artwork enters the fixture."""
    width = 16
    pixels = bytes((176, 112, 48, 255)) * width * width
    mask = bytes(4 * width)
    bitmap = struct.pack("<IiiHHIIiiII", 40, width, 2 * width, 1, 32, 0,
                         len(pixels) + len(mask), 0, 0, 0, 0) + pixels + mask
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", width, width, 0, 0, 1, 32, len(bitmap), 22)
    path = app / "src-tauri/icons/icon.ico"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(header + entry + bitmap)
