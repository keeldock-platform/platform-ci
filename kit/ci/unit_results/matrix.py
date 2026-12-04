"""Bounded opaque scheduling; private entry resolution never appears in matrix JSON."""

import re

from .manifest import canonical, validate

MAX_ROWS = 256
MAX_OUTPUT_BYTES = 60000


def _batches(manifest, batch_size):
    if type(batch_size) is not int or not 1 <= batch_size <= 256:
        raise ValueError("unit-matrix-batch")
    data = manifest.data()
    validate(manifest, data["identity"])
    platforms = {}
    for index, entry in enumerate(data["plan"]["Selected"]):
        key = (entry["Platform"], entry.get("Venue", ""), entry.get("Execution", ""))
        platforms.setdefault(key, []).append(f"s{index:05d}")
    batches = []
    packing = data["plan"].get("Packing")
    if packing is not None and packing != {"version": 2, "budget": "existing-source-job-deadline"}:
        raise ValueError("unit-matrix-packing")
    for (platform, venue, execution), slots in sorted(platforms.items()):
        for offset in range(0, len(slots), batch_size):
            batches.append((platform, venue, execution, slots[offset:offset + batch_size]))
    return batches


def matrix(manifest, batch_size=1, max_rows=MAX_ROWS):
    """Bound the whole job expansion; reserve other workflow jobs through max_rows."""
    if type(max_rows) is not int or not 1 <= max_rows <= MAX_ROWS:
        raise ValueError("unit-matrix-limit")
    rows = [dict(slot=f"b{i:05d}", platform=platform, batch_size=batch_size,
                 **({"venue": venue} if venue else {}),
                 **({"execution": execution} if execution else {}))
            for i, (platform, venue, execution, _) in enumerate(_batches(manifest, batch_size))]
    if len(rows) > max_rows:
        raise ValueError("unit-matrix-limit")
    value = {"include": rows}
    if len(canonical(value)) > MAX_OUTPUT_BYTES:
        raise ValueError("unit-matrix-size")
    return value


def resolve(manifest, slot, expected_sha256, batch_size=1):
    """Independently recompute a public batch slot in the acquired private manifest."""
    if type(slot) is not str or re.fullmatch(r"b[0-9]{5}", slot) is None:
        raise ValueError("unit-matrix-slot")
    if type(expected_sha256) is not str or manifest.sha256 != expected_sha256:
        raise ValueError("unit-manifest-binding")
    batches = _batches(manifest, batch_size)
    index = int(slot[1:])
    if index >= len(batches):
        raise ValueError("unit-matrix-slot")
    entries = manifest.data()["plan"]["Selected"]
    return [(work_slot, entries[int(work_slot[1:])]) for work_slot in batches[index][3]]


def resolve_row(manifest, row, expected_sha256):
    """Resolve the exact L3 dispatch row; no executor-local partition default is allowed."""
    if (type(row) is not dict or not {"slot", "platform", "batch_size"} <= set(row)
            or set(row) - {"slot", "platform", "batch_size", "venue", "execution"}):
        raise ValueError("unit-matrix-row")
    entries = resolve(manifest, row["slot"], expected_sha256, row["batch_size"])
    if any(entry["Platform"] != row["platform"] for _, entry in entries):
        raise ValueError("unit-matrix-row")
    if any(entry.get("Venue") != row.get("venue") for _, entry in entries):
        raise ValueError("unit-matrix-row")
    if any(entry.get("Execution") != row.get("execution") for _, entry in entries):
        raise ValueError("unit-matrix-row")
    return entries
