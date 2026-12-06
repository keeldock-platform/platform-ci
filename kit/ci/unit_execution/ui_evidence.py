"""Pure D15 UI evidence validation and bounded private archival for web unit slots."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from kit.ci.unit_results.manifest import canonical


@dataclass(frozen=True, repr=False)
class EvidenceInput:
    """Private per-slot UI check inputs handed from declared execution to the route collector."""

    slot: str
    entry: dict
    check: dict
    root: Path
    raw_reports: list
    window: tuple
    counts: list

UI_CHECKS = frozenset(("e2e", "visual"))
ALLOWED_SUFFIXES = frozenset((".png", ".webp", ".json", ".md", ".html"))
VISUAL_SUFFIXES = frozenset((".png", ".webp"))
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_COVERAGE_BYTES = 32 * 1024 * 1024
MAX_SLOT_BYTES = 32 * 1024 * 1024
MAX_SLOT_FILES = 256
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_TOTAL_FILES = 1024
SEGMENT = re.compile(r"[A-Za-z0-9._-]+")


def _strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("unit-ui-json")
            result[key] = value
        return result

    def bad_constant(_):
        raise ValueError("unit-ui-json")

    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_constant=bad_constant)
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("unit-ui-json") from None
    if type(data) is not dict:
        raise ValueError("unit-ui-json")
    return data


def _safe_segment(value):
    if type(value) is not str or value in (".", "..") or SEGMENT.fullmatch(value) is None:
        raise ValueError("unit-ui-path")
    return value


def _no_symlinks(root, target):
    rel = target.relative_to(root)
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("unit-ui-path")


def safe_file(root, candidate, window=None, max_bytes=MAX_FILE_BYTES):
    """Verify candidate is a regular, non-symlink file inside root within size/time bounds."""
    root = Path(root).resolve()
    path = Path(candidate)
    if not path.is_absolute():
        path = root / path
    try:
        resolved = path.resolve()
    except OSError:
        raise ValueError("unit-ui-path") from None
    if not resolved.is_relative_to(root):
        raise ValueError("unit-ui-path")
    _no_symlinks(root, path)
    if resolved.is_symlink() or not resolved.is_file():
        raise ValueError("unit-ui-path")
    info = resolved.stat()
    if info.st_size <= 0 or info.st_size > max_bytes:
        raise ValueError("unit-ui-size")
    if window is not None and info.st_mtime < window[0] - 1:
        raise ValueError("unit-ui-stale")
    return resolved


def _spec_attachments(spec):
    found = []
    for test in spec.get("tests", []):
        for result in test.get("results", []):
            found.extend(item["path"] for item in result.get("attachments", [])
                         if type(item) is dict and isinstance(item.get("path"), str))
    return found


def _attachment_paths(report):
    paths = []
    pending = [(suite, 0) for suite in report.get("suites", [])]
    seen = 0
    while pending:
        suite, depth = pending.pop()
        seen += 1
        if depth > 32 or seen > 10000 or type(suite) is not dict:
            raise ValueError("unit-ui-json")
        pending.extend((child, depth + 1) for child in suite.get("suites", []))
        for spec in suite.get("specs", []):
            paths.extend(_spec_attachments(spec))
    return paths


def playwright_attachments(raw_reports, root, window):
    """Extract fresh attachment files (e.g., toHaveScreenshot diffs) from Playwright JSON."""
    root = Path(root).resolve()
    found, seen = [], set()
    for raw in raw_reports:
        report = _strict_json(raw)
        for item in _attachment_paths(report):
            resolved = safe_file(root, item, window)
            if resolved.suffix.lower() in ALLOWED_SUFFIXES and resolved not in seen:
                seen.add(resolved)
                found.append(resolved)
    return found


def _output_args(argv):
    values = []
    for index, arg in enumerate(argv):
        if arg.startswith("--output="):
            values.append(arg.removeprefix("--output="))
        elif arg == "--output" and index + 1 < len(argv):
            values.append(argv[index + 1])
    return [value for value in values if value]


def playwright_output_dirs(entry, root):
    """Find declared --output artifact directories under root, refusing escapes or symlinks."""
    root = Path(root).resolve()
    found, seen = [], set()
    for cmd in entry.get("Commands", []):
        cwd = (root / cmd.get("cwd", ".")).resolve()
        if not cwd.is_relative_to(root):
            raise ValueError("unit-ui-path")
        for raw in _output_args(cmd.get("argv", [])):
            target = cwd / raw
            resolved = target.resolve()
            if not resolved.is_relative_to(root):
                raise ValueError("unit-ui-path")
            if not target.exists():
                continue
            _no_symlinks(root, target)
            if resolved.is_dir() and resolved not in seen:
                seen.add(resolved)
                found.append(resolved)
    return found


def validate_comparator(report_path, root, window):
    """Validate tools/design-contract/compare report.json; fail closed on any failed/notRun."""
    resolved = safe_file(root, report_path, window)
    data = _strict_json(resolved.read_bytes())
    frames = data.get("frames")
    not_run = data.get("notRun")
    if (data.get("schemaVersion") != 1 or data.get("pass") is not True
            or data.get("failedFrames") != 0 or type(not_run) is not list or len(not_run) != 0
            or type(frames) is not list or len(frames) < 1):
        raise ValueError("unit-ui-comparator")
    if any(type(frame) is not dict or frame.get("pass") is not True for frame in frames):
        raise ValueError("unit-ui-comparator")
    return dict(status="passed", frames=len(frames), failed=0, not_run=0)


def summarize_comparator_diagnostic(report_path, root, window):
    """Best-effort diagnostic summary for a non-blocking comparator failure."""
    try:
        resolved = safe_file(root, report_path, window)
        data = _strict_json(resolved.read_bytes())
        frames = data.get("frames")
        not_run = data.get("notRun")
        failed = data.get("failedFrames")
        if (data.get("schemaVersion") == 1 and type(frames) is list
                and type(not_run) is list and type(failed) is int and failed >= 0):
            return dict(status="diagnostic-fail", frames=len(frames),
                        failed=failed, not_run=len(not_run))
    except (ValueError, OSError):
        pass
    return dict(status="diagnostic-fail", reason="comparator-failed")


def validate_coverage(report_path, root, window):
    """Validate tools/design-contract/coverage coverage.json; fail closed on unmapped/errors."""
    resolved = safe_file(root, report_path, window, max_bytes=MAX_COVERAGE_BYTES)
    data = _strict_json(resolved.read_bytes())
    rows, errors = data.get("rows"), data.get("errors")
    if (data.get("schemaVersion") != 1 or type(errors) is not list or len(errors) != 0
            or type(rows) is not list or len(rows) < 1):
        raise ValueError("unit-ui-coverage")
    mapped = waived = unmapped = out_of_scope = 0
    for row in rows:
        if type(row) is not dict or type(row.get("inScope")) is not bool:
            raise ValueError("unit-ui-coverage")
        if not row["inScope"]:
            out_of_scope += 1
        elif row.get("status") == "MAPPED":
            mapped += 1
        elif row.get("status") == "WAIVED":
            waived += 1
        else:
            unmapped += 1
    if unmapped > 0:
        raise ValueError("unit-ui-coverage")
    return dict(status="passed", mapped=mapped, waived=waived,
                unmapped=0, out_of_scope=out_of_scope)


class Archive:
    """Bounded owner-private archiver under capture.directory/ui-evidence/<slot>/."""

    def __init__(self, capture_dir):
        self.base = Path(capture_dir) / "ui-evidence"
        self.total_bytes = 0
        self.total_files = 0
        self.slot_usage = {}

    def _check_budget(self, slot, size):
        if size <= 0 or size > MAX_FILE_BYTES:
            raise ValueError("unit-ui-size")
        used_bytes, used_files = self.slot_usage.get(slot, (0, 0))
        if (used_bytes + size > MAX_SLOT_BYTES or used_files + 1 > MAX_SLOT_FILES
                or self.total_bytes + size > MAX_TOTAL_BYTES
                or self.total_files + 1 > MAX_TOTAL_FILES):
            raise ValueError("unit-ui-budget")
        self.slot_usage[slot] = (used_bytes + size, used_files + 1)
        self.total_bytes += size
        self.total_files += 1

    def store_bytes(self, slot, rel_path, data):
        _safe_segment(slot)
        parts = PurePosixPath(rel_path).parts
        if not parts or any(_safe_segment(part) != part for part in parts):
            raise ValueError("unit-ui-path")
        self._check_budget(slot, len(data))
        target = self.base / slot / Path(*parts)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        return dict(path=str(PurePosixPath("ui-evidence", slot, *parts)),
                    sha256=digest, size=len(data))

    def collect_file(self, slot, prefix, resolved):
        name = re.sub(r"[^A-Za-z0-9._-]", "_", resolved.name)
        rel = str(PurePosixPath(prefix, name))
        return self.store_bytes(slot, rel, resolved.read_bytes())

    def collect_dir(self, slot, prefix, directory, window=None):
        root = Path(directory).resolve()
        if not root.is_dir() or root.is_symlink():
            return []
        records = []
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                raise ValueError("unit-ui-path")
            if not path.is_file() or path.suffix.lower() not in ALLOWED_SUFFIXES:
                continue
            resolved = safe_file(root, path, window)
            rel_parts = [re.sub(r"[^A-Za-z0-9._-]", "_", part)
                         for part in resolved.relative_to(root).parts]
            rel = str(PurePosixPath(prefix, *rel_parts))
            records.append(self.store_bytes(slot, rel, resolved.read_bytes()))
        return records

    def write_manifest(self, slot, payload):
        raw = canonical(payload)
        return self.store_bytes(slot, "manifest.json", raw)
