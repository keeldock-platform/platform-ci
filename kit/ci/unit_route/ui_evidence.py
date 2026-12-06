"""Run D15 UI evidence owners (Playwright, R631/R632 comparator, R642 coverage) inside the route."""

from contextlib import contextmanager
import hashlib
from pathlib import Path
import socket
import subprocess
import time
import urllib.request

from kit.ci import process_ownership
from kit.ci.unit_results.manifest import canonical
from .bootstrap import owner
from kit.ci.unit_execution.ui_evidence import (
    MAX_COVERAGE_BYTES,
    MAX_FILE_BYTES,
    UI_CHECKS,
    VISUAL_SUFFIXES,
    Archive,
    playwright_attachments,
    playwright_output_dirs,
    safe_file,
    summarize_comparator_diagnostic,
    validate_comparator,
    validate_coverage,
)

PLATFORM = "web-linux"
VITE_PORTS = (*range(5470, 5480), 5531)


def _mapping_candidates(root, check, entry):
    candidates = []
    for raw in check.get("paths", []):
        if raw.endswith("tests/design-contract.json"):
            candidates.append(root / raw)
        elif raw.endswith("/**"):
            candidates.append(root / raw.removesuffix("/**") / "tests/design-contract.json")
    for cmd in entry.get("Commands", []):
        candidates.append(root / cmd.get("cwd", ".") / "tests/design-contract.json")
    return candidates


def find_mapping(root, check, entry):
    """Locate a unit's owned tests/design-contract.json strictly inside root, or None."""
    root = Path(root).resolve()
    found = set()
    for candidate in _mapping_candidates(root, check, entry):
        if not candidate.exists():
            continue
        resolved = safe_file(root, candidate)
        found.add(resolved.relative_to(root).as_posix())
    if len(found) > 1:
        raise ValueError("unit-ui-mapping")
    return next(iter(found)) if found else None


def _pick_port():
    for port in VITE_PORTS:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if probe.connect_ex(("127.0.0.1", port)) != 0:
                return port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _wait_http(url, process, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.process.poll() is not None:
            raise ValueError("unit-ui-server")
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status < 500:
                    return
        except OSError:
            time.sleep(0.1)
    raise ValueError("unit-ui-server")


@contextmanager
def _loopback_server(root, env, node):
    existing = env.get("DESIGN_CONTRACT_BASE_URL_OVERRIDE")
    if existing:
        yield existing
        return
    app = root / "runtime/apps/shell-prototype-web"
    vite = root / "runtime/node_modules/vite/bin/vite.js"
    if not (app.is_dir() and vite.is_file() and not app.is_symlink() and not vite.is_symlink()):
        yield None
        return
    port = _pick_port()
    url = f"http://127.0.0.1:{port}"
    argv = [node, str(vite), "--host", "127.0.0.1", "--port", str(port), "--strictPort"]
    process = process_ownership.start(argv, cwd=app, env=env, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_http(url + "/", process)
        yield url
    finally:
        try:
            process.terminate()
        finally:
            process.close()


@contextmanager
def _temp_env(environment, updates):
    saved = {key: environment.get(key) for key in updates}
    for key, value in updates.items():
        if value is None:
            environment.pop(key, None)
        else:
            environment[key] = value
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                environment.pop(key, None)
            else:
                environment[key] = value


def _sample_frame_ids(root, mapping, limit=3):
    """Return up to `limit` unique frame IDs for bounded diagnostic sampling, or None if small."""
    import json
    try:
        data = json.loads(safe_file(root, mapping).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    frames = data.get("frames") if isinstance(data, dict) else None
    if not isinstance(frames, list) or len(frames) <= limit:
        return None
    ids = []
    for row in frames:
        if isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"] not in ids:
            ids.append(row["id"])
            if len(ids) == limit:
                break
    return ids or None


def _report_json(staging):
    found = sorted(staging.glob("*/report.json"))
    if len(found) != 1:
        raise ValueError("unit-ui-comparator")
    return found[0]


def _coverage_argv(node, tool, staging, env):
    argv = [node, str(tool), "--report", str(staging)]
    if env.get("DESIGN_CONTRACT_CORPUS"):
        argv.extend(["--corpus", env["DESIGN_CONTRACT_CORPUS"]])
    if env.get("DESIGN_CONTRACT_PLANS_REPOSITORY"):
        plans = Path(env["DESIGN_CONTRACT_PLANS_REPOSITORY"])
        plugin_system = plans / "PluginSystem"
        argv.extend(["--plans", str(plugin_system if plugin_system.is_dir() else plans)])
    return argv


class Collector:
    """Runs D15 UI evidence owners inside the unit route and seals all outputs privately."""

    def __init__(self, capture, state, project, node="node", comparator_blocking=False):
        self.capture, self.state, self.project = capture, state, Path(project).resolve()
        self.node = node
        self.comparator_blocking = comparator_blocking
        self.archive = Archive(capture.directory)
        self.coverage_cache = None
        self.comparator_cache = {}

    def _staging(self, slot, kind):
        target = self.capture.test_root / "ui-staging" / slot / kind
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
        return target

    def _collect_playwright(self, item):
        files = []
        for index, raw in enumerate(item.raw_reports):
            files.append(self.archive.store_bytes(
                item.slot, f"playwright/report-{index}.json", raw))
        attachments = playwright_attachments(item.raw_reports, item.root, item.window)
        for index, path in enumerate(attachments):
            files.append(self.archive.collect_file(
                item.slot, f"playwright/attachments/{index:03d}", path))
        for index, directory in enumerate(playwright_output_dirs(item.entry, item.root)):
            files.extend(self.archive.collect_dir(
                item.slot, f"playwright/output-{index}", directory, item.window))
        return files

    def _collect_comparator_dir(self, slot, staging):
        if self.comparator_blocking:
            return self.archive.collect_dir(slot, "comparator", staging)
        root = Path(staging).resolve()
        if not root.is_dir() or root.is_symlink():
            return []
        ordered = sorted(
            (p for p in root.rglob("*") if p.is_file() and not p.is_symlink()),
            key=lambda p: (0 if p.name in ("report.json", "summary.md") else 1, p.as_posix()),
        )
        files = []
        for path in ordered:
            if path.suffix.lower() not in (".png", ".webp", ".json", ".md", ".html"):
                continue
            try:
                resolved = safe_file(root, path)
                rel = resolved.relative_to(root).as_posix()
                files.append(self.archive.store_bytes(
                    slot, f"comparator/{rel}", resolved.read_bytes()))
            except ValueError as error:
                if str(error) == "unit-ui-budget":
                    break
                raise
        return files

    def _run_comparator(self, slot, root, mapping, tool):
        cached = self.comparator_cache.get(mapping)
        if cached is not None:
            summary, cached_dir = cached
            return summary, self._collect_comparator_dir(slot, cached_dir)
        staging = self._staging(slot, "comparator")
        started = time.time()
        files = []
        env = dict(owner.clean_environment(), **self.capture.environment)
        failed = False
        try:
            with _loopback_server(root, env, self.node) as base_url:
                updates = dict(DESIGN_CONTRACT_EVIDENCE_ROOT=str(staging))
                if base_url is not None:
                    updates["DESIGN_CONTRACT_BASE_URL_OVERRIDE"] = base_url
                with _temp_env(self.capture.environment, updates):
                    argv = [self.node, str(tool), "--mapping", mapping]
                    if not self.comparator_blocking:
                        sample = _sample_frame_ids(root, mapping)
                        if sample:
                            argv.extend(["--frames", ",".join(sample)])
                    try:
                        self.capture.run(argv, root, timeout=600)
                    except (AssertionError, ValueError, OSError):
                        if self.comparator_blocking:
                            raise
                        failed = True
            if not failed:
                try:
                    summary = validate_comparator(
                        _report_json(staging), staging, (started, time.time()))
                except ValueError:
                    if self.comparator_blocking:
                        raise
                    failed = True
            if failed:
                found = sorted(staging.glob("*/report.json"))
                window = (started, time.time())
                summary = (summarize_comparator_diagnostic(found[0], staging, window)
                           if len(found) == 1
                           else dict(status="diagnostic-fail", reason="comparator-failed"))
        finally:
            files.extend(self._collect_comparator_dir(slot, staging))
        self.comparator_cache[mapping] = (summary, staging)
        return summary, files

    def _collect_coverage_dir(self, slot, staging, summary=None):
        root = Path(staging).resolve()
        if not root.is_dir() or root.is_symlink():
            return []
        files = []
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                raise ValueError("unit-ui-path")
            if not path.is_file() or path.suffix.lower() not in (".json", ".md", ".html"):
                continue
            if path.stat().st_size <= MAX_FILE_BYTES:
                resolved = safe_file(root, path)
                rel = resolved.relative_to(root).as_posix()
                files.append(self.archive.store_bytes(
                    slot, f"coverage/{rel}", resolved.read_bytes()))
            elif path.name == "coverage.json":
                resolved = safe_file(root, path, max_bytes=MAX_COVERAGE_BYTES)
                raw = resolved.read_bytes()
                digest = hashlib.sha256(raw).hexdigest()
                payload = dict(summary or dict(status="failed"),
                               report_sha256=digest, report_bytes=len(raw))
                files.append(self.archive.store_bytes(
                    slot, "coverage/coverage-summary.json", canonical(payload)))
        return files

    def _run_coverage(self, slot, root, tool):
        if self.coverage_cache is not None:
            summary, cached_dir = self.coverage_cache
            files = self._collect_coverage_dir(slot, cached_dir, summary)
            return summary, files
        staging = self._staging(slot, "coverage")
        started = time.time()
        summary = None
        files = []
        try:
            argv = _coverage_argv(self.node, tool, staging, self.capture.environment)
            self.capture.run(argv, root, timeout=300)
            summary = validate_coverage(staging / "coverage.json", staging, (started, time.time()))
        finally:
            files.extend(self._collect_coverage_dir(slot, staging, summary))
        self.coverage_cache = (summary, staging)
        return summary, files

    def _has_visual_file(self, files):
        return any(Path(record["path"]).suffix.lower() in VISUAL_SUFFIXES for record in files)

    def __call__(self, item):
        if item.entry["Platform"] != PLATFORM or item.entry["Check"] not in UI_CHECKS:
            return
        files = self._collect_playwright(item)
        tests = sum(sum(value.values()) for value in item.counts)
        mapping = find_mapping(item.root, item.check, item.entry)
        compare_tool = item.root / "tools/design-contract/compare"
        coverage_tool = item.root / "tools/design-contract/coverage"
        scope_file = item.root / "design-contract/scope.json"

        comparator = dict(status="not-applicable")
        visual_ok = item.entry["Check"] != "visual" or self._has_visual_file(files)
        if mapping is not None and compare_tool.is_file() and not compare_tool.is_symlink():
            comparator, extra = self._run_comparator(item.slot, item.root, mapping, compare_tool)
            files.extend(extra)
            visual_ok = True
        if not visual_ok:
            raise ValueError("unit-ui-visual")

        coverage = dict(status="not-applicable")
        coverage_ok = True
        if ((mapping is not None or item.entry["Check"] == "visual")
                and coverage_tool.is_file() and not coverage_tool.is_symlink()
                and scope_file.is_file() and not scope_file.is_symlink()):
            coverage, extra = self._run_coverage(item.slot, item.root, coverage_tool)
            files.extend(extra)

        self.archive.write_manifest(item.slot, dict(
            schema_version=1,
            slot=item.slot,
            unit=item.entry["Unit"],
            check=item.entry["Check"],
            platform=item.entry["Platform"],
            variant=item.entry.get("Variant", ""),
            tests=tests,
            proofs=dict(interactions=tests >= 1, visual=visual_ok, coverage=coverage_ok),
            comparator=comparator,
            coverage=coverage,
            files=files,
        ))
