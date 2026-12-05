"""Run D15 UI evidence owners (Playwright, R631/R632 comparator, R642 coverage) inside the route."""

from contextlib import contextmanager
from pathlib import Path
import socket
import subprocess
import time
import urllib.request

from kit.ci import process_ownership
from .bootstrap import owner
from kit.ci.unit_execution.ui_evidence import (
    UI_CHECKS,
    VISUAL_SUFFIXES,
    Archive,
    playwright_attachments,
    playwright_output_dirs,
    safe_file,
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
        argv.extend(["--plans", env["DESIGN_CONTRACT_PLANS_REPOSITORY"]])
    return argv


class Collector:
    """Runs D15 UI evidence owners inside the unit route and seals all outputs privately."""

    def __init__(self, capture, state, project, node="node"):
        self.capture, self.state, self.project = capture, state, Path(project).resolve()
        self.node = node
        self.archive = Archive(capture.directory)
        self.coverage_cache = None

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

    def _run_comparator(self, slot, root, mapping, tool):
        staging = self._staging(slot, "comparator")
        started = time.time()
        files = []
        env = dict(owner.clean_environment(), **self.capture.environment)
        try:
            with _loopback_server(root, env, self.node) as base_url:
                updates = dict(DESIGN_CONTRACT_EVIDENCE_ROOT=str(staging))
                if base_url is not None:
                    updates["DESIGN_CONTRACT_BASE_URL_OVERRIDE"] = base_url
                with _temp_env(self.capture.environment, updates):
                    self.capture.run([self.node, str(tool), "--mapping", mapping],
                                     root, timeout=600)
            summary = validate_comparator(_report_json(staging), staging, (started, time.time()))
        finally:
            files.extend(self.archive.collect_dir(slot, "comparator", staging))
        return summary, files

    def _run_coverage(self, slot, root, tool):
        if self.coverage_cache is not None:
            summary, cached_dir = self.coverage_cache
            files = self.archive.collect_dir(slot, "coverage", cached_dir)
            return summary, files
        staging = self._staging(slot, "coverage")
        started = time.time()
        files = []
        try:
            argv = _coverage_argv(self.node, tool, staging, self.capture.environment)
            self.capture.run(argv, root, timeout=300)
            summary = validate_coverage(staging / "coverage.json", staging, (started, time.time()))
        finally:
            files.extend(self.archive.collect_dir(slot, "coverage", staging))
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
