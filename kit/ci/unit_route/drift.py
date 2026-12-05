"""Descriptor graph-drift check run once before the execution matrix.

Compares canonical descriptor edges (ci/units.json and code-adjacent ci-unit.json)
against the real local Cargo workspace graph (cargo metadata --no-deps) and local
npm/tsconfig/TS import graph, mirroring ci-kit internal/planner audit semantics.
"""

from functools import lru_cache
import json
from pathlib import Path
import re

from .drift_imports import SourceEdge, collect_import_edges, walk_files


class GraphDriftError(ValueError):
    """Raised when descriptor edges drift from the real Cargo/import graph."""


@lru_cache(maxsize=4096)
def _compile_glob(pattern):
    parts, index, length = [], 0, len(pattern)
    while index < length:
        if pattern.startswith("**/", index):
            parts.append("(?:.*/)?")
            index += 3
        elif pattern.startswith("**", index):
            parts.append(".*")
            index += 2
        elif pattern[index] == "*":
            parts.append("[^/]*")
            index += 1
        elif pattern[index] == "?":
            parts.append("[^/]")
            index += 1
        else:
            parts.append(re.escape(pattern[index]))
            index += 1
    return re.compile("^" + "".join(parts) + "$")


def match_any(rel, patterns):
    """Return True if POSIX relative path matches any doublestar glob pattern."""
    for pattern in patterns:
        if pattern.endswith("/**"):
            prefix = pattern[:-3]
            if rel == prefix or rel.startswith(prefix + "/"):
                return True
        elif rel == pattern or _compile_glob(pattern).match(rel) is not None:
            return True
    return False


class OwnerIndex:
    """Canonical path-to-unit owner matching ci-kit metadataOwner."""

    def __init__(self, units):
        self.units = units
        self.roots = {u["root"]: u["id"] for u in units if u.get("root", ".") != "."}
        self._own_patterns = {u["id"]: _unit_own_patterns(u) for u in units}
        self._shared = [u for u in units if u.get("root", ".") == "."]

    def resolve(self, rel):
        best_root, found = "", ""
        for unit in self.units:
            root = unit.get("root", ".")
            if len(root) > len(best_root) and match_any(rel, self._own_patterns[unit["id"]]):
                best_root, found = root, unit["id"]
        if found:
            return found
        for root, uid in self.roots.items():
            if len(root) > len(best_root) and (rel == root or rel.startswith(root + "/")):
                best_root, found = root, uid
        return found or self._shared_owner(rel)

    def _shared_owner(self, rel):
        found = ""
        for unit in self._shared:
            pats = list(unit.get("paths", [])) + list(unit.get("test_paths", []))
            pats.extend(unit.get("inputs", []))
            if not match_any(rel, pats):
                continue
            if found:
                return ""
            found = unit["id"]
        return found


def _unit_own_patterns(unit):
    patterns = list(unit.get("paths", [])) + list(unit.get("test_paths", []))
    for check in unit.get("checks", {}).values():
        patterns.extend(check.get("paths", []))
        patterns.extend(check.get("test_paths", []))
    return patterns


def _cargo_metadata(capture, manifest):
    argv = ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked", "--offline",
            "--manifest-path", str(manifest)]
    cwd = capture.test_root if capture.test_root.is_dir() else manifest.parent
    raw = capture.run(argv, cwd, timeout=120)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or not data.get("workspace_root") or "packages" not in data:
        raise ValueError("invalid-cargo-metadata")
    return data


def _extract_workspace_edges(root, data, owners, seen_manifests):
    edges, findings = [], []
    for pkg in data["packages"]:
        manifest = Path(pkg["manifest_path"]).resolve()
        if not manifest.is_relative_to(root):
            continue
        seen_manifests.add(str(manifest))
        src_rel = manifest.relative_to(root).as_posix()
        frm = owners.resolve(src_rel)
        if not frm:
            findings.append(dict(kind="unowned-cargo-package", source=src_rel))
            continue
        for dep in pkg.get("dependencies", []):
            dep_path = dep.get("path")
            if not dep_path:
                continue
            target = (Path(dep_path).resolve() / "Cargo.toml")
            if not target.is_file() or not target.is_relative_to(root):
                continue
            inp_rel = target.relative_to(root).as_posix()
            to = owners.resolve(inp_rel)
            if not to:
                findings.append(dict(kind="unowned-cargo-target", unit=frm, source=src_rel,
                                     input=inp_rel))
            elif to != frm:
                edges.append(SourceEdge(frm, to, src_rel, inp_rel, "cargo-local"))
    return edges, findings


def collect_cargo_edges(capture, root, owners, files):
    """Collect local Cargo workspace dependency edges using cargo metadata --no-deps."""
    edges, findings = [], []
    seen_workspaces, seen_manifests = set(), set()
    for path in files:
        if path.name != "Cargo.toml":
            continue
        resolved = str(path.resolve())
        if resolved in seen_manifests:
            continue
        try:
            data = _cargo_metadata(capture, path)
        except Exception:
            rel = path.relative_to(root).as_posix()
            findings.append(dict(kind="cargo-metadata-unavailable", source=rel))
            continue
        workspace = data["workspace_root"]
        if workspace in seen_workspaces:
            continue
        seen_workspaces.add(workspace)
        ws_edges, ws_findings = _extract_workspace_edges(root, data, owners, seen_manifests)
        edges.extend(ws_edges)
        findings.extend(ws_findings)
    return edges, findings


def _check_declarations(units, by_id):
    findings = []
    for unit in units:
        uid = unit["id"]
        for target in list(unit.get("depends_on", [])) + list(unit.get("optional_contracts", [])):
            if target not in by_id:
                findings.append(dict(kind="unresolved-id", unit=uid, target=target))
        for cname, check in unit.get("checks", {}).items():
            for target in check.get("depends_on", []):
                if target not in by_id:
                    findings.append(dict(kind="unresolved-id", unit=uid, check=cname,
                                         target=target))
    return findings


def _check_cycles(units, by_id):
    graph = {}
    for unit in units:
        deps = set(unit.get("depends_on", [])) | set(unit.get("optional_contracts", []))
        for check in unit.get("checks", {}).values():
            deps.update(check.get("depends_on", []))
        graph[unit["id"]] = sorted(d for d in deps if d in by_id)
    state, findings = {uid: 0 for uid in graph}, []
    for start in sorted(graph):
        if state[start] != 0:
            continue
        _dfs_cycles(start, graph, state, [], findings)
    return findings


def _dfs_cycles(node, graph, state, stack, findings):
    state[node] = 1
    stack.append(node)
    for nxt in graph[node]:
        if state[nxt] == 1:
            cycle = stack[stack.index(nxt):] + [nxt]
            findings.append(dict(kind="cycle", unit=node, target=nxt, path=cycle))
        elif state[nxt] == 0:
            _dfs_cycles(nxt, graph, state, stack, findings)
    stack.pop()
    state[node] = 2


def _check_edge_coverage(edges, by_id):
    findings, seen = [], set()
    for edge in edges:
        unit = by_id.get(edge.from_unit)
        if unit is None:
            continue
        declared = set(unit.get("depends_on", [])) | set(unit.get("optional_contracts", []))
        covered = edge.to_unit in declared
        unit_inputs = unit.get("inputs", [])
        for cname, check in unit.get("checks", {}).items():
            own = list(check.get("paths", [])) + list(check.get("test_paths", []))
            if not match_any(edge.source, own):
                continue
            inp_pats = list(check.get("inputs", [])) + own + list(unit_inputs)
            if covered or edge.to_unit in check.get("depends_on", []) or match_any(
                    edge.input_path, inp_pats):
                continue
            key = (edge.from_unit, cname, edge.to_unit, edge.source, edge.input_path, edge.kind)
            if key not in seen:
                seen.add(key)
                findings.append(dict(kind="missing-edge", unit=edge.from_unit, check=cname,
                                     target=edge.to_unit, source=edge.source,
                                     input=edge.input_path, reason=edge.kind))
    return findings


def audit(capture, project, catalogue):
    """Return private graph-drift report comparing catalogue descriptors to real source graphs."""
    root = Path(project).resolve()
    by_id = {unit["id"]: unit for unit in catalogue}
    owners = OwnerIndex(catalogue)
    files = list(walk_files(root))
    cargo_edges, cargo_findings = collect_cargo_edges(capture, root, owners, files)
    import_edges = collect_import_edges(root, owners, files)
    all_edges = cargo_edges + import_edges
    findings = (
        _check_declarations(catalogue, by_id)
        + _check_cycles(catalogue, by_id)
        + cargo_findings
        + _check_edge_coverage(all_edges, by_id)
    )
    return dict(
        units=len(catalogue),
        observed_edges=len(all_edges),
        cargo_edges=len(cargo_edges),
        import_edges=len(import_edges),
        findings=findings,
    )


def verify(capture, project, snapshot):
    """Run descriptor graph-drift check once before matrix release; seal report privately."""
    catalogue = snapshot.get("catalogue")
    if not isinstance(catalogue, list) or not catalogue:
        raise GraphDriftError("unit-graph-drift-catalogue")
    report = audit(capture, project, catalogue)
    target = capture.directory / "graph-drift.json"
    target.write_bytes(json.dumps(report, sort_keys=True, indent=2).encode("utf-8"))
    target.chmod(0o600)
    if report["findings"]:
        raise GraphDriftError("unit-graph-drift")
    return report
