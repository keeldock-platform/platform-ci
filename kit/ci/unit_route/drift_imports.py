"""Extract local npm, tsconfig, and static TS/JS import edges for descriptor drift checks.

Mirrors the local package/export/import projection semantics in ci-kit internal/planner
(nx.go and imports.go) without evaluating source code.
"""

from dataclasses import dataclass
import json
from pathlib import Path
import re

SKIP_DIRS = frozenset((".git", "node_modules", "target", ".nx", "dist", "build"))
SOURCE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
MAX_BYTES = 1 << 20
IMPORT_RE = re.compile(
    r"""(?:import|export)\s+(?:[^'"\n;]*?\s+from\s+)?['"]([^'"\n]+)['"]"""
)
LINE_COMMENT_RE = re.compile(r"//[^\n]*")
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
DEP_FIELDS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")


@dataclass(frozen=True)
class SourceEdge:
    """Observed real dependency edge between two unit owners with private provenance."""

    from_unit: str
    to_unit: str
    source: str
    input_path: str
    kind: str


def walk_files(root):
    """Yield regular, non-symlink files under root, skipping generated/VCS directories."""
    stack = [root]
    while stack:
        current = stack.pop()
        for entry in sorted(current.iterdir(), reverse=True):
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if entry.name not in SKIP_DIRS:
                    stack.append(entry)
            elif entry.is_file():
                yield entry


def read_bounded_text(path):
    """Read UTF-8 text bounded to MAX_BYTES; return None if oversized."""
    if path.stat().st_size > MAX_BYTES:
        return None
    return path.read_text(encoding="utf-8", errors="ignore")


def _load_json_dict(path):
    raw = read_bounded_text(path)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _safe_entry(entry):
    if not isinstance(entry, str) or any(ch in entry for ch in "\\:*?#\x00"):
        return False
    return all(part not in ("", ".", "..") for part in entry.split("/"))


def _export_target(exports, key):
    target = None
    if isinstance(exports, str):
        target = exports if key == "." else None
    elif isinstance(exports, dict):
        raw = exports.get(key)
        if isinstance(raw, str):
            target = raw
        elif isinstance(raw, dict):
            target = next(
                (raw[k] for k in ("import", "default", "types") if isinstance(raw.get(k), str)),
                None,
            )
    if target and target.startswith("./") and _safe_entry(target[2:]):
        return target[2:]
    return None


def _resolve_file(root, candidate):
    if not candidate.is_relative_to(root):
        return None
    probes = [candidate]
    if candidate.suffix in (".js", ".jsx", ".mjs", ".cjs"):
        stem = candidate.with_suffix("")
        probes.extend(stem.with_suffix(ext) for ext in (".ts", ".tsx", ".mts", ".cts"))
    probes.extend(Path(str(candidate) + ext) for ext in SOURCE_EXTS)
    probes.extend(candidate / ("index" + ext) for ext in SOURCE_EXTS)
    for path in probes:
        if path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root):
            return path.relative_to(root).as_posix()
    return None


def _resolve_package_entry(root, pkg, subpath):
    pkg_dir = root / pkg["dir"]
    exports = pkg["data"].get("exports")
    if exports is not None:
        target = _export_target(exports, subpath)
        return _resolve_file(root, (pkg_dir / target).resolve()) if target else None
    if subpath != ".":
        return _resolve_file(root, (pkg_dir / subpath[2:]).resolve())
    for field in ("module", "main", "types"):
        raw = pkg["data"].get(field)
        if not isinstance(raw, str) or not raw:
            continue
        cleaned = raw[2:] if raw.startswith("./") else raw
        found = _resolve_file(root, (pkg_dir / cleaned).resolve()) if _safe_entry(cleaned) else None
        if found:
            return found
    for fallback in ("src/index", "index"):
        found = _resolve_file(root, (pkg_dir / fallback).resolve())
        if found:
            return found
    return pkg["manifest"]


def _split_specifier(spec):
    parts = spec.split("/")
    count = 2 if spec.startswith("@") else 1
    if len(parts) < count:
        return None, None
    name = "/".join(parts[:count])
    subpath = "." if len(parts) == count else "./" + "/".join(parts[count:])
    return name, subpath


def _package_edges(manifests, packages):
    edges = []
    for uid, rel, data in manifests:
        for field in DEP_FIELDS:
            section = data.get(field)
            if not isinstance(section, dict):
                continue
            for dep in section:
                target = packages.get(dep)
                if target and target["unit"] != uid:
                    edges.append(SourceEdge(uid, target["unit"], rel, target["manifest"],
                                            "npm-dependency"))
    return edges


def _collect_packages(root, files, owners):
    packages, manifests = {}, []
    for path in files:
        if path.name != "package.json":
            continue
        data = _load_json_dict(path)
        rel = path.relative_to(root).as_posix()
        uid = owners.resolve(rel) if data is not None else ""
        if not uid:
            continue
        manifests.append((uid, rel, data))
        name = data.get("name")
        if isinstance(name, str) and name:
            pkg_dir = path.parent.relative_to(root).as_posix()
            packages[name] = dict(unit=uid, dir=pkg_dir, manifest=rel, data=data)
    return packages, _package_edges(manifests, packages)


def _tsconfig_edges_for(root, path, owners):
    data = _load_json_dict(path)
    refs = data.get("references") if data is not None else None
    src_rel = path.relative_to(root).as_posix()
    frm = owners.resolve(src_rel) if isinstance(refs, list) else ""
    if not frm:
        return []
    edges = []
    for ref in refs:
        if not isinstance(ref, dict) or not isinstance(ref.get("path"), str):
            continue
        target = (path.parent / ref["path"]).resolve()
        if not target.is_relative_to(root):
            continue
        inp_rel = target.relative_to(root).as_posix()
        to = owners.resolve(inp_rel)
        if to and to != frm:
            edges.append(SourceEdge(frm, to, src_rel, inp_rel, "tsconfig-reference"))
    return edges


def _collect_tsconfig_edges(root, files, owners):
    edges = []
    for path in files:
        if path.name.startswith("tsconfig") and path.name.endswith(".json"):
            edges.extend(_tsconfig_edges_for(root, path, owners))
    return edges


def _import_edge(root, path, spec, packages, owners):
    src_rel = path.relative_to(root).as_posix()
    frm = owners.resolve(src_rel)
    if spec.startswith("."):
        inp_rel = _resolve_file(root, (path.parent / spec).resolve())
        to = owners.resolve(inp_rel) if inp_rel else ""
        return SourceEdge(frm, to, src_rel, inp_rel, "ts-relative") if to and to != frm else None
    if spec.startswith("node:"):
        return None
    pkg_name, subpath = _split_specifier(spec)
    pkg = packages.get(pkg_name) if pkg_name else None
    inp_rel = _resolve_package_entry(root, pkg, subpath) if pkg else None
    if not inp_rel:
        return None
    to = owners.resolve(inp_rel) or pkg["unit"]
    return SourceEdge(frm, to, src_rel, inp_rel, "ts-package") if to and to != frm else None


def _scan_source_file(root, path, packages, owners):
    if not owners.resolve(path.relative_to(root).as_posix()):
        return []
    raw = read_bounded_text(path)
    if raw is None:
        return []
    text = BLOCK_COMMENT_RE.sub("", LINE_COMMENT_RE.sub("", raw))
    edges = []
    for match in IMPORT_RE.finditer(text):
        edge = _import_edge(root, path, match.group(1), packages, owners)
        if edge is not None:
            edges.append(edge)
    return edges


def collect_import_edges(root, owners, files=None):
    """Collect local npm, tsconfig, and static TS/JS import edges under root."""
    scanned = list(walk_files(root)) if files is None else files
    packages, edges = _collect_packages(root, scanned, owners)
    edges.extend(_collect_tsconfig_edges(root, scanned, owners))
    for path in scanned:
        if path.suffix in SOURCE_EXTS:
            edges.extend(_scan_source_file(root, path, packages, owners))
    return edges
