"""List every test program the source declares, give each an anonymous id, and split them."""
import json
import os
from pathlib import Path
import re
import tomllib

import public

SKIPPED = {".git", "target", "node_modules", "vendor"}
DEFAULTS = {"variant": "gpui-fast", "features": ["jq"], "test_minutes": 10}
LIBRARY_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"}
ORDER = {"lib": 0, "bin": 1, "test": 2, "example": 3, "doc": 4, "step": 5}
BATCH = 10
MAX_BATCHES = 32


def settings(root):
    """The optional settings file lives in the private source, never in the CI repository."""
    path = Path(root) / "ci-app.json"
    data = dict(DEFAULTS)
    if path.is_file():
        data.update(json.loads(path.read_text(encoding="utf-8")))
    return data


def workspaces(root):
    chosen = settings(root).get("workspaces")
    if chosen:
        return sorted(chosen)
    if (Path(root) / "ui/Cargo.toml").is_file():
        return [".", "ui"]
    found = []
    for current, folders, files in os.walk(root):
        folders[:] = [f for f in folders if f not in SKIPPED]
        if "Cargo.toml" in files:
            text = (Path(current) / "Cargo.toml").read_text(encoding="utf-8")
            if re.search(r"^\[workspace\]", text, re.M):
                found.append(Path(current).relative_to(root).as_posix())
    return sorted(found)


def _without_harness(manifest_path):
    data = tomllib.loads(Path(manifest_path).read_text(encoding="utf-8"))
    entries = [("lib", data.get("lib") or {})]
    for kind in ("bin", "test", "example"):
        entries += [(kind, item) for item in data.get(kind, [])]
    found = set()
    for kind, item in entries:
        if item.get("harness") is False:
            found.add((kind, "" if kind == "lib" else item.get("name") or Path(item.get("path", "")).stem))
    return found


def _features(package, target, chosen):
    declared = package.get("features", {})
    names = [f for f in [chosen.get("variant")] + list(chosen.get("features", [])) if f in declared]
    names += target.get("required-features", [])
    args = ["--no-default-features"] if chosen.get("variant") in declared else []
    if names:
        args += ["--features", ",".join(sorted(set(names)))]
    return args


def programs(metadata, alias, folder, chosen, system):
    members = set(metadata["workspace_members"])
    found = []
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        plain = _without_harness(package["manifest_path"])
        for target in package["targets"]:
            kinds = set(target["kind"])
            kind = "lib" if kinds & LIBRARY_KINDS else next((k for k in ("bin", "test", "example") if k in kinds), None)
            if kind is None:
                continue
            wanted = []
            if target.get("test"):
                wanted.append(kind)
            if kind == "lib" and target.get("doctest") and kinds & {"lib", "rlib", "proc-macro"}:
                wanted.append("doc")
            for made in wanted:
                runner = "doc" if made == "doc" else "nextest"
                if (kind, "" if kind == "lib" else target["name"]) in plain and made != "doc":
                    runner = "cargo"
                program = dict(alias=alias, folder=folder, package=package["name"], kind=made,
                               target=target["name"], features=_features(package, target, chosen),
                               runner=runner, excluded="")
                for rule in chosen.get("exclude", []):
                    if (rule.get("package") == program["package"] and rule.get("target") == program["target"]
                            and system in rule.get("systems", [system])):
                        if not str(rule.get("reason", "")).strip():
                            public.refuse(12, "exclusion has no reason", "supply an exclusion reason")
                        program["excluded"] = rule["reason"]
                found.append(program)
    return found


def steps(root, alias, system):
    result = []
    for number, step in enumerate(settings(root).get("steps", {}).get(system, [])):
        result.append(dict(alias=alias, folder=step.get("cwd", "."), package="", kind="step",
                           target=step["name"], features=[], runner="step", excluded="",
                           argv=step["argv"], sort=number, step_kind=step.get("kind", "test"),
                           minutes=step.get("minutes", 45)))
    return result


def number(found):
    found.sort(key=lambda p: (p["kind"] == "step", p["alias"], p["folder"] if p["kind"] != "step" else "",
                              p["package"], ORDER[p["kind"]], p.get("sort", 0), p["target"]))
    for index, program in enumerate(found, 1):
        program["id"] = "u%04d" % index
    return found


def selection(found, part, of, ids):
    """One contiguous share of the list, narrowed to the chosen ids."""
    total = len(found)
    if of < 1 or part < 1 or part > of or not total:
        public.refuse(12, "invalid part or empty census", "choose an existing part")
    if set(ids) - {p["id"] for p in found}:
        public.refuse(12, "unknown program id", "choose ids from the sealed census")
    share = found[(part - 1) * total // of:part * total // of]
    if ids:
        share = [p for p in share if p["id"] in ids]
    if not share or all(p.get("excluded") for p in share):
        public.refuse(12, "empty selection", "choose ids in this part")
    return share


def batches(share):
    result, key = [], None
    for program in share:
        if program["excluded"]:
            continue
        current = (program["alias"], program["folder"], program["kind"] == "step")
        limit = 1 if program["kind"] == "step" else BATCH
        if current != key or len(result[-1]) >= limit:
            result.append([])
            key = current
        result[-1].append(program)
    return result
