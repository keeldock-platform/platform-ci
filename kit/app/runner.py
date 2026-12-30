#!/usr/bin/env python3
"""Thin runner over cargo-nextest: neutral private area table, cross-repo rdeps(), exact-case JUnit check, sealed result."""
import json
import hashlib
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
import traceback
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import acquire
import guard
import madeup
import peer_config
import seal

SHARED_NAMES = {"Cargo.lock", "rust-toolchain.toml", ".ci-areas.json", ".config", ".cargo", "nextest.toml", "config.toml"}
TEST_KINDS = ("lib", "proc-macro", "bin", "test", "example")
VALID_SYSTEMS = {"linux", "windows", "macos"}
CRASH_RE = r"\(signal: |signal: \d+|SIGABRT|SIGSEGV|STATUS_ACCESS_VIOLATION|STATUS_STACK_BUFFER_OVERRUN|exit code: 0xc"
MACHINE = (
    ("SETUP-TOOLCHAIN", r"toolchain .* is not installed|can.t find crate for `std`|target may not be installed"),
    ("DISK-FULL", r"No space left on device|not enough space|os error (112|28)\b"),
    ("OUT-OF-MEMORY", r"LLVM ERROR: out of memory|memory allocation of \d+ bytes failed|os error 1455\b"),
    ("MISSING-PACKAGE", r"Could not find system library|linker `[^`]+` not found|cannot find -l|LNK1181"),
)


def classify(text, fallback):
    if re.search(CRASH_RE, text):
        return "TEST-CRASHED"
    return next((code for code, pattern in MACHINE if re.search(pattern, text)), fallback)


def neutral(area_id):
    return bool(re.fullmatch(r"a[0-9]{2}", area_id))


def _validate_names(names):
    if not isinstance(names, list) or not names or len(set(names)) != len(names):
        raise ValueError("invalid test name list")
    for name in names:
        if not isinstance(name, str) or not name or len(name.encode("utf-8")) > 1024 or any(ord(c) < 32 for c in name) or name.startswith("-"):
            raise ValueError("invalid exact test name")


def _validate_targets(entries):
    if not isinstance(entries, list):
        raise ValueError("invalid target list")
    for item in entries:
        if isinstance(item, dict):
            if set(item) != {"package", "kind", "target", "names"} or item["kind"] not in ("lib", "bin", "test", "example"):
                raise ValueError("invalid target entry")
            if not isinstance(item["package"], str) or not item["package"] or item["package"].startswith("-") or any(ord(c) < 32 for c in item["package"]):
                raise ValueError("invalid package name")
            if not isinstance(item["target"], str) or not item["target"] or item["target"].startswith("-") or any(ord(c) < 32 for c in item["target"]):
                raise ValueError("invalid target name")
            _validate_names(item["names"])
        else:
            raise ValueError("target entry must be dict")


def _workspace_inventory(root, data):
    if (root / ".git").exists():
        paths = subprocess.check_output(["git", "ls-files", "-z", "--", "Cargo.toml", "**/Cargo.toml"], cwd=root, text=True, timeout=60).split("\0")
    else:
        paths = [p.relative_to(root).as_posix() for p in root.rglob("Cargo.toml")]
    found = {Path(p).parent.as_posix() for p in paths if p and "workspace" in tomllib.loads((root / p).read_text(encoding="utf-8"))}
    declared = data.get("workspaces", ["."])
    inventory = data.get("workspace_inventory")
    if inventory is None:
        if found != {"."} or declared != ["."]:
            raise ValueError("reviewed workspace inventory required")
        return declared
    if set(inventory) != found or not {"."}.issubset(found):
        raise ValueError("unknown or missing workspace inventory entry")
    included = set()
    for name, entry in inventory.items():
        if entry.get("decision") not in ("include", "exclude") or not str(entry.get("reason", "")).strip():
            raise ValueError("workspace disposition requires review and reason")
        manifest = root / name / "Cargo.toml"
        if hashlib.sha256(manifest.read_bytes()).hexdigest() != entry.get("manifest_sha256"):
            raise ValueError("workspace manifest binding mismatch")
        if entry["decision"] == "exclude":
            if name in (".", "ui"):
                raise ValueError("root and UI workspaces cannot be excluded")
            continue
        included.add(name)
        for field, relative in (("manifest", (Path(name) / "Cargo.toml").as_posix()), ("lock", (Path(name) / "Cargo.lock").as_posix()), ("toolchain", entry.get("toolchain_path", ""))):
            path = root / relative
            if not relative or path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()) or hashlib.sha256(path.read_bytes()).hexdigest() != entry.get(field + "_sha256"):
                raise ValueError("workspace input binding mismatch")
    if set(declared) != included or ("ui" in found and "ui" not in included):
        raise ValueError("workspace selection differs from reviewed inventory")
    return declared


def load_areas(roots):
    areas = {}
    for alias, root in sorted(roots.items()):
        path = Path(root) / ".ci-areas.json"
        if not path.is_file():
            raise ValueError(f"missing .ci-areas.json in {alias}")
        raw = path.read_text(encoding="utf-8")
        if len(raw.encode("utf-8")) > 1024 * 1024:
            raise ValueError("area table too large")
        data = json.loads(raw)
        if data.get("schema") not in (1, 2) or not isinstance(data.get("areas"), dict):
            raise ValueError("bad .ci-areas.json")
        declared = _workspace_inventory(Path(root), data)
        if {v.get("workspace", ".") for v in data["areas"].values()} != set(declared):
            raise ValueError("workspace has no areas")
        for aid, spec in data["areas"].items():
            if not neutral(aid) or aid in areas:
                raise ValueError("invalid or duplicate area id")
            pkgs = spec.get("packages")
            systems = spec.get("systems", ["linux", "windows", "macos"])
            if not isinstance(pkgs, list) or not pkgs or any(not isinstance(p, str) or not p for p in pkgs):
                raise ValueError("invalid packages list")
            if not isinstance(systems, list) or not systems or set(systems) - VALID_SYSTEMS:
                raise ValueError("invalid systems list")
            cases = spec.get("cases", {})
            for entries in cases.values():
                _validate_targets(entries)
            failed = spec.get("failed", [])
            _validate_targets(failed)
            exc = spec.get("exceptions", {})
            if not isinstance(exc, dict) or any(not isinstance(k, str) or not k or not isinstance(v, str) or not v for k, v in exc.items()):
                raise ValueError("invalid exceptions map")
            if type(spec.get("no_default_features", False)) is not bool or not isinstance(spec.get("features", []), list) or any(not isinstance(f, str) or not f or f.startswith("-") for f in spec.get("features", [])):
                raise ValueError("invalid feature configuration")
            areas[aid] = dict(
                case_scope=spec.get("case_scope", {}), workspace=spec.get("workspace", "."), no_default_features=spec.get("no_default_features", False),
                alias=alias, label=spec.get("label", aid), packages=list(pkgs), features=list(spec.get("features", [])), systems=list(systems),
                cases=cases, failed=failed, exceptions=dict(exc),
            )
    return areas


def check_coverage(roots, areas, run_env):
    covered = {pkg for area in areas.values() for pkg in area["packages"]}
    ws_pkgs, pkg_dirs, rdeps, pkg_meta = set(), {}, {}, {}
    scopes = sorted({(a["alias"], a.get("workspace", ".")) for a in areas.values()})
    for alias, workspace in scopes:
        root = Path(roots[alias]) / workspace
        res = subprocess.run(
            peer_config.argv(["cargo", "metadata", "--locked", "--offline", "--format-version", "1"], run_env, root),
            cwd=root, env=run_env, capture_output=True, text=True, timeout=60,
        )
        if res.returncode:
            code = classify(res.stderr + "\n" + res.stdout, "COMPILE")
            raise RuntimeError(f"{code}: cargo metadata failed")
        if len(res.stdout.encode("utf-8")) > seal.LIMIT:
            raise RuntimeError("CAPTURE-INCOMPLETE: metadata too large")
        metadata = json.loads(res.stdout)
        pkg_meta.setdefault("_resolved", {})[alias + ":" + workspace] = metadata
        members = set(metadata.get("workspace_members", []))
        for pkg in metadata["packages"]:
            if members and pkg["id"] not in members:
                continue
            name = pkg["name"]
            if name in ws_pkgs:
                raise LookupError("ambiguous package name across workspaces")
            if not any(a["alias"] == alias and a.get("workspace", ".") == workspace and name in a["packages"] for a in areas.values()):
                raise LookupError(f"uncovered={name} workspace={workspace}")
            ws_pkgs.add(name)
            pkg_dirs[name] = Path(pkg["manifest_path"]).parent
            pkg_meta[name] = pkg
            for dep in pkg.get("dependencies", []):
                rdeps.setdefault(dep["name"], set()).add(name)
    missing = sorted(ws_pkgs - covered)
    unknown = sorted(covered - ws_pkgs)
    if missing or unknown:
        raise LookupError(f"uncovered={missing} unknown={unknown}")
    return pkg_dirs, rdeps, pkg_meta


def _expand_rdeps(hit, rdeps_map):
    seen, stack = set(hit), list(hit)
    while stack:
        pkg = stack.pop()
        for parent in rdeps_map.get(pkg, ()):
            if parent not in seen:
                seen.add(parent)
                stack.append(parent)
    return seen


def select(mode, req_areas, system, areas, pkg_dirs, roots, rdeps_map, changed_files=()):
    active = {k: v for k, v in areas.items() if system in v["systems"]}
    if mode == "all":
        return sorted(active), []
    if mode == "areas":
        want = [a for a in req_areas if a]
        if not want or any(a not in active for a in want):
            raise ValueError("invalid area selection")
        return sorted(set(want)), sorted(set(active) - set(want))
    if mode == "cases":
        if any(not v["cases"].get(system) and (v.get("case_scope", {}).get(system, {}).get("decision") != "not-selected" or not str(v.get("case_scope", {}).get(system, {}).get("reason", "")).strip()) for v in active.values()):
            raise LookupError("active area has no reviewed cases")
        want = sorted(k for k, v in active.items() if v["cases"].get(system))
        return want, sorted(set(active) - set(want))
    if mode == "failed":
        want = sorted(k for k, v in active.items() if v["failed"])
        return want, sorted(set(active) - set(want))
    if mode == "changed":
        if not changed_files:
            return sorted(active), []
        hit = set()
        for raw_path in changed_files:
            p_alias, rel = raw_path.split(":", 1) if ":" in raw_path else (None, raw_path)
            rel = rel.replace("\\", "/")
            while rel.startswith("./"):
                rel = rel[2:]
            if not rel or rel.startswith("/") or ".." in Path(rel).parts or (SHARED_NAMES & set(Path(rel).parts)):
                return sorted(active), []
            matched = [(pkg, rel_dir) for pkg, manifest_dir in pkg_dirs.items() for alias, root in roots.items()
                if (p_alias is None or p_alias == alias) and manifest_dir.is_relative_to(root)
                and (rel_dir := manifest_dir.relative_to(root).as_posix()) != "."
                and (rel == rel_dir or rel.startswith(rel_dir + "/"))]
            if len(matched) != 1 or (Path(rel).name == "Cargo.toml" and rel != f"{matched[0][1]}/Cargo.toml"):
                return sorted(active), []
            hit.add(matched[0][0])
        affected = _expand_rdeps(hit, rdeps_map)
        want = sorted(k for k, v in active.items() if set(v["packages"]) & affected)
        return want, sorted(set(active) - set(want))
    raise ValueError("unknown mode")


def cargo_env(mirrors, urls, base, target_dir):
    pairs = [
        (f"url.{Path(mirror).as_uri()}.insteadOf", urls[alias] + suffix)
        for alias, mirror in sorted(mirrors.items())
        for suffix in ("", ".git")
    ]
    pairs.append(("protocol.file.allow", "always"))
    extra = {
        "CARGO_NET_GIT_FETCH_WITH_CLI": "true",
        "CARGO_TARGET_DIR": str(target_dir),
        "GIT_CONFIG_COUNT": str(len(pairs)),
    }
    for idx, (key, value) in enumerate(pairs):
        extra[f"GIT_CONFIG_KEY_{idx}"] = key
        extra[f"GIT_CONFIG_VALUE_{idx}"] = value
    return seal.env(base, extra)


def _target_flags(entry):
    return ["-p", entry["package"]] + _target_flag(entry["kind"], entry["target"])


def _chunk_names(names, limit=4096):
    group, size = [], 0
    for name in names:
        cost = len(name.encode("utf-8")) + 4
        if group and size + cost > limit:
            yield group
            group, size = [], 0
        group.append(name)
        size += cost
    if group:
        yield group


def _verify_junit(src_junit, expected, aid, rec):
    suites = list(ET.parse(src_junit).getroot().iter("testsuite")) if src_junit.is_file() else []
    cases = [c for s in suites for c in s.iter("testcase")]
    skipped = [c for c in cases if c.find("skipped") is not None]
    for case in cases:
        status = "skipped" if case.find("skipped") is not None else (
            "failed" if case.find("failure") is not None or case.find("error") is not None else "passed"
        )
        rec["cases"].append(dict(area=aid, name=case.get("name"), status=status))
    actual = [c.get("name") for c in cases]
    if skipped or Counter(actual) != Counter(expected):
        raise LookupError(f"case mismatch: expected={expected} actual={actual} skipped={len(skipped)}")


def _ensure_toolchain(root, env, deadline, diag):
    channel = seal.toolchain_channel(root)
    if not channel:
        return
    probe_rc, _ = seal.run(["cargo", "--version"], root, env, min(60.0, deadline - time.monotonic()), diag / "tc.out", diag / "tc.err")
    if probe_rc == 0:
        return
    rc, cause = seal.run(
        ["rustup", "toolchain", "install", channel, "--profile", "minimal", "--no-self-update"],
        root, env, min(600.0, deadline - time.monotonic()), diag / "rustup.out", diag / "rustup.err",
    )
    if rc != 0 or cause:
        raise RuntimeError(f"SETUP-TOOLCHAIN: rustup install failed ({channel})")


def _fetch_deps(root, alias, env, deadline, diag):
    out_p, err_p = diag / f"fetch-{alias}.stdout", diag / f"fetch-{alias}.stderr"
    rc, cause = seal.run(peer_config.argv(["cargo", "fetch", "--locked"], env, root), root, env, deadline - time.monotonic(), out_p, err_p)
    ec = _check_proc(rc, cause, out_p, err_p, alias, "DEPENDENCY-FETCH")
    if ec:
        raise RuntimeError(f"{ec}: cargo fetch failed")


def _harness_false(manifest_path):
    data = tomllib.loads(Path(manifest_path).read_text(encoding="utf-8"))
    pkg_name, out = data["package"]["name"], set()
    for section, kind in (("lib", "lib"), ("bin", "bin"), ("test", "test"), ("example", "example")):
        raw = data.get(section)
        for item in ([raw] if isinstance(raw, dict) else (raw or [])):
            if item.get("harness") is False:
                k = "proc-macro" if section == "lib" and item.get("proc-macro") else kind
                out.add((k, item.get("name", pkg_name).replace("-", "_") if k in ("lib", "proc-macro") else item.get("name", pkg_name)))
    return out


def _target_flag(kind, name):
    return ["--lib"] if kind in ("lib", "proc-macro") else [f"--{kind}", name]


def _check_proc(rc, cause, out_p, err_p, aid, fallback):
    if cause == "timeout":
        raise TimeoutError(aid)
    if cause == "disk-full":
        raise OSError(28, "disk full")
    if cause in ("capture-limit", "capture-io"):
        return "CAPTURE-INCOMPLETE"
    if rc in (0, 4):
        return "CI-FAULT" if rc else ""
    if (rc or 0) < 0:
        return "TEST-CRASHED"
    return classify(err_p.read_text(errors="replace") + "\n" + out_p.read_text(errors="replace"), fallback)


def _discover_invocations(base, pkg, meta, spec, env, cfg, root, deadline, diag, aid, rec):
    feat_args = (["--no-default-features"] if spec.get("no_default_features") else []) + (["--features", ",".join(spec["features"])] if spec["features"] else [])
    cmd = ["cargo", "nextest", "list", "--locked", "--offline", "--list-type", "binaries-only", "--message-format", "json", "--config-file", str(cfg), "--profile", "ci", "-p", pkg] + feat_args
    out_p, err_p = diag / f"{aid}-{pkg}-list.stdout", diag / f"{aid}-{pkg}-list.stderr"
    rc, cause = seal.run(peer_config.argv(cmd, env, root), root, env, deadline - time.monotonic(), out_p, err_p)
    ec = _check_proc(rc, cause, out_p, err_p, aid, "COMPILE")
    if ec:
        rec["errors"].append(dict(area=aid, code=ec))
        return [], ec
    data = json.loads(out_p.read_text(encoding="utf-8"))
    built = {(b["kind"], b["binary-name"]) for b in data["rust-binaries"].values() if b.get("kind") in TEST_KINDS}
    expected = {(k, t["name"]) for t in (meta or {}).get("targets", []) if t.get("test", True) for k in t["kind"] if k in TEST_KINDS}
    missing = sorted(f"{pkg}:{k}:{n}" for k, n in expected - built if f"{pkg}:{k}:{n}" not in spec.get("exceptions", ()))
    err = "CI-FAULT" if missing or not built else ""
    if err:
        rec["errors"].append(dict(area=aid, code=err, text="unrun targets: " + ", ".join(missing or [pkg + ": no test binaries"])))
    no_harness = _harness_false(meta["manifest_path"]) if built and meta else set()
    data["rust-binaries"] = {k: b for k, b in data["rust-binaries"].items() if (b["kind"], b["binary-name"]) in built - no_harness}
    out_p.write_text(json.dumps(data), encoding="utf-8")
    cargo_cmds = [(["cargo", "test", "--locked", "--offline", "-p", pkg] + feat_args + _target_flag(k, n), None)
                  for k, n in sorted(built & no_harness)]
    cmd = ["cargo", "nextest", "run", "--no-fail-fast", "--no-tests=fail", "--config-file", str(cfg), "--profile", "ci", "--binaries-metadata", str(out_p)]
    return ([(cmd, None)] if data["rust-binaries"] else []) + cargo_cmds, err


def _run_area(aid, spec, root, mode, system, env, cfg, target_dir, deadline, diag, rec, pkg_meta=None):
    env = dict(env, CARGO_NET_OFFLINE="true")
    src_junit = target_dir / "nextest/ci/junit.xml"
    targets = spec["cases"].get(system, []) if mode == "cases" else (spec["failed"] if mode == "failed" else None)
    base = ["cargo", "nextest", "run", "--locked", "--offline", "--no-fail-fast", "--no-tests=fail", "--config-file", str(cfg), "--profile", "ci"]
    if spec.get("no_default_features"):
        base += ["--no-default-features"]
    if spec["features"]:
        base += ["--features", ",".join(spec["features"])]
    invocations, worst_code = [], ""
    if targets:
        for entry in targets:
            for chunk in _chunk_names(entry["names"]):
                invocations.append((base + _target_flags(entry) + ["--ignore-default-filter", "--run-ignored", "all", "--", "--exact"] + chunk, chunk))
    else:
        for pkg in spec["packages"]:
            invs, ec = _discover_invocations(base, pkg, (pkg_meta or {}).get(pkg), spec, env, cfg, root, deadline, diag, aid, rec)
            worst_code = worst_code or ec
            invocations.extend(invs)
    for step, (cmd, expected) in enumerate(invocations):
        src_junit.unlink(missing_ok=True)
        out_p, err_p = diag / f"{aid}-{step}.stdout", diag / f"{aid}-{step}.stderr"
        rc, cause = seal.run(peer_config.argv(cmd, env, root), root, env, deadline - time.monotonic(), out_p, err_p)
        if src_junit.is_file():
            shutil.copyfile(src_junit, diag / f"{aid}-{step}.junit.xml")
        ec = _check_proc(rc, cause, out_p, err_p, aid, "TEST-FAILED" if rc == 100 else "COMPILE")
        if ec == "CAPTURE-INCOMPLETE":
            worst_code = worst_code or ec
            rec["errors"].append(dict(area=aid, code=ec, text=cause))
            continue
        if expected is not None and (rc in (0, 4, 100) or src_junit.is_file()):
            _verify_junit(src_junit, expected, aid, rec)
        if ec:
            worst_code = worst_code or ec
            rec["errors"].append(dict(area=aid, code=ec))
    return worst_code


def _write_nextest_config(state, target_dir):
    cfg = state / "nextest.toml"
    base_cfg = (seal.ROOT / ".config/nextest.toml").read_text(encoding="utf-8")
    store_dir = json.dumps((target_dir / "nextest").as_posix())
    cfg.write_text(f"[store]\ndir = {store_dir}\n{base_cfg}", encoding="utf-8")
    return cfg


def run_job():
    seal.install_sigterm()
    state = Path(os.environ.get("KD_STATE") or Path(os.environ["RUNNER_TEMP"]) / "app").resolve()
    diag = state / "diag"
    diag.mkdir(parents=True, exist_ok=True)
    seal.redirect(diag / "driver.log")
    src = os.environ.get("KD_SOURCE", "made-up")
    system = os.environ["KD_SYSTEM"]
    mode = os.environ.get("KD_MODE", "all")
    faults = os.environ.get("KD_FAULTS", "").split() if src == "made-up" else []
    req_areas = [x.strip() for x in os.environ.get("KD_AREAS", "").split(",") if x.strip()]
    budget = max(30, int(os.environ.get("KD_TEST_TIMEOUT_SECONDS") or 1800))
    if src == "made-up" and "endless-test" in faults:
        budget = min(budget, 45)
    rec = dict(stage="report", system=system, mode=mode, ran=[], not_run=[], errors=[], cases=[])
    planned, started, code, err_code = [], set(), 0, ""
    try:
        seal.reserve(state)
        guard.guard(src, system, faults)
        if src == "private" and mode != "cases":
            guard.refuse(7, "private full coverage routes are pending review")
        inputs = acquire.dispatch_inputs()
        if src == "made-up":
            _, shas = madeup.build(state, faults)
        else:
            shas = {a: inputs[a + "_sha"] for a in ("core", "tools")}
            if any(not acquire.SHA.fullmatch(v) for v in shas.values()):
                guard.refuse(5, "invalid source revision")
        roots, mirrors, urls = {}, {}, {}
        for alias in ("core", "tools"):
            roots[alias], mirrors[alias], urls[alias] = acquire.receive(state, shas[alias], src, alias)
        deadline = time.monotonic() + budget
        target_dir = state / "t"
        env = cargo_env(mirrors, urls, state, target_dir)
        areas = load_areas(roots)
        env, rec["peer_configuration"] = peer_config.prepare(roots, urls, state, env, required=(src == "private"))
        rec["source_shas"] = shas
        for alias, workspace in sorted({(a["alias"], a["workspace"]) for a in areas.values()}):
            _ensure_toolchain(Path(roots[alias]) / workspace, env, deadline, diag)
        for alias, workspace in sorted({(v["alias"], v["workspace"]) for v in areas.values()}):
            _fetch_deps(Path(roots[alias]) / workspace, alias + workspace.replace(".", "-root"), env, deadline, diag)
        pkg_dirs, rdeps_map, pkg_meta = check_coverage(roots, areas, env)
        rec["resolved_graphs"] = pkg_meta.pop("_resolved", {})
        changed = [x.strip() for x in inputs["changed_files"].splitlines() if x.strip()]
        planned, not_run = select(mode, req_areas, system, areas, pkg_dirs, roots, rdeps_map, changed)
        rec["not_run"] = [dict(id=a, label=areas[a]["label"], status="not-run") for a in not_run]
        if not planned:
            raise LookupError("no areas selected")
        cfg = _write_nextest_config(state, target_dir)
        for aid in planned:
            started.add(aid)
            entry = dict(id=aid, label=areas[aid]["label"], status="running")
            rec["ran"].append(entry)
            root = Path(roots[areas[aid]["alias"]]) / areas[aid].get("workspace", ".")
            ec = _run_area(aid, areas[aid], root, mode, system, env, cfg, target_dir, deadline, diag, rec, pkg_meta)
            if ec:
                entry["status"] = "no-tests-found" if ec == "CI-FAULT" else "failed"
                err_code = err_code or ec
                code = 1
            else:
                entry["status"] = "passed"
    except guard.Refused as error:
        code, err_code = 1, "POLICY-REFUSED"
        rec["errors"].append(dict(code=err_code, rule=error.rule))
    except seal.Terminated:
        code, err_code = 1, "TIMEOUT"
        rec["errors"].append(dict(code=err_code))
        if rec["ran"] and rec["ran"][-1]["status"] == "running":
            rec["ran"][-1]["status"] = "timeout"
    except LookupError as error:
        code = 1
        err_code = "UNCOVERED-PACKAGE" if "uncovered=" in str(error) else "CI-FAULT"
        rec["errors"].append(dict(code=err_code, text=str(error)))
        if rec["ran"] and rec["ran"][-1]["status"] == "running":
            rec["ran"][-1]["status"] = "no-tests-found"
    except TimeoutError:
        code, err_code = 1, "TEST-TIMEOUT"
        rec["errors"].append(dict(code=err_code))
        if rec["ran"] and rec["ran"][-1]["status"] == "running":
            rec["ran"][-1]["status"] = "timeout"
    except OSError as error:
        code = 1
        err_code = "DISK-FULL" if error.errno == 28 else "CI-FAULT"
        rec["errors"].append(dict(code=err_code, text=str(error)))
    except RuntimeError as error:
        code = 1
        prefix = str(error).split(":", 1)[0]
        err_code = prefix if prefix in guard.CODES else "CI-FAULT"
        rec["errors"].append(dict(code=err_code, text=str(error)))
    except Exception:
        traceback.print_exc(file=sys.stderr)
        code, err_code = 1, "CI-FAULT"
        rec["errors"].append(dict(code=err_code))
    finally:
        for key in [n for n in os.environ if n.startswith("SOURCE_")]:
            os.environ.pop(key, None)
        for aid in planned:
            if aid not in started:
                rec["not_run"].append(dict(id=aid, label=aid, status="not-run"))
        fields = dict(
            stage="report",
            ran=",".join(x["id"] for x in rec["ran"]) or "none",
            not_run=",".join(x["id"] for x in rec["not_run"]) or "none",
            failed=int(code != 0),
        )
        if err_code:
            fields.update(code=err_code, **{"class": guard.CODES[err_code]})
            if rec["errors"] and "rule" in rec["errors"][0]:
                fields["rule"] = rec["errors"][0]["rule"]
        seal.say(**fields)
        try:
            rec["summary_sha256"] = seal.summary([fields], diag)
        except Exception:
            code = 1
            seal.say(code="SEAL-FAILED", **{"class": "CI"})
        if seal.seal_safe(state, diag, rec) is None:
            code = 1
    return code


if __name__ == "__main__":
    sys.exit(run_job())
