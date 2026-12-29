#!/usr/bin/env python3
"""Thin runner over cargo-nextest: neutral private area table, rdeps(), exact-case JUnit check, sealed result."""
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import acquire
import guard
import madeup
import seal

SHARED_ROOT = {"Cargo.lock", "rust-toolchain.toml", "Cargo.toml"}
MACHINE = (
    ("SETUP-TOOLCHAIN", r"toolchain .* is not installed|can.t find crate for `std`"),
    ("DISK-FULL", r"No space left on device|not enough space|os error (112|28)\b"),
    ("OUT-OF-MEMORY", r"LLVM ERROR: out of memory|memory allocation of \d+ bytes failed|os error 1455\b"),
    ("MISSING-PACKAGE", r"Could not find system library|linker `[^`]+` not found|cannot find -l|LNK1181"),
)


def classify(text, fallback):
    return next((code for code, pattern in MACHINE if re.search(pattern, text)), fallback)


def neutral(area_id):
    return bool(re.fullmatch(r"a[0-9]{2}", area_id))


def load_areas(roots):
    areas = {}
    for alias, root in sorted(roots.items()):
        path = Path(root) / ".ci-areas.json"
        if not path.is_file():
            raise ValueError(f"missing .ci-areas.json in {alias}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("schema") != 1 or not isinstance(data.get("areas"), dict):
            raise ValueError("bad .ci-areas.json")
        for aid, spec in data["areas"].items():
            if not neutral(aid) or not isinstance(spec.get("packages"), list):
                raise ValueError("bad area id")
            areas[aid] = dict(
                alias=alias,
                label=spec.get("label", aid),
                packages=list(spec["packages"]),
                features=list(spec.get("features", [])),
                systems=list(spec.get("systems", ["linux", "windows", "macos"])),
                cases=spec.get("cases", {}),
                failed=spec.get("failed", []),
            )
    return areas


def check_coverage(roots, areas, run_env):
    covered = {pkg for area in areas.values() for pkg in area["packages"]}
    ws_pkgs, pkg_dirs = {}, {}
    for alias, root in sorted(roots.items()):
        res = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"],
            cwd=root, env=run_env, capture_output=True, text=True,
        )
        if res.returncode:
            raise RuntimeError(res.stderr + res.stdout)
        for pkg in json.loads(res.stdout)["packages"]:
            ws_pkgs[pkg["name"]] = alias
            pkg_dirs[pkg["name"]] = Path(pkg["manifest_path"]).parent
    missing = sorted(set(ws_pkgs) - covered)
    if missing:
        raise LookupError(f"uncovered packages: {missing}")
    return ws_pkgs, pkg_dirs


def select(mode, req_areas, system, areas, pkg_dirs, roots, changed_files=()):
    active = {k: v for k, v in areas.items() if system in v["systems"]}
    if mode == "all":
        return sorted(active), [], "all"
    if mode == "areas":
        want = [a for a in req_areas if a]
        if not want or any(a not in active for a in want):
            raise ValueError("invalid area selection")
        return sorted(set(want)), sorted(set(active) - set(want)), "areas"
    if mode == "cases":
        want = sorted(k for k, v in active.items() if v["cases"].get(system))
        return want, sorted(set(active) - set(want)), "cases"
    if mode == "failed":
        want = sorted(k for k, v in active.items() if v["failed"])
        return want, sorted(set(active) - set(want)), "failed"
    if mode == "changed":
        if any(Path(f).name in SHARED_ROOT for f in changed_files):
            return sorted(active), [], "all"
        hit = set()
        for pkg, manifest_dir in pkg_dirs.items():
            for root in roots.values():
                if manifest_dir.is_relative_to(root):
                    rel = manifest_dir.relative_to(root).as_posix()
                    if any(f == rel or f.startswith(rel + "/") for f in changed_files):
                        hit.add(pkg)
        if not hit:
            return sorted(active), [], "all"
        expr = " + ".join(f"rdeps({p})" for p in sorted(hit))
        want = sorted(k for k, v in active.items() if set(v["packages"]) & hit)
        return want, sorted(set(active) - set(want)), expr
    raise ValueError("unknown mode")


def cargo_env(mirrors, urls, base):
    pairs = [
        (f"url.{Path(mirror).as_uri()}.insteadOf", urls[alias] + suffix)
        for alias, mirror in sorted(mirrors.items())
        for suffix in ("", ".git")
    ]
    pairs.append(("protocol.file.allow", "always"))
    extra = {"CARGO_NET_GIT_FETCH_WITH_CLI": "true", "GIT_CONFIG_COUNT": str(len(pairs))}
    for idx, (key, value) in enumerate(pairs):
        extra[f"GIT_CONFIG_KEY_{idx}"] = key
        extra[f"GIT_CONFIG_VALUE_{idx}"] = value
    return seal.env(base, extra)


def run_job():
    state = Path(os.environ.get("KD_STATE") or Path(os.environ["RUNNER_TEMP"]) / "app").resolve()
    state.mkdir(parents=True, exist_ok=True)
    diag = state / "diag"
    diag.mkdir(exist_ok=True)
    seal.redirect(diag / "driver.log")
    src = os.environ.get("KD_SOURCE", "made-up")
    system = os.environ["KD_SYSTEM"]
    mode = os.environ.get("KD_MODE", "all")
    faults = os.environ.get("KD_FAULTS", "").split() if src == "made-up" else []
    req_areas = [x.strip() for x in os.environ.get("KD_AREAS", "").split(",") if x.strip()]
    budget = max(30, int(os.environ.get("KD_TEST_TIMEOUT_SECONDS") or 3000))
    if src == "made-up" and "endless-test" in faults:
        budget = min(budget, 45)
    deadline = time.monotonic() + budget
    rec = dict(system=system, mode=mode, ran=[], not_run=[], errors=[], cases=[])
    code, err_code = 0, ""
    try:
        guard.guard(src, system, faults)
        if src == "made-up":
            _, shas = madeup.build(state, faults)
        else:
            shas = {a: os.environ[a.upper() + "_SHA"] for a in ("core", "tools")}
        roots, mirrors, urls = {}, {}, {}
        for alias in ("core", "tools"):
            roots[alias], mirrors[alias], urls[alias] = acquire.receive(state, shas[alias], src, alias)
        env = cargo_env(mirrors, urls, state)
        areas = load_areas(roots)
        _, pkg_dirs = check_coverage(roots, areas, env)
        changed = os.environ.get("KD_CHANGED_FILES", "").splitlines()
        ran, not_run, expr = select(mode, req_areas, system, areas, pkg_dirs, roots, changed)
        rec["ran"] = [dict(id=a, label=areas[a]["label"], status="pending") for a in ran]
        rec["not_run"] = [dict(id=a, label=areas[a]["label"], status="not-run") for a in not_run]
        if not ran:
            raise LookupError("no areas selected")
        cfg = seal.ROOT / ".config/nextest.toml"
        for idx, aid in enumerate(ran):
            spec, root = areas[aid], roots[areas[aid]["alias"]]
            src_junit = Path(root) / "target/nextest/ci/junit.xml"
            src_junit.unlink(missing_ok=True)
            cmd = [
                "cargo", "nextest", "run", "--locked", "--offline", "--no-fail-fast",
                "--no-tests=fail", "--config-file", str(cfg), "--profile", "ci",
            ]
            if spec["features"]:
                cmd += ["--features", ",".join(spec["features"])]
            if expr.startswith("rdeps("):
                cmd += ["--workspace", "-E", expr]
            else:
                for pkg in spec["packages"]:
                    cmd += ["-p", pkg]
            expected = spec["cases"].get(system, []) if mode == "cases" else []
            if expected:
                cmd += ["--ignore-default-filter", "--run-ignored", "all", "--", "--exact"] + expected
            out_p, err_p = diag / f"{aid}.stdout", diag / f"{aid}.stderr"
            rc, cause = seal.run(cmd, root, env, deadline - time.monotonic(), out_p, err_p)
            if src_junit.is_file():
                shutil.copyfile(src_junit, diag / f"{aid}.junit.xml")
            text = err_p.read_text(errors="replace") + "\n" + out_p.read_text(errors="replace")
            if cause == "timeout":
                rec["ran"][idx]["status"] = "timeout"
                raise TimeoutError(aid)
            if cause == "disk-full":
                raise OSError(28, "disk full")
            if expected:
                suites = list(ET.parse(src_junit).getroot().iter("testsuite")) if src_junit.is_file() else []
                actual = [c.get("name") for s in suites for c in s.iter("testcase") if c.find("skipped") is None]
                rec["cases"] += [
                    dict(area=aid, name=c.get("name"), status="failed" if c.find("failure") is not None or c.find("error") is not None else "passed")
                    for s in suites for c in s.iter("testcase")
                ]
                if Counter(actual) != Counter(expected):
                    rec["ran"][idx]["status"] = "no-tests-found"
                    raise LookupError(f"case mismatch: {expected} vs {actual}")
            if rc != 0:
                ec = "CI-FAULT" if rc == 4 else classify(text, "TEST-FAILED" if rc == 100 else "COMPILE")
                rec["ran"][idx]["status"] = "no-tests-found" if rc == 4 else "failed"
                rec["errors"].append(dict(area=aid, code=ec))
                err_code = err_code or ec
                code = 1
            else:
                rec["ran"][idx]["status"] = "passed"
    except guard.Refused as error:
        code, err_code = 1, "POLICY-REFUSED"
        rec["errors"].append(dict(code=err_code, rule=error.rule))
    except LookupError as error:
        code = 1
        err_code = "UNCOVERED-PACKAGE" if "uncovered" in str(error) else "CI-FAULT"
        rec["errors"].append(dict(code=err_code, text=str(error)))
    except TimeoutError:
        code, err_code = 1, "TEST-TIMEOUT"
        rec["errors"].append(dict(code=err_code))
    except OSError as error:
        code = 1
        err_code = "DISK-FULL" if error.errno == 28 else "CI-FAULT"
        rec["errors"].append(dict(code=err_code, text=str(error)))
    except Exception:
        traceback.print_exc(file=sys.stderr)
        code, err_code = 1, "CI-FAULT"
        rec["errors"].append(dict(code=err_code))
    finally:
        for key in [n for n in os.environ if n.startswith("SOURCE_")]:
            os.environ.pop(key, None)
        extra = {} if not err_code else dict(code=err_code, **{"class": guard.CODES[err_code]})
        line = seal.say(
            stage="report",
            ran=",".join(x["id"] for x in rec["ran"]) or "none",
            not_run=",".join(x["id"] for x in rec["not_run"]) or "none",
            failed=int(code != 0),
            **extra,
        )
        seal.summary([line.strip()], diag)
        seal.seal(state, diag, rec)
    return code


if __name__ == "__main__":
    sys.exit(run_job())
