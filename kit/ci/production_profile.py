"""Discover approved scopes privately; publish only fixed stage outcomes."""
import json
import os
from pathlib import Path
import re
import shutil


def one(values):
    assert len(values) == 1
    return values[0]


def package(root, pattern, predicate):
    found = []
    for manifest in root.glob(pattern):
        assert not manifest.is_symlink()
        data = json.loads(manifest.read_text())
        if predicate(data):
            found.append(manifest.parent)
    return one(found)


def node_scopes(root):
    return {
        "kit": package(root, "packages/*/package.json", lambda p: p.get("name", "").endswith("ui-kit")),
        "host": package(root, "runtime/packages/*/package.json", lambda p: p.get("name", "").endswith("/host-ui")),
        "shell": package(root, "runtime/apps/*/package.json", lambda p: "shell" in p.get("name", "") and "test:foundation" in p.get("scripts", {})),
    }


def node_checks(capture, root, stage):
    scopes = node_scopes(root)
    for scope, cwd in scopes.items():
        stage(scope + "-typecheck", lambda cwd=cwd: capture.run(["npm", "run", "typecheck"], cwd, timeout=900))
        if scope == "shell":
            command = ["node", str(root / "node_modules/vitest/vitest.mjs"), "run", "--configLoader", "runner",
                       "--root", ".", "--environment", "jsdom", "--pool=forks", "--maxWorkers=2"]
        else:
            command = ["npm", "run", "test", "--", "--maxWorkers=2"]
        stage(scope + "-test", lambda cwd=cwd, command=command: nonzero_suite(capture.run(command, cwd, timeout=1800)))
    return scopes


def nonzero_suite(output):
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", output.decode("utf-8", "replace"))
    # Maintained runner's original exit remains authoritative; refuse zero/all-skipped.
    assert re.search(r"(?:Tests|tests)\s+[1-9][0-9]*\s+passed", text)


def rust_nonzero(output):
    assert re.search(rb"test result: ok\. [1-9][0-9]* passed", output)


def windows_checks(capture, root, stage):
    runtime = root / "runtime"
    metadata = json.loads(capture.run(["cargo", "+1.99.1", "metadata", "--locked", "--no-deps", "--format-version=1"], runtime, timeout=180))
    lease = []
    for package in metadata["packages"]:
        for target in package["targets"]:
            name = target["name"].lower()
            if "test" in target["kind"] and "lease" in name and "windows" in name:
                lease.append((package["name"], target["name"]))
    package_name, target_name = one(lease)
    stage("windows-lease", lambda: rust_nonzero(capture.run(["cargo", "+1.99.1", "test", "--locked", "-p", package_name, "--test", target_name], runtime, timeout=1800)))
    candidates = []
    for file in runtime.glob("crates/**/src/**/hold*.rs"):
        names = re.findall(r"(?m)^fn (windows_[a-z0-9_]*hold[a-z0-9_]*)\(", file.read_text())
        for name in names:
            owners = [p for p in metadata["packages"] if Path(p["manifest_path"]).parent in file.parents]
            candidates.append((one(owners)["name"], name))
    package_name, function = one(candidates)
    listed = capture.run(["cargo", "+1.99.1", "test", "--locked", "-p", package_name, "--lib", "--", "--list"], runtime, timeout=1800).decode()
    selected = one([line.removesuffix(": test") for line in listed.splitlines() if line.endswith(function + ": test")])
    stage("windows-hold", lambda: rust_nonzero(capture.run(["cargo", "+1.99.1", "test", "--locked", "-p", package_name, "--lib", selected, "--", "--exact"], runtime, timeout=1800)))


def browser_check(capture, root, host, stage):
    profiles = list(host.glob("src/**/qualification.playwright.config.*"))
    if not profiles:
        print("QUAL browser-profile-absent PASS", flush=True)
        return
    profile = one(profiles)
    cli = root / "node_modules/@playwright/test/cli.js"
    stage("browser-install", lambda: capture.run(["node", str(cli), "install", "--with-deps", "chromium", "firefox", "webkit"], root, timeout=900))
    # The private profile owns genuine assets/origin requirements; missing prerequisites
    # remain a real FAIL. No fabricated origin, loader or replacement test is created.
    stage("browser-qualification", lambda: capture.run(["node", str(cli), "test", "--config", str(profile), "--reporter=line", "--trace=off"], root, timeout=1800))


def collect_reports(capture, root, scopes):
    # Copy runner JUnit before the maintained checkout owner deletes its tree.
    # Do not parse it: malformed JUnit cannot suppress captured failure streams.
    destination = capture.directory / "junit"
    destination.mkdir()
    index = 0
    for directory in [root / "reports"] + [scope / ".ci-reports" for scope in scopes.values()]:
        if not directory.exists():
            continue
        assert not directory.is_symlink()
        for report in sorted(directory.rglob("*.xml")):
            assert report.is_file() and not report.is_symlink() and report.stat().st_size <= 8 * 1024 * 1024
            assert index < 128
            shutil.copyfile(report, destination / (str(index) + ".xml"))
            index += 1
