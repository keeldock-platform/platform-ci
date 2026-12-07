"""Discover approved scopes privately; publish only fixed stage outcomes."""
import json
from datetime import datetime, timezone
import math
import os
from pathlib import Path
import re
import shutil
import time
import linux_qualification

MAX_BROWSER_RESULT_BYTES = 8 * 1024 * 1024
REQUIRED_BROWSER_PROJECTS = frozenset(("chromium", "firefox", "webkit"))


def _browser_projects(projects, selected):
    assert type(projects) is list and (1 if selected else 3) <= len(projects) <= 64
    identities, names, passed = {}, set(), {}
    for project in projects:
        assert type(project) is dict
        identity, name = project["id"], project["name"]
        assert type(identity) is str and identity and identity not in identities
        assert type(name) is str and name and name not in names
        identities[identity], passed[identity] = name, 0
        names.add(name)
    if selected is None:
        assert REQUIRED_BROWSER_PROJECTS <= names
    else:
        assert selected in names
    return identities, passed


def browser_results(output, started, ended, selected_project=None):
    """Validate current JSON-reporter results, not a console summary or old file."""
    assert type(output) is bytes and 0 < len(output) <= MAX_BROWSER_RESULT_BYTES
    assert math.isfinite(started) and math.isfinite(ended) and ended >= started
    if selected_project is not None:
        assert (type(selected_project) is str and 0 < len(selected_project) <= 128
                and all(ord(char) >= 32 for char in selected_project))

    def unique(pairs):
        result = {}
        for key, value in pairs:
            assert key not in result
            result[key] = value
        return result

    def invalid_constant(unused):
        raise ValueError()

    def timestamp(value):
        assert type(value) is str
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        assert parsed.tzinfo is not None and parsed.utcoffset() == timezone.utc.utcoffset(parsed)
        assert started - 5 <= parsed.timestamp() <= ended + 5

    try:
        report = json.loads(output.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_constant)
        assert type(report) is dict and report["errors"] == []
        config, stats = report["config"], report["stats"]
        assert type(config) is dict and re.fullmatch(r"1\.[0-9]+\.[0-9]+", config["version"])
        assert type(stats) is dict
        timestamp(stats["startTime"])
        assert type(stats["duration"]) in (int, float) and math.isfinite(stats["duration"])
        assert 0 <= stats["duration"] <= (ended - started + 10) * 1000
        for key in ("expected", "skipped", "unexpected", "flaky"):
            assert type(stats[key]) is int and stats[key] >= 0
        assert stats["unexpected"] == stats["flaky"] == 0
        identities, passed = _browser_projects(config["projects"], selected_project)
        assert type(report["suites"]) is list
        pending = [(suite, 0) for suite in report["suites"]]
        suite_count = test_count = skipped = 0
        while pending:
            suite, depth = pending.pop()
            suite_count += 1
            assert type(suite) is dict and depth <= 32 and suite_count <= 10000
            children, specs = suite.get("suites", []), suite["specs"]
            assert type(children) is list and type(specs) is list
            pending.extend((child, depth + 1) for child in children)
            for spec in specs:
                assert type(spec) is dict and spec["ok"] is True and type(spec["tests"]) is list
                for test in spec["tests"]:
                    test_count += 1
                    assert type(test) is dict and test_count <= 50000
                    identity = test["projectId"]
                    assert identity in identities and test["projectName"] == identities[identity]
                    if selected_project is not None:
                        assert test["projectName"] == selected_project
                    assert test["expectedStatus"] in ("passed", "skipped")
                    assert test["status"] in ("expected", "skipped")
                    results = test["results"]
                    assert type(results) is list and len(results) <= 100
                    if selected_project is not None:
                        assert len(results) == 1
                    executed = False
                    for result in results:
                        assert type(result) is dict and result["status"] in ("passed", "skipped")
                        assert result["errors"] == [] and result.get("error") is None
                        if selected_project is not None:
                            assert type(result.get("retry", 0)) is int
                            assert result.get("retry", 0) == 0
                        timestamp(result["startTime"])
                        executed |= result["status"] == "passed"
                    if executed:
                        assert test["status"] == "expected" and test["expectedStatus"] == "passed"
                        passed[identity] += 1
                    else:
                        assert test["status"] == "skipped"
                        skipped += 1
        if selected_project is None:
            assert all(count > 0 for count in passed.values())
            assert sum(passed.values()) == stats["expected"] and skipped == stats["skipped"]
            return {identities[identity]: count for identity, count in passed.items()}
        selected_counts = {identities[identity]: count for identity, count in passed.items()
                           if identities[identity] == selected_project}
        assert len(selected_counts) == 1 and selected_counts[selected_project] > 0
        assert sum(passed.values()) == stats["expected"] and skipped == stats["skipped"]
        return selected_counts
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError, AssertionError):
        raise AssertionError("browser_result_invalid") from None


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
            command = ["node"]
            if os.name == "nt":
                command += ["--import", (root / "tools/node-test/no-net-use.mjs").resolve().as_uri()]
            command += [str(root / "node_modules/vitest/vitest.mjs"), "run",
                        "--configLoader", "runner", "--root", ".", "--environment", "jsdom",
                        "--pool=threads", "--maxWorkers=2"]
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
    # Absence is not evidence of completion; the caller records an incomplete FAIL.
    profile = one(profiles)
    cli = runtime_playwright_cli(root)
    entry = profile.parent / "qualification/run.mjs"
    build = profile.parent / "qualification/build.mjs"
    assert entry.is_file() and build.is_file() and not entry.is_symlink() and not build.is_symlink()
    assert capture.environment.get("CARGO_NET_OFFLINE") == "true"
    def compile_assets():
        linux_qualification.reset_output(root)
        capture.run(["node", str(build)], root, timeout=1800)
    stage("browser-build", compile_assets)
    # The private profile owns genuine assets/origin requirements; missing prerequisites
    # remain a real FAIL. Build output is captured separately from the JSON reporter;
    # the runtime-owned CLI avoids duplicate root/runtime Playwright instances.
    def qualify():
        started = time.time()
        output = capture.run(["node", str(cli), "test", "--config", str(profile), "--reporter=json", "--trace=off"], root, timeout=1800)
        browser_results(output, started, time.time())
    stage("browser-qualification", qualify)


def runtime_playwright_cli(root):
    cli = root / "runtime/node_modules/@playwright/test/cli.js"
    manifest = cli.parent / "package.json"
    assert manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size <= 65536
    def unique(pairs):
        result = {}
        for key, value in pairs:
            assert key not in result
            result[key] = value
        return result
    package = json.loads(manifest.read_text(), object_pairs_hook=unique)
    assert type(package) is dict and package["version"] == linux_qualification.PLAYWRIGHT
    return cli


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
