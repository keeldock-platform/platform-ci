"""Preserve cargo-fmt --all coverage without Windows' expanded argv overflow."""

import json
from pathlib import Path
import platform
import subprocess
import time

PREFIX = ["rustfmt", "+1.99.1", "--check", "--edition"]
MAX_UNITS = 16000
MAX_TARGETS = 32


def inventory(capture, cwd, remaining):
    pending, visited, targets = [cwd / "Cargo.toml"], set(), {}
    while pending:
        manifest = pending.pop().resolve()
        if manifest in visited:
            continue
        visited.add(manifest)
        assert len(visited) <= 4096
        metadata = json.loads(capture.run(
            ["cargo", "+1.99.1", "metadata", "--locked", "--offline", "--no-deps",
             "--format-version=1", "--manifest-path", str(manifest)], cwd,
            timeout=remaining()))
        packages = metadata["packages"]
        assert packages
        visited.update(Path(package["manifest_path"]).resolve() for package in packages)
        for package in packages:
            for target in package["targets"]:
                path = Path(target["src_path"]).resolve()
                edition = target["edition"]
                assert edition in ("2015", "2018", "2021", "2024")
                assert path not in targets or targets[path] == edition
                targets[path] = edition
            pending.extend(Path(dependency["path"]) / "Cargo.toml"
                           for dependency in package["dependencies"] if dependency.get("path"))
        assert len(targets) <= 100000
    assert targets
    return sorted((edition, str(path)) for path, edition in targets.items())


def units(argv):
    # CreateProcess counts UTF-16 code units including quoting and its terminator.
    return len(subprocess.list2cmdline(argv).encode("utf-16-le")) // 2 + 1


def groups(targets):
    command, edition = [], None
    for current, path in targets:
        if command and (current != edition or len(command) - len(PREFIX) - 1 >= MAX_TARGETS
                        or units([*command, path]) > MAX_UNITS):
            yield command
            command = []
        if not command:
            command, edition = [*PREFIX, current], current
        command.append(path)
        assert units(command) <= MAX_UNITS
    if command:
        yield command


def check(capture, cwd):
    if platform.system() != "Windows":
        return capture.run(["cargo", "+1.99.1", "fmt", "--all", "--check"], cwd, timeout=1800)
    deadline = time.monotonic() + 1800

    def remaining():
        value = deadline - time.monotonic()
        assert value > 0
        return value

    targets = inventory(capture, cwd, remaining)
    failed = False
    for argv in groups(targets):
        timeout = remaining()
        try:
            capture.run(argv, cwd, timeout=timeout)
        except AssertionError:
            if capture.records and capture.records[-1].get("cause"):
                raise
            failed = True
    assert not failed
