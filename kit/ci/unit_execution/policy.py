"""Trusted native policy; descriptor validation remains with the canonical catalogue."""

from dataclasses import dataclass
from pathlib import PurePosixPath

from kit.ci.unit_results.manifest import validate
from kit.ci.unit_results.matrix import resolve_row
from .cwd import bind

NATIVE = frozenset(("linux-debian", "linux-arch", "macos-arm64", "macos-x64",
                    "windows-x64", "windows-arm64", "server-linux-x64",
                    "server-linux-arm64", "ios-simulator", "android-emulator"))
PROFILES = frozenset(("rust", "native-app"))


@dataclass(frozen=True, repr=False)
class Budget:
    """Catalogue-derived limits intersected with reviewed control policy, never job outputs."""

    seconds: int
    weight: int = 1
    exclusive: tuple = ()
    profile: str = "rust"


@dataclass(frozen=True, repr=False)
class Request:
    """Private request bound to independently supplied current run authority."""

    manifest: object
    identity: dict
    digest: str
    batch: str
    platform: str
    row: dict


def command(project, value):
    """Defend the execution boundary without replacing catalogue semantic validation."""
    if type(value) is not dict or not {"cwd", "argv"} <= set(value):
        raise ValueError("unit-command")
    if set(value) - {"cwd", "argv", "timeout_seconds"}:
        raise ValueError("unit-command")
    cwd, argv = value["cwd"], value["argv"]
    if (type(cwd) is not str or not cwd or "\\" in cwd or ":" in cwd
            or PurePosixPath(cwd).is_absolute() or ".." in PurePosixPath(cwd).parts):
        raise ValueError("unit-cwd")
    path = project
    for part in PurePosixPath(cwd).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("unit-cwd")
    if project.is_symlink() or not path.is_dir() or not path.resolve().is_relative_to(project):
        raise ValueError("unit-cwd")
    if (type(argv) is not list or not 0 < len(argv) <= 256
            or any(type(arg) is not str or not arg or "\x00" in arg for arg in argv)):
        raise ValueError("unit-command")
    seconds = value.get("timeout_seconds")
    if seconds is not None and (type(seconds) is not int or not 1 <= seconds <= 21600):
        raise ValueError("unit-command-timeout")
    return list(argv), path, seconds


def selected(request, project, budgets, capacity):
    """Resolve only an authenticated opaque batch and validate all work before provisioning."""
    validate(request.manifest, request.identity, request.digest)
    if request.platform not in NATIVE or type(capacity) is not int or capacity < 1:
        raise ValueError("unit-native-venue")
    if (type(request.row) is not dict or request.row.get("slot") != request.batch
            or request.row.get("platform") != request.platform):
        raise ValueError("unit-matrix-row")
    entries = resolve_row(request.manifest, request.row, request.digest)
    work = []
    for slot, entry in entries:
        if entry["Platform"] != request.platform:
            raise ValueError("unit-native-venue")
        budget = budgets.get(slot)
        if type(budget) is not Budget:
            raise ValueError("unit-budget")
        check_budget(budget, capacity)
        commands = []
        for value in entry["Commands"]:
            argv, path, seconds = command(project, value)
            directory = bind(project, path.relative_to(project))
            commands.append((argv, directory, seconds))
        work.append((slot, budget, commands))
    return work


def check_budget(budget, capacity):
    """Serial packs reserve every exclusive resource until owned command cleanup finishes."""
    if (type(budget.seconds) is not int or not 1 <= budget.seconds <= 21600
            or type(budget.weight) is not int or not 1 <= budget.weight <= capacity
            or budget.profile not in PROFILES or type(budget.exclusive) is not tuple
            or len(budget.exclusive) > 32
            or any(type(group) is not str or not group for group in budget.exclusive)):
        raise ValueError("unit-budget")
