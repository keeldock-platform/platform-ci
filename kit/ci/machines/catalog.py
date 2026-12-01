"""Public, fixed machine identities; default admission remains the original three."""

DEFAULTS = {"linux": "ubuntu-24.04", "windows": "windows-2025", "macos": "macos-15"}
EXTRA = {
    "windows-arm": "windows-11-arm",
    "linux-arm": "ubuntu-24.04-arm",
    "macos-intel": "macos-15-intel",
    "fedora": "ubuntu-24.04",
    "arch": "ubuntu-24.04",
    "debian": "ubuntu-24.04",
    "opensuse": "ubuntu-24.04",
    "ios": "macos-15",
    "android": "ubuntu-24.04",
}
CONTAINERS = {
    "fedora": "fedora:latest", "arch": "archlinux:latest",
    "debian": "debian:stable", "opensuse": "opensuse/tumbleweed:latest",
}


def container(machine):
    if machine not in CONTAINERS:
        return ""
    return dict(image=CONTAINERS[machine], options="--init", env={
        "HOME": "/root", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})


def matrix(platforms):
    if all(item in DEFAULTS for item in platforms):
        return {"runner": [DEFAULTS[item] for item in platforms]}
    return {"include": [dict(runner=(DEFAULTS | EXTRA)[item], machine=item,
                             container=container(item)) for item in platforms]}


def job_identities(platforms):
    """Match the workflow's matrix.machine || matrix.runner expression exactly."""
    value = matrix(platforms)
    rows = value.get("include", [{"runner": runner} for runner in value.get("runner", [])])
    return {row.get("machine") or row["runner"] for row in rows}


def selected(selection, environment):
    machine = environment.get("VALIDATION_MACHINE", "")
    if machine:
        if machine not in (DEFAULTS | EXTRA) or machine not in selection["platforms"]:
            raise ValueError("machine-selection")
        if machine in EXTRA:
            return machine
    if any(item in EXTRA for item in selection["platforms"]) and not machine:
        raise ValueError("machine-selection-required")
    return ""
