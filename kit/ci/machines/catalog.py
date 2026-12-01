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
    'fedora': (
        'fedora@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c'),
    'arch': (
        'archlinux@sha256:2c5ac1ad1892a11f26b77c0de62d15556ab4b11e97c166db9706f13e35ab77a7'),
    'debian': (
        'debian@sha256:a32b8984739287d78c4783b0825bdaaad187d157b16a98e0c0c5e5f2675d81fa'),
    'opensuse': (
        'opensuse/tumbleweed@sha256:670eaf470b0e85b7bd7f9d45689b11b024c669a20f131be69aa14b8c5bbccd0f'),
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


def native_matrix(platforms):
    """Filter literal-container jobs out without changing remaining matrix identities."""
    value = matrix(platforms)
    if "runner" in value:
        return value
    rows = [row for row in value["include"] if row["machine"] not in CONTAINERS]
    # A skipped matrix job still receives a well-formed, fixed matrix.
    return {"include": rows} if rows else {"runner": [DEFAULTS["linux"]]}


def has_native(platforms):
    return any(item not in CONTAINERS for item in platforms)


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
