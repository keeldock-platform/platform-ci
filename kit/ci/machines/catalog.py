"""Public, fixed machine identities; the default run admits all twelve machines.

DEFAULTS is the original three-machine set. An explicit selection of exactly that set
(or any other subset) is a DIAGNOSTIC run; only the complete FULL list admits.
"""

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
FULL = tuple(DEFAULTS | EXTRA)
# Minutes per job, sized at >= 2.5x the longest measured run for that machine class
# (measured 2026-12-01: Linux 21, Windows 47, macOS 29 source; hosted synthetic 3-8) and
# far below GitHub's six-hour hosted limit. macOS jobs queue; timeouts never count queue time.
TIMEOUTS = {
    "linux": (60, 30), "windows": (120, 30), "macos": (90, 30),
    "windows-arm": (120, 30), "linux-arm": (60, 30), "macos-intel": (90, 30),
    "fedora": (75, 30), "arch": (75, 30), "debian": (75, 30), "opensuse": (75, 30),
    "ios": (90, 45), "android": (90, 45),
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


def is_full(platforms):
    """Only the complete machine list admits; every other selection is diagnostic."""
    return list(platforms) == list(FULL)


def rows(platforms):
    """One row per selected machine; original three-only subsets keep runner-only identities."""
    legacy = all(item in DEFAULTS for item in platforms)
    result = []
    for item in platforms:
        source, synthetic = TIMEOUTS[item]
        row = dict(runner=(DEFAULTS | EXTRA)[item], source_timeout=source,
                   synthetic_timeout=synthetic)
        if not legacy:
            row.update(machine=item, container=container(item))
        result.append(row)
    return result


def matrix(platforms):
    return {"include": rows(platforms)}


def is_macos(row):
    return row["runner"].startswith("macos-")


def _group(platforms, wanted):
    chosen = [row for row in rows(platforms)
              if (row.get("machine") or "") not in CONTAINERS and is_macos(row) == wanted]
    # A skipped matrix job still receives a well-formed, fixed matrix.
    return {"include": chosen or [dict(runner=DEFAULTS["linux"], source_timeout=1,
                                        synthetic_timeout=1)]}


def native_matrix(platforms):
    """Non-macOS hosted machines; literal-container jobs are filtered out unchanged."""
    return _group(platforms, False)


def macos_matrix(platforms):
    """macOS-hosted machines run in their own serial job so scarce capacity queues."""
    return _group(platforms, True)


def has_native(platforms):
    return any(item not in CONTAINERS and not is_macos(row)
               for item, row in zip(platforms, rows(platforms)))


def has_macos(platforms):
    return any(is_macos(row) for row in rows(platforms))


def job_identities(platforms):
    """Match the workflow's matrix.machine || matrix.runner expression exactly."""
    return {row.get("machine") or row["runner"] for row in rows(platforms)}


def selected(selection, environment):
    machine = environment.get("VALIDATION_MACHINE", "")
    if machine:
        if machine not in FULL or machine not in selection["platforms"]:
            raise ValueError("machine-selection")
        if machine in EXTRA:
            return machine
    if any(item in EXTRA for item in selection["platforms"]) and not machine:
        raise ValueError("machine-selection-required")
    return ""
