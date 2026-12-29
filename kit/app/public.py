"""The only writer of public output, the result codes and the refusal rules."""
import hashlib
import os
from pathlib import Path
import re

REPOSITORY = "keeldock-platform/platform-ci"

CODES = {
    "CAPTURE-INCOMPLETE": "CI",
    "OK": "APP",
    "COMPILE": "APP",
    "TEST-FAILED": "APP",
    "TEST-CRASHED": "APP",
    "TEST-TIMEOUT": "APP",
    "STEP-FAILED": "APP",
    "SETUP-TOOLCHAIN": "MACHINE",
    "DEPENDENCY-FETCH": "MACHINE",
    "MISSING-PACKAGE": "MACHINE",
    "DISK-FULL": "MACHINE",
    "OUT-OF-MEMORY": "MACHINE",
    "RUNNER-LOST": "MACHINE",
    "SOURCE-FETCH": "CI",
    "SEAL-FAILED": "CI",
    "POLICY-REFUSED": "CI",
    "TIMEOUT": "CI",
    "CI-FAULT": "CI",
}

RULES = {
    1: "A run that reads private source starts only from the CI repository itself",
    2: "A run that reads private source starts only from its main branch",
    3: "A run that reads private source is started by hand",
    4: "Debug logging is off, because it prints the environment",
    5: "Every source revision is a full 40 character commit id",
    6: "Each source repository has the pinned id and name and is not a fork",
    7: "Local test overrides are never set on a hosted runner",
    8: "Public output uses the fixed vocabulary only",
    10: "Only the fixed numeric owner id may dispatch and rerun private jobs",
    11: "The owner must accept the documented source execution risk in the protected environment",
    12: "The complete census and selected programs must be valid and nonempty",
    9: "Phone steps are listed in the settings file of the source",
}

STAGES = ("fetch", "prepare", "batch", "rest", "report")
SYSTEMS = ("linux", "windows", "macos", "ios", "android")
_WORDS = set(CODES) | set(CODES.values()) | set(STAGES) | set(SYSTEMS) | {"none", "made-up", "private"}
_FIELDS = ("code", "class", "rule", "stage", "system", "part", "of", "seq", "programs", "total",
           "passed", "failed", "skipped", "left", "seconds", "count", "source", "id")
_PROGRAM_ID = re.compile(r"u[0-9]{4}\Z")
_fd = None


class Refused(Exception):
    def __init__(self, rule, found, mend):
        super().__init__("rule %d: %s | found: %s | mend: %s" % (rule, RULES[rule], found, mend))
        self.rule = rule


def redirect(log_path):
    """Keep one private handle to the public log and send everything else to a sealed file."""
    global _fd
    if _fd is None:
        _fd = os.dup(1)
    log = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.dup2(log, 1)
    os.dup2(log, 2)
    os.close(log)


def line(fields):
    words = []
    for key in _FIELDS:
        if key not in fields:
            continue
        value = fields[key]
        allowed = (type(value) is int or
                   (type(value) is str and (value in _WORDS or (key == "id" and _PROGRAM_ID.match(value)))))
        if not allowed:
            return "app-ci code=POLICY-REFUSED class=CI rule=8"
        words.append("%s=%s" % (key, value))
    if set(fields) - set(_FIELDS):
        return "app-ci code=POLICY-REFUSED class=CI rule=8"
    return "app-ci " + " ".join(words)


def say(**fields):
    text = line(fields)
    if fields.get("code", "OK") != "OK":
        text = "::error::" + text
    os.write(_fd if _fd is not None else 1, (text + "\n").encode("ascii"))


def summary(rows, evidence):
    payload = "".join("    %s\n" % line(row) for row in rows).encode("ascii")
    directory = Path(evidence)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "summary-status.txt").write_text("pending\n", encoding="ascii")
    (directory / "summary.txt").write_bytes(payload)
    (directory / "summary.sha256").write_text(hashlib.sha256(payload).hexdigest() + "\n", encoding="ascii")
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if os.environ.get("GITHUB_ACTIONS") and not target:
        raise RuntimeError("summary command file unavailable")
    if target:
        path = Path(target)
        if path.exists() and path.read_bytes():
            raise RuntimeError("unexpected pre-existing summary text")
        path.write_bytes(payload)
        if path.read_bytes() != payload:
            raise RuntimeError("summary readback differs")
    (directory / "summary-status.txt").write_text("written\n" if target else "local\n", encoding="ascii")


def refuse(rule, found, mend):
    raise Refused(rule, found, mend)
