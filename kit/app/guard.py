#!/usr/bin/env python3
"""Pre-credential admission guard and fixed public vocabulary."""
import json
import os
import re
import sys
import urllib.request

REPOSITORY = "keeldock-platform/platform-ci"
OWNER_ID = 36836206
CODES = {
    "OK": "APP",
    "COMPILE": "APP",
    "TEST-FAILED": "APP",
    "TEST-CRASHED": "APP",
    "TEST-TIMEOUT": "APP",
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
    "CAPTURE-INCOMPLETE": "CI",
    "CI-FAULT": "CI",
    "UNCOVERED-PACKAGE": "CI",
}
STAGES = ("acquire", "report")
SYSTEMS = ("linux", "windows", "macos", "ios", "android")
_WORDS = set(CODES) | set(CODES.values()) | set(STAGES) | set(SYSTEMS) | {"none", "made-up", "private"}
_FIELDS = ("code", "class", "rule", "stage", "system", "ran", "not_run", "failed", "source")
_AREA_ID = re.compile(r"a[0-9]{2}\Z")


class Refused(Exception):
    def __init__(self, rule, text):
        super().__init__(text)
        self.rule = rule


def refuse(rule, text):
    raise Refused(rule, text)


def _valid_areas(value):
    if value == "none":
        return True
    parts = value.split(",") if isinstance(value, str) else []
    return bool(parts) and all(_AREA_ID.fullmatch(p) for p in parts)


def line(fields):
    if set(fields) - set(_FIELDS):
        return "app-ci code=POLICY-REFUSED class=CI rule=8"
    words = []
    for key in _FIELDS:
        if key not in fields:
            continue
        value = fields[key]
        if key in ("ran", "not_run"):
            allowed = isinstance(value, str) and _valid_areas(value)
        else:
            allowed = type(value) is int or (type(value) is str and value in _WORDS)
        if not allowed:
            return "app-ci code=POLICY-REFUSED class=CI rule=8"
        words.append(f"{key}={value}")
    return "app-ci " + " ".join(words)


def guard(source, system, faults=()):
    hosted = bool(os.environ.get("GITHUB_ACTIONS"))
    if hosted and any(os.environ.get(k) for k in ("KD_AGE", "KD_TEST_RECIPIENT")):
        refuse(7, "test override on hosted runner")
    if "refused-policy" in faults:
        refuse(4, "planted refusal")
    for key in ("ACTIONS_RUNNER_DEBUG", "ACTIONS_STEP_DEBUG", "RUNNER_DEBUG"):
        if os.environ.get(key, "").lower() in ("1", "true"):
            refuse(4, "debug logging is on")
    if source not in ("made-up", "private"):
        refuse(7, "unknown source")
    if source == "private":
        if os.environ.get("KD_MODE") not in (None, "cases"):
            refuse(7, "only reviewed restricted cases are enabled for private source")
        if system in ("ios", "android"):
            refuse(9, "mobile source deferred")
        if not hosted:
            refuse(10, "private source requires hosted custody")
        if os.environ.get("APP_SOURCE_RISK_ACCEPTED") != "accepted-v1":
            refuse(11, "risk acceptance absent")
        if os.environ.get("APP_PUBLIC_PROOF") != "reviewed-v1":
            refuse(11, "public proof absent")
        if os.environ.get("GITHUB_ACTOR_ID") != str(OWNER_ID):
            refuse(10, "actor id differs")
        actor = os.environ.get("GITHUB_TRIGGERING_ACTOR", "")
        if not re.fullmatch(r"[A-Za-z0-9-]{1,39}", actor):
            refuse(10, "triggering actor absent")
        with urllib.request.urlopen("https://api.github.com/users/" + actor, timeout=30) as response:
            if json.load(response).get("id") != OWNER_ID:
                refuse(10, "triggering actor id differs")
        if os.environ.get("GITHUB_REPOSITORY") != REPOSITORY:
            refuse(1, "wrong repository")
        if os.environ.get("GITHUB_REF") != "refs/heads/main":
            refuse(2, "wrong branch")
        if os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch":
            refuse(3, "wrong event")


if __name__ == "__main__":
    try:
        src = os.environ.get("KD_SOURCE", "made-up")
        faults = os.environ.get("KD_FAULTS", "").split() if src == "made-up" else ()
        guard(src, os.environ["KD_SYSTEM"], faults)
    except Refused as error:
        print("::error::" + line(dict(code="POLICY-REFUSED", rule=error.rule, **{"class": "CI"})), flush=True)
        sys.exit(1)
