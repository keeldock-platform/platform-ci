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
    "CAPTURE-INCOMPLETE": "CI",
    "CI-FAULT": "CI",
    "UNCOVERED-PACKAGE": "CI",
}


class Refused(Exception):
    def __init__(self, rule, text):
        super().__init__(text)
        self.rule = rule


def refuse(rule, text):
    raise Refused(rule, text)


def guard(source, system, faults=()):
    hosted = bool(os.environ.get("GITHUB_ACTIONS"))
    if hosted and any(os.environ.get(k) for k in ("KD_AGE", "KD_TEST_RECIPIENT")):
        refuse(7, "test override on hosted runner")
    if "refused-policy" in faults:
        refuse(4, "planted refusal")
    for key in ("ACTIONS_RUNNER_DEBUG", "ACTIONS_STEP_DEBUG", "RUNNER_DEBUG", "KD_DEBUG"):
        if os.environ.get(key, "").lower() in ("1", "true"):
            refuse(4, "debug logging is on")
    if source not in ("made-up", "private"):
        refuse(7, "unknown source")
    if source == "private":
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
        print(f"app-ci code=POLICY-REFUSED class=CI rule={error.rule}", flush=True)
        sys.exit(1)
