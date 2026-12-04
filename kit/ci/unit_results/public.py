"""Necessary public completeness only; this module never authorises admission."""

import re

from .manifest import FULL, PLATFORMS, canonical

FIELDS = frozenset(("source_sha", "base_sha", "control_sha", "run_id", "attempt",
                    "manifest_sha256"))


def binding(value):
    if type(value) is not dict or set(value) != FIELDS:
        raise ValueError("unit-public-binding")
    for name in ("source_sha", "base_sha", "control_sha", "manifest_sha256"):
        length = 64 if name == "manifest_sha256" else 40
        if type(value[name]) is not str or not re.fullmatch(f"[a-f0-9]{{{length}}}", value[name]):
            raise ValueError("unit-public-binding")
    if (type(value["run_id"]) is not str or not re.fullmatch(r"[1-9][0-9]{0,18}", value["run_id"])
            or type(value["attempt"]) is not int or value["attempt"] < 1):
        raise ValueError("unit-public-binding")


def verify(matrix, receipts, current, needs):
    """Require one exact successful batch receipt; private unit completeness is checked locally.

    Inputs must come from the current provider-bound run and its public plan, never a candidate
    file. This verdict is only necessary: encrypted envelopes and canonical admission still gate.
    """
    binding(current)
    if (type(matrix) is not dict or set(matrix) != {"include"}
            or type(matrix["include"]) is not list or not 0 < len(matrix["include"]) <= 248
            or type(receipts) is not list or len(receipts) != len(matrix["include"])
            or needs != {"preflight": "success", "plan": "success", "shared": "success"}):
        raise ValueError("unit-public-completeness")
    canonical(receipts)
    expected = {}
    for row in matrix["include"]:
        if (type(row) is not dict or not {"slot", "platform", "batch_size"} <= set(row)
                or set(row) - {"slot", "platform", "batch_size", "venue", "execution"}
                or type(row["slot"]) is not str or not re.fullmatch(r"b[0-9]{5}", row["slot"])
                or row["slot"] in expected or type(row["platform"]) is not str
                or row["platform"] not in PLATFORMS
                or type(row["batch_size"]) is not int or not 1 <= row["batch_size"] <= 256):
            raise ValueError("unit-public-row")
        if "venue" in row and row["venue"] not in FULL:
            raise ValueError("unit-public-row")
        executions = ("shared", "portable", "native", "browser")
        if "execution" in row and row["execution"] not in executions:
            raise ValueError("unit-public-row")
        expected[row["slot"]] = row
    seen = set()
    for receipt in receipts:
        if (type(receipt) is not dict or set(receipt) != {"binding", "row", "outcome"}
                or canonical(receipt["binding"]) != canonical(current)
                or receipt["outcome"] != "success"
                or type(receipt["row"]) is not dict):
            raise ValueError("unit-public-receipt")
        row = receipt["row"]
        slot = row.get("slot")
        if (type(slot) is not str or slot in seen
                or canonical(expected.get(slot)) != canonical(row)):
            raise ValueError("unit-public-receipt")
        seen.add(slot)
