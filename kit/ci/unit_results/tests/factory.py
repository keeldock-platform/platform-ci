"""Synthetic canonical owner fixtures; no source commands are executed."""

import copy
import json
from pathlib import Path

from kit.ci.unit_results import manifest as manifests

HERE = Path(__file__).resolve().parent
OWNER_FIXTURES = HERE.parents[1] / "units" / "tests" / "fixtures"


def identity():
    return json.loads((HERE / "fixtures" / "identity.json").read_text())


def plan(count=1, platform="linux-debian"):
    value = json.loads((OWNER_FIXTURES / "plan.json").read_text())
    prototype = value["Selected"][0]
    value["Selected"] = []
    for index in range(count):
        entry = copy.deepcopy(prototype)
        entry.update(ID=f"sample-{index}-unit@{platform}", Unit=f"sample-{index}",
                     Platform=platform)
        value["Selected"].append(entry)
    value["Packs"] = [{"Platform": platform, "Units": copy.deepcopy(value["Selected"])}]
    return value


def classification(kind="work"):
    return {"kind": kind, "history_complete": True, "paths_verified": True}


def manifest(count=1, platform="linux-debian"):
    return manifests.build(plan(count, platform), identity(), classification())


def results(expected):
    prototype = json.loads((OWNER_FIXTURES / "result.json").read_text())
    records = []
    entries = expected.data()["plan"]["Selected"]
    for index, entry in enumerate(entries):
        result = copy.deepcopy(prototype)
        result.update(command="run", state="passed", admission_eligible=True,
                      identity=expected.data()["identity"],
                      work=manifests.work_binding(expected, f"s{index:05d}"))
        result["coverage"] = {"expected_platforms": [entry["Platform"]],
                              "completed_platforms": [entry["Platform"]]}
        stage = {"platform": entry["Platform"], "state": "passed", "failure_class": None,
                 "started_at": None, "completed_at": None}
        result["stages"] = [dict(stage, slot=slot) for slot in ("checks", "cleanup", "finalizer")]
        records.append(result)
    return records


def needs(expected):
    names = {"preflight", "plan", "shared"}
    names.update(f'executor-{e["Platform"]}' for e in expected.data()["plan"]["Selected"])
    return {name: {"result": "success"} for name in names}
