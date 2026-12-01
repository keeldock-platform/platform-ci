"""Read bounded private target data only from the acquired, verified source tree."""

import json
import os
import re
import stat

from diagnostic.selection import TARGET_ID

LIMIT = 65536
CRATE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
TEST = re.compile(r"[a-z0-9_]{1,64}")


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("diagnostic-map")
        result[key] = value
    return result


def ordinary(path, directory=False):
    metadata = path.lstat()
    reparse = getattr(metadata, "st_file_attributes", 0) & 0x400
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if reparse or not expected(metadata.st_mode):
        raise ValueError("diagnostic-map")
    return metadata


def read(project):
    """Fixed path, no links/reparse points, bounded regular file, duplicate-free JSON."""
    try:
        ordinary(project, directory=True)
        ordinary(project / "ci", directory=True)
        path = project / "ci/diagnostic-targets.json"
        before = ordinary(path)
        flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0)
                 | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(os.open(path, flags), "rb") as source:
            opened = os.fstat(source.fileno())
            if (not stat.S_ISREG(opened.st_mode) or opened.st_size > LIMIT
                    or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)):
                raise ValueError("diagnostic-map")
            payload = source.read(LIMIT + 1)
        if len(payload) > LIMIT:
            raise ValueError("diagnostic-map")
        return decode(payload)
    except Exception:
        raise ValueError("diagnostic-map") from None


def entry(value):
    if type(value) is not dict or value.get("kind") not in ("package", "lib", "test"):
        raise ValueError("diagnostic-map")
    fields = {"workspace", "crate", "kind"}
    if value["kind"] == "test":
        fields.add("name")
    if (set(value) != fields or value["workspace"] not in ("root", "runtime")
            or type(value["crate"]) is not str or CRATE.fullmatch(value["crate"]) is None):
        raise ValueError("diagnostic-map")
    args = []
    if value["kind"] == "lib":
        args = ["--lib"]
    elif value["kind"] == "test":
        if type(value["name"]) is not str or TEST.fullmatch(value["name"]) is None:
            raise ValueError("diagnostic-map")
        args = ["--test", value["name"]]
    return {"workspace": value["workspace"], "crate": value["crate"], "args": args}


def decode(payload):
    data = json.loads(payload.decode("utf-8"), object_pairs_hook=unique)
    if (type(data) is not dict or set(data) != {"schema_version", "targets"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or type(data["targets"]) is not dict or not 1 <= len(data["targets"]) <= 100):
        raise ValueError("diagnostic-map")
    result = {}
    for key, value in data["targets"].items():
        if TARGET_ID.fullmatch(key) is None:
            raise ValueError("diagnostic-map")
        result[key] = entry(value)
    return result


def resolve(project, selection, capture):
    """Called inside fixed-label stage handling after verified acquisition succeeds."""
    mapping = read(project)
    targets = []
    for target_id in selection["target_ids"]:
        if target_id not in mapping:
            raise ValueError("diagnostic-id-" + target_id)
        targets.append(mapping[target_id])
    selection["targets"] = targets
    (capture.directory / "diagnostic-targets.json").write_text(json.dumps({
        "target_ids": selection["target_ids"], "targets": targets}), encoding="utf-8")
