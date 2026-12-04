"""Standard tar inventory preflight, then safe tool extraction of authenticated crate archives."""

import hashlib
from pathlib import Path
import re
import tarfile

from .admission import canonical, decode, require, sha256

MAX_TAR = 1_000_000_000
MAX_FILE = 256_000_000
MAX_FILES = 20_001
NAME = re.compile(r"registry/[a-f0-9]{64}\.crate\Z")


def member_limit(member, index):
    require(index < MAX_FILES and member.isfile() and not member.issparse()
            and not member.pax_headers and member.mode & 0o7111 == 0)
    limit = 16_777_216 if index == 0 else MAX_FILE
    require(0 <= member.size <= limit and len(member.name) <= 128)
    return limit


def read_manifest(bundle, member, identity, limit):
    require(member.name == "manifest.json")
    raw = bundle.extractfile(member).read(limit + 1)
    value = decode(raw)
    require(canonical(value) == raw and set(value) ==
            {"schema", "identity", "recipe_commitment", "files"})
    require(value["schema"] == "seed-v1" and value["identity"] == identity)
    return value


def inventory(manifest):
    require(manifest is not None and 0 < len(manifest["files"]) < MAX_FILES)
    expected = {}
    for item in manifest["files"]:
        require(set(item) == {"path", "bytes", "sha256", "registry", "package", "version",
                              "checksum", "features"})
        require(item["path"] not in expected and item["registry"] == "crates.io"
                and item["sha256"] == item["checksum"]
                and item["path"] == "registry/" + item["checksum"] + ".crate")
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,200}", item["package"])
                and re.fullmatch(r"[A-Za-z0-9.+_-]{1,128}", item["version"]))
        require(type(item["features"]) is list and item["features"] ==
                sorted(set(item["features"])) and all(type(x) is str for x in item["features"]))
        expected[item["path"]] = (item["bytes"], item["sha256"])
    return expected


def inspect(path, identity):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_TAR)
    with tarfile.open(path, mode="r:") as bundle:
        manifest, observed, size = None, {}, 0
        for index, member in enumerate(bundle):
            limit = member_limit(member, index)
            if index == 0:
                manifest = read_manifest(bundle, member, identity, limit)
                continue
            require(NAME.fullmatch(member.name) and member.name not in observed)
            size += member.size
            require(size <= MAX_TAR)
            digest = hashlib.sha256()
            stream = bundle.extractfile(member)
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            observed[member.name] = (member.size, digest.hexdigest())
        end = bundle.offset
    with path.open("rb") as stream:
        stream.seek(end)
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            require(not any(chunk))
    require(inventory(manifest) == observed)
    return manifest


def extract(capture, path, target, identity):
    manifest = inspect(path, identity)
    target.mkdir(mode=0o700)
    (target / "registry").mkdir(mode=0o700)
    capture.run(["tar", "-xf", str(path), "-C", str(target), "--no-same-owner",
                 "--no-same-permissions"], path.parent, timeout=120)
    require({str(item.relative_to(target)).replace("\\", "/") for item in target.rglob("*")
             if item.is_file()} == {"manifest.json", *(x["path"] for x in manifest["files"])})
    for item in manifest["files"]:
        file = target / item["path"]
        require(not file.is_symlink() and file.stat().st_size == item["bytes"]
                and sha256(file) == item["sha256"])
    return manifest
