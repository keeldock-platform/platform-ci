"""Source-free Cargo fetch: checksum verification and registry archives only, never Cargo home."""

import json
from pathlib import Path
import shutil
import tomllib
import sys

from kit.cache.policy import project_public_locks
from .admission import canonical, require, sha256


def prepare(recipe, state):
    require(set(recipe) == {"identity", "lock", "packages"})
    projection = project_public_locks(cargo_lock=recipe["lock"])
    require(bool(projection.records))
    locked = tomllib.loads(recipe["lock"])
    require(all(item.get("source") == "registry+https://github.com/rust-lang/crates.io-index"
                or item.get("source") == "registry+https://index.crates.io/"
                or item["name"] == "seed-root" and not item.get("source")
                for item in locked["package"]))
    scope = state / "recipe"
    scope.mkdir(mode=0o700)
    (scope / "src").mkdir(mode=0o700)
    (scope / "src/lib.rs").write_text("")
    records = {(x.package, x.version, x.digest_value) for x in projection.records}
    require(len(recipe["packages"]) == len(records))
    dependencies, files = [], []
    for index, item in enumerate(recipe["packages"]):
        require(set(item) == {"package", "version", "checksum", "features"}
                and (item["package"], item["version"], item["checksum"]) in records)
        require(item["features"] == sorted(set(item["features"]))
                and all(type(x) is str and x.isascii() for x in item["features"]))
        fields = ["package = " + json.dumps(item["package"]),
                  "version = " + json.dumps("=" + item["version"]),
                  "features = " + json.dumps(item["features"]), "default-features = false"]
        dependencies.append("seed" + str(index) + " = { " + ", ".join(fields) + " }")
        files.append(dict(item, path="registry/" + item["checksum"] + ".crate",
                          sha256=item["checksum"], registry="crates.io"))
    require(len({(x["package"], x["version"]) for x in files}) == len(records))
    (scope / "Cargo.toml").write_text('[package]\nname="seed-root"\nversion="0.0.0"\n'
        'edition="2021"\n[workspace]\n[dependencies]\n' + "\n".join(dependencies) + "\n")
    (scope / "Cargo.lock").write_text(recipe["lock"])
    return scope, files


def fetch(capture, state, recipe):
    scope, files = prepare(recipe, state)
    home, cargo = state / "fetch-home", state / "fetch-cargo"
    home.mkdir(mode=0o700)
    cargo.mkdir(mode=0o700)
    capture.run([sys.executable, str(Path(__file__).with_name("fetch_child.py")),
                 str(home), str(cargo)], scope, timeout=1200)
    staging = state / "staging"
    staging.mkdir(mode=0o700)
    (staging / "registry").mkdir(mode=0o700)
    for item in files:
        name = item["package"] + "-" + item["version"] + ".crate"
        found = list((cargo / "registry/cache").glob("*/" + name))
        require(len(found) == 1 and not found[0].is_symlink() and found[0].is_file()
                and found[0].stat().st_size <= 256_000_000
                and sha256(found[0]) == item["checksum"])
        item["bytes"] = found[0].stat().st_size
        shutil.copyfile(found[0], staging / item["path"])
        (staging / item["path"]).chmod(0o600)
    return staging, files
