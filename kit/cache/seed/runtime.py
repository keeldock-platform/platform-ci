"""Consumer composition: exact-current authentication before decryption or source use."""

import hmac
import os
from pathlib import Path
import platform
import shutil

from . import admission, transport

NAMES = ("CORE_SEED_RECIPE", "CORE_SEED_SIGNING_KEY", "CORE_SEED_AGE_RECIPIENT",
         "CORE_SEED_KEY_HMAC", "CORE_SEED_AGE_IDENTITY", "CORE_SEED_IDENTITY",
         "CORE_SEED_CURRENT_POLICY")


def take(environment):
    return {name: environment.pop(name, "") for name in NAMES}


def state():
    return Path(os.environ["RUNNER_TEMP"]) / "unit-seed"


def prepare():
    os.umask(0o077)
    secrets = take(os.environ)
    policy = admission.policy(secrets.get("CORE_SEED_CURRENT_POLICY"))
    output = Path(os.environ["GITHUB_OUTPUT"])
    if policy["enabled"] is False:
        with output.open("a") as target:
            target.write("eligible=false\n")
        return
    venue = os.environ["VALIDATION_MACHINE"]
    if not admission.eligible(policy, venue):
        with output.open("a") as target:
            target.write("eligible=false\n")
        return
    entry = admission.authorize(policy, "consumer", venue)
    identity = admission.identity_for(secrets["CORE_SEED_IDENTITY"], venue)
    admission.bind(entry, identity, secrets["CORE_SEED_KEY_HMAC"])
    root = state()
    root.mkdir(mode=0o700)
    (root / "opaque").mkdir(mode=0o700)
    with output.open("a") as target:
        target.write("eligible=true\nkey=" + entry["key"] + "\n")


def restore(owner, capture, directory, secrets, control):
    policy = admission.policy(secrets.get("CORE_SEED_CURRENT_POLICY"))
    root = state()
    if not policy["enabled"] or not root.exists():
        admission.require(not root.exists())
        return
    venue = os.environ["VALIDATION_MACHINE"]
    entry = admission.authorize(policy, "consumer", venue)
    identity = admission.identity_for(secrets["CORE_SEED_IDENTITY"], venue)
    admission.bind(entry, identity, secrets["CORE_SEED_KEY_HMAC"])
    match = os.environ.get("SEED_MATCHED_KEY", "")
    admission.require(os.environ.get("SEED_CACHE_OUTCOME") == "success")
    if match == "":
        admission.require(not any((root / "opaque").iterdir()))
        owner.write(capture.directory / "seed.json", '{"state":"cold-miss"}')
        return
    admission.require(hmac.compare_digest(match, entry["key"]))
    ciphertext = transport.authenticate(capture, root / "opaque", entry, policy["allowed_signers"])
    capture.seed_age = owner.install_age(directory)
    vault = directory / "private/seed"
    control.call("private-dir", dict(path=str(vault)))
    capture.seed_vault, capture.seed_control = vault, control
    key = vault / "age-key"
    key.write_text(secrets["CORE_SEED_AGE_IDENTITY"])
    key.chmod(0o600)
    try:
        manifest = transport.decrypt(capture, vault, ciphertext, key, identity)
        admission.require(hmac.compare_digest(manifest["recipe_commitment"],
                                               entry["recipe_commitment"]))
        (vault / "binding.json").write_bytes(admission.canonical(manifest))
        (vault / "binding.json").chmod(0o600)
        control.call("private-tree", dict(path=str(vault)))
        capture.seed_policy = policy
        observed = dict(state="authenticated", current=entry, identity=identity)
        owner.write(capture.directory / "seed.json", admission.canonical(observed).decode())
    finally:
        key.unlink(missing_ok=True)


def observe(capture, identity, directory, venue):
    admission.require(identity["venue"] == venue and identity["system"] == platform.system()
        and identity["architecture"] == platform.machine()
        and identity["runner_image"] == os.environ.get("ImageVersion"))
    for name in ("cargo", "rustc"):
        actual = capture.run([name, "+1.99.1", "--version", "--verbose"], directory)
        admission.require(actual.decode().strip() == identity[name])


def attach(capture, project, directory, venue):
    root = getattr(capture, "seed_vault", None)
    if not isinstance(root, Path) or not (root / "binding.json").exists():
        return False
    value = admission.decode((root / "binding.json").read_bytes())
    identity = value["identity"]
    observe(capture, identity, directory, venue)
    builder = capture.seed_policy["producer"]["control_sha"]
    admission.require(identity["builder_control_sha"] == builder)
    registration = admission.decode((project / "ci/registration.json").read_bytes())
    admission.require(identity["repository_id"] == registration["source"]["id"])
    for name, digest in identity["locks"].items():
        path = project / name
        admission.require(not Path(name).is_absolute() and ".." not in Path(name).parts
            and path.resolve().is_relative_to(project) and not path.is_symlink()
            and admission.sha256(path) == digest)
    cargo = directory / "private/seed-cargo"
    cargo.mkdir(mode=0o700)
    registry = cargo / "registry/cache/index.crates.io-1949cf8c6b5b557f"
    registry.mkdir(parents=True, mode=0o700)
    for item in value["files"]:
        source = root / "extracted" / item["path"]
        admission.require(admission.sha256(source) == item["checksum"])
        target = registry / (item["package"] + "-" + item["version"] + ".crate")
        shutil.copyfile(source, target)
        target.chmod(0o600)
    capture.seed_control.call("private-tree", dict(path=str(cargo)))
    capture.environment["CARGO_HOME"] = str(cargo)
    capture.seed_attached = True
    return True


def cleanup(capture=None):
    vault = getattr(capture, "seed_vault", None)
    if isinstance(vault, Path) and vault.exists():
        shutil.rmtree(vault)
    if state().exists():
        shutil.rmtree(state())


if __name__ == "__main__":
    try:
        prepare()
    except Exception:
        print("SEED_SECURITY_STOP")
        raise SystemExit(1)
