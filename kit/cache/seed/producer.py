"""Single source-free producer composition; all subprocess output stays in owner Capture."""

import hmac
import os
import re
from pathlib import Path
import shutil

from . import admission, fetch, transport


def produce(owner, capture, state, secrets, venue):
    from kit.ci.unit_execution.context import venue_current
    venue_current(venue)
    policy = admission.policy(secrets.get("CORE_SEED_CURRENT_POLICY"))
    entry = admission.authorize(policy, "producer", venue)
    admission.require(bool(re.fullmatch(r"[a-f0-9]{32}", os.environ.get("SEED_RECIPE_ID", "")))
        and bool(os.environ.get("REVIEWED_SEED_RECIPE_ID"))
        and hmac.compare_digest(os.environ.get("SEED_RECIPE_ID", ""),
                                os.environ["REVIEWED_SEED_RECIPE_ID"]))
    recipe = admission.decode(secrets["CORE_SEED_RECIPE"].encode())
    admission.require(recipe["identity"]["venue"] == venue)
    admission.require(recipe["identity"]["builder_control_sha"] == os.environ["GITHUB_SHA"])
    admission.bind(entry, recipe["identity"], secrets["CORE_SEED_KEY_HMAC"])
    commitment = admission.commitment(secrets["CORE_SEED_KEY_HMAC"],
                                      b"keeldock/seed/recipe/v1", recipe)
    admission.require(hmac.compare_digest(commitment, entry["recipe_commitment"]))
    capture.seed_age = owner.install_age(state)
    capture.run(["rustup", "toolchain", "install", "1.99.1", "--profile", "minimal"],
                state, timeout=900)
    from .runtime import observe
    observe(capture, recipe["identity"], state, venue)
    staging, files = fetch.fetch(capture, state, recipe)
    manifest = dict(schema="seed-v1", identity=recipe["identity"],
                    recipe_commitment=commitment, files=files)
    owner.write(capture.directory / "seed-manifest.json", admission.canonical(manifest).decode())
    (staging / "manifest.json").write_bytes(admission.canonical(manifest))
    (staging / "manifest.json").chmod(0o600)
    ciphertext = transport.encrypt(capture, state, staging, secrets["CORE_SEED_AGE_RECIPIENT"])
    key = state / "producer-key"
    key.write_text(secrets["CORE_SEED_SIGNING_KEY"])
    key.chmod(0o600)
    try:
        signature = transport.sign(capture, ciphertext, key)
        verified = dict(entry, ciphertext_bytes=ciphertext.stat().st_size,
                        ciphertext_sha256=admission.sha256(ciphertext))
        opaque = state / "opaque"
        opaque.mkdir(mode=0o700)
        transport.publish(ciphertext, signature, opaque)
        transport.authenticate(capture, opaque, verified, policy["allowed_signers"])
        return verified
    finally:
        key.unlink(missing_ok=True)
        for name in ("recipe", "fetch-home", "fetch-cargo", "staging"):
            if (state / name).exists():
                shutil.rmtree(state / name)


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        print("SEED_HOSTED_ONLY")
        return 2
    os.umask(0o077)
    # Imported lazily: three_platform owns tool verification, capture, sealing and cleanup.
    from kit.ci.unit_route.bootstrap import owner, prepare
    from .runtime import take
    secrets = take(os.environ)
    state = Path(os.environ["RUNNER_TEMP"]) / "seed-producer"
    state.mkdir(mode=0o700)
    capture = owner.Capture(state / "capture")
    success = False
    try:
        venue = os.environ["SEED_VENUE"]
        current = admission.policy(secrets.get("CORE_SEED_CURRENT_POLICY"))
        admission.authorize(current, "producer", venue)
        control = prepare(capture, state)
        working = state / "private/seed"
        control.call("private-dir", dict(path=str(working)))
        entry = produce(owner, capture, working, secrets, venue)
        control.call("private-tree", dict(path=str(working)))
        shutil.copytree(working / "opaque", state / "opaque")
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            output.write("key=" + entry["key"] + "\n")
        # This is a proposed pointer, never self-admission. Owner pins it outside cache.
        (state / "pointer.json").write_bytes(admission.canonical(entry))
        success = True
    except Exception:
        owner.write(capture.directory / "seed-failure.json", '{"state":"security-stop"}')
    finally:
        secrets.clear()
        owner.seal(capture, state, owner.RECIPIENT, dict(kind="seed-producer"))
        owner.remove_tree(capture.directory)
        for path in list(state.iterdir()):
            if path.name not in ("opaque", "pointer.json", "upload"):
                if path.is_dir():
                    shutil.rmtree(path)
                else:
                    path.unlink()
    print("SEED_PREPARED_REQUIRES_OWNER_POINTER_REVIEW" if success else "SEED_SECURITY_STOP")
    return 0 if success else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        print("SEED_SECURITY_STOP")
        raise SystemExit(1)
