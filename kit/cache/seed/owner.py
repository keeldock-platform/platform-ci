"""Owner-run composition of the protected seed inputs; agents never hold the real key files.

Reads owner-held files, writes new 0600 files in a new 0700 directory, never calls a service
and never prints key material. The owner sets secrets/variables from those files by hand.
"""

import argparse
import os
from pathlib import Path
import sys
import time
from typing import NamedTuple

from . import admission

TTL = 7 * 86400


class Generation(NamedTuple):
    epoch: int
    generation: int
    now: int


def compose(recipe_input, hmac_secret, venue, spec):
    """Return (recipe, identity, entry) for one venue from the reviewed private recipe."""
    admission.require(set(recipe_input) == {"identity", "lock", "packages"})
    identity = recipe_input["identity"]
    admission.require(identity.get("venue") == venue
                      and bool(identity.get("builder_control_sha")))
    entry = dict(epoch=spec.epoch, generation=spec.generation, ciphertext_sha256=None,
                 ciphertext_bytes=None, issued_at=spec.now, expires_at=spec.now + TTL)
    entry["key"] = admission.key(entry, identity, hmac_secret)
    entry["identity_commitment"] = entry["key"].rsplit("-", 1)[1]
    entry["recipe_commitment"] = admission.commitment(
        hmac_secret, b"keeldock/seed/recipe/v1", recipe_input)
    return recipe_input, identity, entry


def merge_identity(existing, identity):
    """Merge a venue identity into an existing single- or multi-venue identity object."""
    if existing is None:
        return identity
    if set(existing) == {"venues"}:
        admission.require(type(existing["venues"]) is dict)
        venues = dict(existing["venues"])
    else:
        admission.require(type(existing) is dict and bool(existing.get("venue")))
        venues = {existing["venue"]: existing}
    venues[identity["venue"]] = identity
    return dict(venues=venues)


def pin(current, pointer, venue):
    """Merge a producer pointer into the current record once its key and shape match."""
    entry = current["entries"][venue]
    admission.require(pointer["key"] == entry["key"]
                      and pointer["ciphertext_bytes"] in admission.BUCKETS
                      and admission.HEX.fullmatch(pointer["ciphertext_sha256"] or "") is not None)
    for name in ("epoch", "generation", "identity_commitment", "recipe_commitment",
                 "issued_at", "expires_at"):
        admission.require(pointer[name] == entry[name])
    merged = dict(current["entries"])
    merged[venue] = dict(entry, ciphertext_sha256=pointer["ciphertext_sha256"],
                         ciphertext_bytes=pointer["ciphertext_bytes"])
    return dict(current, entries=merged)


def _write(path, data):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)


def _secret(path):
    value = Path(path).read_text().strip()
    admission.require(len(value) == 64)
    return value


def run_compose(arguments):
    destination = Path(arguments.output)
    admission.require(destination.is_absolute() and not destination.exists())
    recipe_input = admission.decode(Path(arguments.recipe).read_bytes())
    secret = _secret(arguments.hmac_file)
    spec = Generation(arguments.epoch, arguments.generation, int(time.time()))
    recipe, identity, entry = compose(recipe_input, secret, arguments.venue, spec)
    existing = None
    if arguments.existing_identity:
        existing = admission.decode(Path(arguments.existing_identity).read_bytes())
    merged_identity = merge_identity(existing, identity)
    destination.mkdir(mode=0o700)
    _write(destination / "CORE_SEED_RECIPE", admission.canonical(recipe))
    _write(destination / "CORE_SEED_IDENTITY", admission.canonical(merged_identity))
    _write(destination / "entry.json", admission.canonical(entry))
    return "SEED_OWNER_COMPOSED_SET_SECRETS_FROM_FILES"


def run_pin(arguments):
    current = admission.decode(Path(arguments.current).read_bytes())
    pointer = admission.decode(Path(arguments.pointer).read_bytes())
    merged = pin(current, pointer, arguments.venue)
    destination = Path(arguments.output)
    admission.require(destination.is_absolute() and not destination.exists())
    _write(destination, admission.canonical(merged))
    return "SEED_OWNER_PINNED_SET_CURRENT_POLICY_VARIABLE"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    one = sub.add_parser("compose")
    for name in ("recipe", "hmac-file", "venue", "output"):
        one.add_argument("--" + name, required=True)
    one.add_argument("--epoch", type=int, required=True)
    one.add_argument("--generation", type=int, required=True)
    one.add_argument("--existing-identity")
    two = sub.add_parser("pin")
    for name in ("current", "pointer", "venue", "output"):
        two.add_argument("--" + name, required=True)
    arguments = parser.parse_args(argv)
    if os.environ.get("CI"):
        print("SEED_OWNER_LOCAL_ONLY")
        return 2
    try:
        print(run_compose(arguments) if arguments.command == "compose" else run_pin(arguments))
    except (ValueError, KeyError, OSError):
        print("SEED_OWNER_REFUSED")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
