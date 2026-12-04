"""Independent current seed policy and opaque identities; no cache can update its admission."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import time

ROOT = Path(__file__).with_name("policy.json")
BUCKETS = (250_000_000, 500_000_000, 750_000_000, 1_000_000_000)
PILOT = ("windows", "macos-intel")
HEX = re.compile(r"[a-f0-9]{64}\Z")


def require(condition):
    if not condition:
        raise ValueError("seed-security-stop")


def canonical(value):
    # ASCII, bounded integer-only identity vocabulary is an RFC8785-compatible subset.
    def vocabulary(item):
        if type(item) is dict:
            require(all(type(key) is str and key.isascii() for key in item))
            return all(vocabulary(child) for child in item.values())
        if type(item) is list:
            return all(vocabulary(child) for child in item)
        return (type(item) is str and item.isascii() or item is None or type(item) is bool
                or type(item) is int and abs(item) <= 2**53 - 1)
    require(vocabulary(value))
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def decode(raw):
    require(len(raw) <= 16_777_216)
    def unique(pairs):
        value = dict(pairs)
        require(len(value) == len(pairs))
        return value
    value = json.loads(raw, object_pairs_hook=unique)
    canonical(value)
    return value


def commitment(secret, domain, value):
    require(bool(re.fullmatch(r"[a-f0-9]{64}", secret)))
    return hmac.new(bytes.fromhex(secret), domain + b"\0" + canonical(value),
                    hashlib.sha256).hexdigest()


def key(entry, identity, secret):
    token = commitment(secret, b"keeldock/seed/key/v1", [identity, entry["generation"]])
    return "kdseed-v1-" + str(entry["epoch"]) + "-" + str(entry["generation"]) + "-" + token


def policy(current=None):
    value = decode(ROOT.read_bytes())
    require(set(value) == {"schema", "enabled", "service_roles_qualified",
        "publication_qualified", "qualified_venues", "pilot_venues", "entries",
        "allowed_signers", "producer", "consumer"} and value["schema"] == "seed-v1")
    if value["enabled"] is True:
        # Protected environment policy is independent of both the cache and this commit.
        # Otherwise a key containing the builder SHA would require a self-hashing commit.
        require(type(current) is str and bool(current))
        admitted = decode(current.encode())
        require(set(admitted) == {"entries", "allowed_signers", "producer", "consumer"})
        value.update(admitted)
    return value


def pilot(value, venue):
    # Pilot stage lets a venue run the producer and consumers before being added to
    # qualified_venues, while preserving venue ordering (windows -> macos-intel -> others).
    # Integrity never relies on these flags: externally pinned digest and signature are verified.
    if (value["enabled"] is not True or venue not in value.get("pilot_venues", [])
            or venue in value["qualified_venues"]):
        return False
    if venue == PILOT[0]:
        return True
    if not (value["service_roles_qualified"] is True and value["publication_qualified"] is True):
        return False
    if venue == "macos-intel":
        return "windows" in value["qualified_venues"]
    return all(item in value["qualified_venues"] for item in PILOT)


def eligible(value, venue):
    return value["enabled"] is True and (venue in value["qualified_venues"]
                                         or pilot(value, venue))


def qualification(value, venue):
    if pilot(value, venue):
        return
    require(value["enabled"] is True and value["service_roles_qualified"] is True
            and value["publication_qualified"] is True and venue in value["qualified_venues"])
    if venue == "macos-intel":
        require("windows" in value["qualified_venues"])
    if venue not in PILOT:
        require(all(item in value["qualified_venues"] for item in PILOT))


def identity_for(text, venue):
    # One protected secret holds either a single identity or {"venues": {venue: identity}}.
    value = decode(text.encode())
    if set(value) == {"venues"}:
        require(type(value["venues"]) is dict and venue in value["venues"])
        value = value["venues"][venue]
    require(type(value) is dict and value.get("venue") == venue)
    return value


def origin(value, role, env):
    bound = value[role]
    for name in ("GITHUB_REPOSITORY", "GITHUB_REPOSITORY_ID", "GITHUB_ACTOR_ID",
                 "GITHUB_TRIGGERING_ACTOR", "GITHUB_WORKFLOW_REF"):
        require(type(bound.get(name)) is str and bool(bound[name]) and env.get(name) == bound[name])
    require(env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_RUN_ATTEMPT") == "1"
            and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and env.get("GITHUB_ACTIONS") == "true")
    path = "core-seed-cache.yml" if role == "producer" else "source-ci.yml"
    require(env["GITHUB_WORKFLOW_REF"] == env["GITHUB_REPOSITORY"] +
            "/.github/workflows/" + path + "@refs/heads/main")


def release(env):
    require(bool(env.get("REVIEWED_SEED_CONTROL_SHA"))
            and env.get("REVIEWED_SEED_CONTROL_SHA") == env.get("GITHUB_SHA")
            and bool(env.get("REVIEWED_SEED_RUN_ID"))
            and env.get("REVIEWED_SEED_RUN_ID") == env.get("GITHUB_RUN_ID"))
    for name in ("RUNNER_DEBUG", "ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"):
        require(env.get(name, "").lower() not in ("1", "true"))


def current_entry(entry, role):
    require(set(entry) == {"epoch", "generation", "key", "ciphertext_sha256", "ciphertext_bytes",
        "identity_commitment", "recipe_commitment", "issued_at", "expires_at"})
    require(type(entry["epoch"]) is int and entry["epoch"] > 0
            and type(entry["generation"]) is int and entry["generation"] > 0)
    require(entry["issued_at"] <= time.time() < entry["expires_at"]
            and 0 < entry["expires_at"] - entry["issued_at"] <= 7 * 86400)
    if role == "consumer":
        require(entry["ciphertext_bytes"] in BUCKETS
                and HEX.fullmatch(entry["ciphertext_sha256"]))
    else:
        # Ciphertext is randomized. Owner admits its digest only after this sole producer,
        # before any consumer may use it; the cache cannot supply the current pointer.
        require(entry["ciphertext_bytes"] is None and entry["ciphertext_sha256"] is None)
    return entry


def authorize(value, role, venue, environment=None):
    env = os.environ if environment is None else environment
    qualification(value, venue)
    origin(value, role, env)
    release(env)
    return current_entry(value["entries"][venue], role)


def bind(entry, identity, secret):
    expected = key(entry, identity, secret)
    require(hmac.compare_digest(expected, entry["key"]))
    require(hmac.compare_digest(expected.rsplit("-", 1)[1], entry["identity_commitment"]))


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
