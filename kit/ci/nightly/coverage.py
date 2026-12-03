"""Full coverage composes canonical unit results and existing native roll-up evidence."""

from dataclasses import dataclass

from kit.ci.diagnostic.admission import verify as verify_native
from kit.ci.machines.catalog import FULL
from kit.ci.unit_results.admission import Evidence, verify as verify_units
from kit.ci.unit_results.manifest import Manifest, canonical, validate, validate_identity

from .policy import digest, utc


@dataclass(frozen=True, repr=False)
class FullCoverage:
    """Private authenticated inputs resolved by control, never accepted from public outputs."""

    units: Evidence
    needs: dict
    census: Manifest
    native: dict
    started_at: object
    completed_at: object
    fault_sequence: object = None


@dataclass(frozen=True, repr=False)
class FullAuthority:
    """Current immutable composition, independently derived census and reviewed images."""

    identity: dict
    census_sha256: str
    images: dict
    not_before: object
    now: object
    fault_sequence: object = None


def _images(value):
    if type(value) is not dict or set(value) != set(FULL):
        raise ValueError("nightly-venues")
    for fingerprint in value.values():
        digest(fingerprint)


def _native(record, authority):
    if type(record) is not dict or set(record) != {"identity", "needs", "venues"}:
        raise ValueError("nightly-native")
    validate_identity(record["identity"])
    if record["identity"] != authority.identity:
        raise ValueError("nightly-native-binding")
    verify_native(record["needs"])
    _images(authority.images)
    venues = record["venues"]
    if type(venues) is not dict or set(venues) != set(FULL):
        raise ValueError("nightly-venues")
    for venue, receipt in venues.items():
        expected = {"result": "success", "image_sha256": authority.images[venue]}
        if type(receipt) is not dict or receipt != expected:
            raise ValueError("nightly-image-or-venue")


def verify(evidence, authority):
    """Require fresh exact all-unit work plus all twelve authenticated native audit receipts."""
    if type(evidence) is not FullCoverage or type(authority) is not FullAuthority:
        raise ValueError("nightly-full")
    if type(evidence.units) is not Evidence or evidence.units.identity != authority.identity:
        raise ValueError("nightly-full-binding")
    if (type(evidence.fault_sequence) is not int or evidence.fault_sequence < 0
            or type(authority.fault_sequence) is not int
            or evidence.fault_sequence != authority.fault_sequence):
        raise ValueError("nightly-fault-binding")
    digest(authority.census_sha256)
    census = validate(evidence.census, authority.identity, authority.census_sha256)
    selected = validate(evidence.units.manifest, authority.identity,
                        evidence.units.expected_sha256)
    if (selected["classification"]["kind"] != "work"
            or canonical(selected["plan"]["Selected"]) != canonical(census["plan"]["Selected"])):
        raise ValueError("nightly-full-census")
    started, completed = utc(evidence.started_at), utc(evidence.completed_at)
    if not utc(authority.not_before) <= started <= completed <= utc(authority.now):
        raise ValueError("nightly-full-freshness")
    verify_units(evidence.needs, evidence.units)
    _native(evidence.native, authority)
