"""Coordinator-only age loader; expected work is rebuilt before opening private results."""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tarfile
import tempfile
import zipfile

from . import admission, matrix
from .manifest import canonical, validate_identity

MAX_ARCHIVE = 128 * 1024 * 1024


@dataclass(frozen=True, repr=False)
class Authority:
    """Current independent coordinator expectations, never fields copied from an artifact."""

    identity: dict
    repository_id: int
    needs: dict
    batch_size: int = 1
    ref: str = "main"
    event: str = "workflow_dispatch"


def _api(path):
    result = subprocess.run(["gh", "api", "--method", "GET", path], capture_output=True,
                            timeout=30, check=False)
    if result.returncode or len(result.stdout) > 1024 * 1024:
        raise ValueError("unit-provider-readback")
    return _json(result.stdout)


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("unit-private-json")
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("unit-private-json") from None


def _run(authority):
    identity = authority.identity
    validate_identity(identity)
    if type(authority.repository_id) is not int or authority.repository_id < 1:
        raise ValueError("unit-provider-binding")
    synthetic = "experiment/ci-unit-l9-1203"
    if (authority.ref not in ("main", synthetic)
            or (identity["concern"] == "canary") != (authority.ref == synthetic)):
        raise ValueError("unit-provider-binding")
    if authority.event not in ("workflow_dispatch", "schedule"):
        raise ValueError("unit-provider-binding")
    if authority.event == "schedule" and (authority.ref != "main" or identity["concern"] != "core"):
        raise ValueError("unit-provider-binding")
    path = f'repos/{identity["ci_repo"]}/actions/runs/{identity["run_id"]}'
    run = _api(path + f'/attempts/{identity["attempt"]}')
    expected = dict(id=int(identity["run_id"]), run_attempt=identity["attempt"],
                    workflow_id=int(identity["workflow_id"]), head_sha=identity["control_sha"],
                    path=".github/workflows/source-ci.yml", event=authority.event,
                    head_branch=authority.ref, status="completed", conclusion="success")
    if type(run) is not dict or any(run.get(key) != value for key, value in expected.items()):
        raise ValueError("unit-provider-binding")
    repository = run.get("repository", {})
    if (repository.get("id") != authority.repository_id
            or repository.get("full_name") != identity["ci_repo"]
            or repository.get("fork") is not False):
        raise ValueError("unit-provider-binding")
    return path


def _regular(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ValueError("unit-private-file")
    return info


@contextmanager
def _ciphertext(artifact):
    """The provider digest binds ZIP bytes; never confuse it with the inner age digest."""
    with zipfile.ZipFile(artifact) as archive, tempfile.TemporaryDirectory() as directory:
        members = archive.infolist()
        if (len(members) != 1 or members[0].filename != "diagnostics.age"
                or not 0 < members[0].file_size <= MAX_ARCHIVE
                or members[0].flag_bits & 1
                or stat.S_ISLNK(members[0].external_attr >> 16)):
            raise ValueError("unit-artifact-archive")
        target = Path(directory) / "diagnostics.age"
        with archive.open(members[0]) as source, target.open("xb") as output:
            target.chmod(0o600)
            total = 0
            while chunk := source.read(65536):
                total += len(chunk)
                if total > MAX_ARCHIVE:
                    raise ValueError("unit-artifact-archive")
                output.write(chunk)
        if total != members[0].file_size:
            raise ValueError("unit-artifact-archive")
        yield target


def _artifacts(path):
    collected = []
    count = None
    for page in range(1, 7):
        listing = _api(path + f"/artifacts?per_page=100&page={page}")
        if type(listing) is not dict or type(listing.get("artifacts")) is not list:
            raise ValueError("unit-artifact-completeness")
        if count is None:
            count = listing.get("total_count")
        if (type(count) is not int or not 0 < count <= 500 or listing.get("total_count") != count
                or len(listing["artifacts"]) > 100):
            raise ValueError("unit-artifact-completeness")
        collected.extend(listing["artifacts"])
        if len(collected) == count:
            return [item for item in collected if str(item.get("name", "")).startswith("unit-")]
        if len(collected) > count or len(listing["artifacts"]) != 100:
            raise ValueError("unit-artifact-completeness")
    raise ValueError("unit-artifact-completeness")


def _decrypt(artifact, key, age):
    _regular(artifact, MAX_ARCHIVE)
    info = _regular(key, 65536)
    if os.name != "nt" and stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError("unit-private-key-mode")
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as error:
        result = subprocess.run([str(age), "--decrypt", "--identity", str(key), str(artifact)],
                                stdout=output, stderr=error, timeout=120, check=False)
        length = output.tell()
        if result.returncode or not 0 < length <= MAX_ARCHIVE:
            raise ValueError("unit-private-decrypt")
        output.seek(0)
        return _results(output)


def _member(member, index, total):
    path = PurePosixPath(member.name)
    if (index >= 4096 or not member.isfile() or member.size < 0
            or member.size > 16 * 1024 * 1024 or total > MAX_ARCHIVE
            or path.is_absolute() or ".." in path.parts or "\\" in member.name
            or ":" in member.name or str(path) != member.name):
        raise ValueError("unit-private-archive")


def _read_results(archive, member, previous):
    if previous is not None:
        raise ValueError("unit-private-archive")
    return archive.extractfile(member).read(8 * 1024 * 1024 + 1)


def _results(stream):
    payload = None
    total = 0
    with tarfile.open(fileobj=stream, mode="r:") as archive:
        for index, member in enumerate(archive):
            total += member.size
            _member(member, index, total)
            if member.name == "unit-results.json":
                payload = _read_results(archive, member, payload)
    if payload is None or len(payload) > 8 * 1024 * 1024:
        raise ValueError("unit-private-envelope")
    result = _json(payload)
    if canonical(result) != payload:
        raise ValueError("unit-private-envelope")
    return result


@dataclass(frozen=True, repr=False)
class _Envelope:
    authority: Authority
    row: dict
    key: Path
    age: Path


def _payload(metadata, artifact, context):
    identity = context.authority.identity
    producer = metadata.get("workflow_run", {})
    if (producer.get("id") != int(identity["run_id"])
            or producer.get("head_sha") != identity["control_sha"]
            or producer.get("head_repository_id") != context.authority.repository_id):
        raise ValueError("unit-artifact-binding")
    _regular(artifact, MAX_ARCHIVE)
    with artifact.open("rb") as source:
        digest = "sha256:" + hashlib.file_digest(source, "sha256").hexdigest()
    if metadata.get("digest") != digest:
        raise ValueError("unit-artifact-binding")
    with _ciphertext(artifact) as ciphertext:
        payload = _decrypt(ciphertext, context.key, context.age)
    if (type(payload) is not dict or set(payload) != {"row", "results"}
            or canonical(payload["row"]) != canonical(context.row)
            or type(payload["results"]) is not list):
        raise ValueError("unit-private-envelope")
    return payload["results"]


def load(artifacts, authority, rebuild, key, age):
    """Validate supplied downloaded .age files against live metadata and existing admission.

    rebuild is trusted coordinator code invoking the canonical planner at identity's exact SHA.
    artifacts maps provider artifact IDs to exact downloaded ZIP bytes; provider SHA-256 metadata
    must describe those bytes. Only the fixed diagnostics.age member is consumed, without extract.
    Neither an encrypted manifest nor a caller-supplied result can replace rebuild's expectation.
    """
    if type(authority) is not Authority or type(artifacts) is not dict or not callable(rebuild):
        raise ValueError("unit-local-input")
    path = _run(authority)
    expected = rebuild(dict(authority.identity))
    rows = matrix.matrix(expected, authority.batch_size, max_rows=248)["include"]
    listing = _artifacts(path)
    if len(listing) != len(rows):
        raise ValueError("unit-artifact-completeness")
    wanted = {f'unit-{row["slot"]}-{authority.identity["attempt"]}': row for row in rows}
    seen, records = set(), []
    for metadata in listing:
        name, identifier = metadata.get("name"), metadata.get("id")
        if (name not in wanted or name in seen or type(identifier) is not int
                or metadata.get("expired") is not False or identifier not in artifacts):
            raise ValueError("unit-artifact-binding")
        context = _Envelope(authority, wanted[name], Path(key), Path(age))
        records.extend(_payload(metadata, Path(artifacts[identifier]), context))
        seen.add(name)
    if set(artifacts) != {item["id"] for item in listing}:
        raise ValueError("unit-artifact-completeness")
    evidence = admission.Evidence(expected, records, authority.identity, expected.sha256)
    admission.verify(authority.needs, evidence)
