"""Trusted source acquisition adapter.

Reuses lane-h prerequisite-free Git bundles and the app's pinned age executable. No new
cryptographic primitive: one age file has all current-attempt receiver recipients. Keys are
published before any receiver executes project code. The signing key exists only in the
separate Linux acquisition job; source identity/manifest and Git output stay encrypted.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture
import fetch
import madeup
import public

TOOLS_ID = 1464398253  # Opaque immutable registered source id; no private repository name in this tree.
LIMIT = 256 * 1024 * 1024


class NotCovered(Exception):
    pass


def binding():
    return {k: os.environ[k] for k in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA")}


def peer_name(system, part):
    return "app-peer-%s-%s-%s" % (os.environ["GITHUB_RUN_ATTEMPT"], system, part)


def env(state):
    result = capture.environment(state)
    result["GH_TOKEN"] = os.environ["ACTIONS_READ_TOKEN"]
    return result


def artifacts(state):
    # Uploads continue while receivers wait. This paginated endpoint is not a
    # snapshot: counts/pages can disagree during an upload. Never use a partial
    # list; retry the whole listing briefly, then fail closed. Keep private count
    # observations so a future failure can distinguish page churn from absence.
    for attempt in range(5):
        result = subprocess.run(["gh", "api", "--paginate", "--slurp", "repos/%s/actions/runs/%s/artifacts?per_page=100" %
            (public.REPOSITORY, os.environ["GITHUB_RUN_ID"])], env=env(state), capture_output=True, check=True)
        pages = json.loads(result.stdout)
        entries = [a for page in pages for a in page["artifacts"]]
        unique = len({a["id"] for a in entries})
        complete = bool(pages) and all(type(p["total_count"]) is int and p["total_count"] == len(entries) for p in pages) and unique == len(entries)
        print("artifact inventory " + json.dumps(dict(attempt=attempt+1, counts=[p["total_count"] for p in pages],
            entries=len(entries), unique=unique, complete=complete)), file=sys.stderr)
        if complete:
            return entries
        if attempt < 4:
            time.sleep(1)
    raise ValueError("incomplete artifact inventory after bounded retries")


def download(state, name, member):
    matches = [a for a in artifacts(state) if a["name"] == name]
    if not matches:
        return None
    if len(matches) != 1 or matches[0]["expired"]:
        raise ValueError("artifact identity")
    art = matches[0]
    run = art.get("workflow_run", {})
    if str(run.get("id")) != os.environ["GITHUB_RUN_ID"] or run.get("head_sha") != os.environ["GITHUB_SHA"]:
        raise ValueError("artifact run binding")
    data = subprocess.run(["gh", "api", "repos/%s/actions/artifacts/%s/zip" % (public.REPOSITORY, art["id"])],
        env=env(state), capture_output=True, check=True).stdout
    if len(data) > LIMIT:
        raise ValueError("artifact too large")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if archive.namelist() != [member] or archive.getinfo(member).file_size > LIMIT:
            raise ValueError("unexpected artifact layout")
        return archive.read(member)


def wait(state, name, member):
    deadline = time.monotonic() + 3300
    while time.monotonic() < deadline:
        data = download(state, name, member)
        if data is not None:
            return data
        time.sleep(5)
    raise TimeoutError("source handoff unavailable")


def init_peer(state, system, part):
    state = Path(state)
    state.mkdir(parents=True, exist_ok=True)
    age = capture.install_age(state)
    keygen = age.with_name("age-keygen.exe" if os.name == "nt" else "age-keygen")
    # The release archive's keygen is not installed by capture.install_age. age can derive no key;
    # use the separately verified release member via the same archive installer.
    if not keygen.is_file():
        keygen = capture.install_age(state, "age-keygen")
    key = state / "receiver.key"
    subprocess.run([str(keygen), "-o", str(key)], env=capture.environment(state), capture_output=True, check=True)
    key.chmod(0o600)
    recipient = subprocess.run([str(keygen), "-y", str(key)], env=capture.environment(state), capture_output=True, check=True).stdout.decode().strip()
    record = dict(binding(), system=system, part=int(part), recipient=recipient)
    (state / "public.json").write_text(json.dumps(record))


def api(path, token, method="GET", payload=None):
    request = urllib.request.Request("https://api.github.com" + path, method=method,
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "app-ci"},
        data=None if payload is None else json.dumps(payload).encode())
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read(1024 * 1024)
        return json.loads(raw) if raw else None


def mint():
    """App JWT mint/repository/permission checks adapted from linux_source_build.mint_verifier_token."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "confinement"))
    import linux_source_build as donor
    key = donor._app_key_pem(os.environ["SOURCE_READER_PRIVATE_KEY"])
    client = os.environ["SOURCE_READER_CLIENT_ID"]
    installation = os.environ["SOURCE_READER_INSTALLATION_ID"]
    if not key or not re.fullmatch(r"[A-Za-z0-9_.-]{3,100}", client) or not re.fullmatch(r"[1-9][0-9]{0,18}", installation):
        raise ValueError("reader configuration")
    import base64
    now = int(time.time())
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=")
    signing = encode(b'{"alg":"RS256","typ":"JWT"}') + b"." + encode(json.dumps(dict(iat=now-60, exp=now+540, iss=client), separators=(",", ":")).encode())
    descriptor = os.memfd_create("app-reader", os.MFD_CLOEXEC)
    try:
        os.write(descriptor, key.encode());os.lseek(descriptor, 0, os.SEEK_SET)
        signed = subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", "/proc/self/fd/"+str(descriptor)],
            pass_fds=(descriptor,), input=signing, capture_output=True, check=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"})
    finally:
        os.close(descriptor)
    jwt = (signing+b"."+encode(signed.stdout)).decode()
    identity = api("/app/installations/"+installation, jwt)
    if identity.get("id") != int(installation) or identity.get("account", {}).get("login", "").lower() != os.environ["SOURCE_REPOSITORY_OWNER"].lower():
        raise ValueError("installation identity")
    try:
        issued = api("/app/installations/"+installation+"/access_tokens", jwt, "POST",
                     {"repository_ids": [TOOLS_ID], "permissions": {"contents": "read"}})
    except urllib.error.HTTPError as error:
        if error.code in (403, 404, 422):
            raise NotCovered() from None
        raise
    token = issued["token"]
    try:
        permissions = issued.get("permissions", {})
        listing = api("/installation/repositories?per_page=100", token)
        if (permissions.get("contents") != "read" or set(permissions) - {"contents", "metadata"}
                or any(p != "read" for p in permissions.values()) or listing.get("total_count") != 1
                or len(listing.get("repositories", [])) != 1 or listing["repositories"][0]["id"] != TOOLS_ID):
            raise ValueError("repository scope")
        repo = listing["repositories"][0]
        if repo.get("fork") is not False:
            raise ValueError("repository fork")
        return token, dict(url="https://github.com/"+repo["full_name"], full_name=repo["full_name"], id=TOOLS_ID, slot="APP_TOOLS_READ")
    except BaseException:
        api("/installation/token", token, "DELETE")
        raise


def revoke(token):
    api("/installation/token", token, "DELETE")
    try:
        api("/installation/repositories?per_page=100", token)
    except urllib.error.HTTPError as error:
        if error.code == 401:
            return
        raise
    raise ValueError("token revocation not confirmed")


def produce(job, system, parts, source, sha, faults):
    state = job.state
    alias = os.environ.get("APP_ACQUIRE_ALIAS", "tools")
    if alias not in ("core", "tools"):raise ValueError("source alias")
    recipients = []
    for part in parts:
        record = json.loads(wait(state, peer_name(system, part), "public.json"))
        if set(record) != set(binding()) | {"system", "part", "recipient"} or any(record.get(k) != v for k, v in binding().items()) or record.get("system") != system or type(record.get("part")) is not int or record.get("part") != part or not re.fullmatch(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}", record.get("recipient", "")):
            raise ValueError("receiver identity")
        recipients.append(record["recipient"])
    if len(set(recipients)) != len(parts):
        raise ValueError("duplicate receiver key")
    token = None
    try:
        if source == "made-up":
            sources, shas = madeup.build(state, job.capture, faults)
            info, sha = dict(sources[alias], id=1 if alias == "core" else 2), shas[alias]
        elif alias == "core":
            sources = fetch.read_map(os.environ["SOURCE_MAP"])
            info = sources["core"];token = os.environ["SOURCE_READ_01"]
        else:
            token, info = mint();sources = {"tools": info}
            os.environ["APP_TOOLS_READ"] = token
        fetcher = fetch.Fetcher(state, job.capture, sources, source == "made-up")
        # Native prerequisite-free Git bundle handoff, as lane-h fetch/encrypt; full history
        # includes pinned ancestors without sending a token to any receiving build.
        mirror = state / "mirror.git";mirror.mkdir()
        fetcher.git(mirror, "init", "--quiet", "--bare", ".")
        if source != "made-up":fetch.check_identity(info, token)
        fetcher.git(mirror, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", info.get("remote", info["url"]), sha+":refs/heads/source", token=token or "")
        bundle = state / "source.bundle"
        fetcher.git(mirror, "bundle", "create", str(bundle), "refs/heads/source")
        if bundle.stat().st_size > LIMIT // 2:raise ValueError("bundle size limit")
    finally:
        os.environ.pop("APP_TOOLS_READ", None)
        for name in list(os.environ):
            if name.startswith("SOURCE_"):os.environ.pop(name)
        if token is not None and alias == "tools":revoke(token)
    manifest = dict(binding(), alias=alias, sha=sha, id=info["id"], url=info["url"], bundle_sha256=hashlib.sha256(bundle.read_bytes()).hexdigest())
    (state / "manifest.json").write_text(json.dumps(manifest))
    archive = state / "source.tar"
    with tarfile.open(archive, "w") as tar:
        tar.add(bundle, arcname="source.bundle");tar.add(state / "manifest.json", arcname="manifest.json")
    target = state / "cipher";target.mkdir()
    command = [str(capture.install_age(state)), "--encrypt"]
    for recipient in recipients:command += ["--recipient", recipient]
    command += ["--output", str(target / "source.age"), str(archive)]
    subprocess.run(command, env=capture.environment(state), capture_output=True, check=True)
    archive.unlink();bundle.unlink();shutil.rmtree(mirror)


def receive(job, sha, source, alias="tools"):
    state = job.state
    peer = Path(os.environ["RUNNER_TEMP"]) / "app-peer"
    key = peer / "receiver.key"
    try:
        data = wait(state, "app-"+alias+"-"+os.environ["GITHUB_RUN_ATTEMPT"], "source.age")
        envelope = state / "received.age";envelope.write_bytes(data)
        archive = state / "received.tar"
        subprocess.run([str(capture.install_age(state)), "--decrypt", "--identity", str(key), "--output", str(archive), str(envelope)],
            env=capture.environment(state), capture_output=True, check=True)
        with tarfile.open(archive, "r:") as tar:
            members = tar.getmembers()
            if {m.name for m in members} != {"source.bundle", "manifest.json"} or len(members) != 2 or any(not m.isfile() or m.size > LIMIT for m in members):raise ValueError("source archive")
            manifest = json.loads(tar.extractfile("manifest.json").read(32769))
            expected_id = (1 if alias == "core" else 2) if source == "made-up" else (TOOLS_ID if alias == "tools" else None)
            valid_id = type(manifest.get("id")) is int and manifest["id"] > 0 and (expected_id is None or manifest["id"] == expected_id)
            if (manifest.get("alias") != alias or any(manifest.get(k) != v for k,v in binding().items())
                    or manifest.get("sha") != sha or not valid_id):raise ValueError("source binding")
            bundle = state / "received.bundle"
            with bundle.open("wb") as output:shutil.copyfileobj(tar.extractfile("source.bundle"),output)
        archive.unlink();envelope.unlink()
        if hashlib.sha256(bundle.read_bytes()).hexdigest() != manifest["bundle_sha256"]:raise ValueError("source digest")
        if not re.fullmatch(r"https://github.com/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", manifest["url"]):raise ValueError("source URL")
        info = dict(url=manifest["url"], id=manifest["id"], full_name=manifest["url"].removeprefix("https://github.com/"))
        fetcher = fetch.Fetcher(state, job.capture, {alias:info}, True)
        mirror = state / "m" / (alias+".git");mirror.mkdir(parents=True)
        fetcher.git(mirror,"init","--quiet","--bare",".")
        fetcher.git(mirror,"bundle","verify",str(bundle))
        fetcher.git(mirror,"fetch","--quiet",str(bundle),"refs/heads/source:refs/heads/source")
        if fetcher.git(mirror,"rev-parse","refs/heads/source") != sha:raise ValueError("source revision")
        root = state / "s" / alias;root.mkdir(parents=True)
        fetcher.git(root,"init","--quiet",".")
        fetcher.git(root,"fetch","--quiet",mirror.as_uri(),sha)
        fetcher.git(root,"checkout","--quiet","--detach",sha)
        bundle.unlink()
        return root,mirror,info
    finally:
        if alias == "tools" or sys.exc_info()[0] is not None:key.unlink(missing_ok=True)


def main(operation):
    import run
    state = Path(os.environ["RUNNER_TEMP"]) / ("app-peer" if operation == "peer" else "app-"+os.environ.get("APP_ACQUIRE_ALIAS", "tools"))
    state.mkdir(parents=True, exist_ok=True)
    public.redirect(state / "driver.log")
    source, system = os.environ.get("KD_SOURCE", "made-up"), os.environ["KD_SYSTEM"]
    faults = os.environ.get("KD_FAULTS", "").split() if source == "made-up" else []
    job = run.Job(state, "fetch")
    job.record["role"] = "acquisition"
    job.record["source_alias"] = os.environ.get("APP_ACQUIRE_ALIAS", "tools")
    job.save("config", dict(system=system, source=source, part=0, of=0))
    try:
        run.guard(source, system, faults)
        if system not in ("linux", "windows", "macos"):
            raise ValueError("desktop only")
        if operation == "peer":
            part = int(os.environ["KD_PART"])
            if not 1 <= part <= 5:raise ValueError("partition")
            init_peer(state, system, part)
        elif operation == "producer":
            parts = json.loads(os.environ["APP_PARTS"])
            if not isinstance(parts, list) or not parts or len(set(parts)) != len(parts) or any(type(p) is not int or not 1 <= p <= 5 for p in parts):raise ValueError("partitions")
            sha = os.environ.get("CORE_SHA" if os.environ.get("APP_ACQUIRE_ALIAS") == "core" else "TOOLS_SHA", "")
            if source == "private" and not fetch.SHA.fullmatch(sha):raise ValueError("revision")
            produce(job, system, parts, source, sha, faults)
        else:raise ValueError("operation")
        return 0
    except NotCovered:
        job.record["codes"].append("SOURCE-FETCH")
        job.record["errors"].append(dict(code="SOURCE-FETCH", id="", text="Tools reader does not cover the requested repository; stopped."))
        os.write(public._fd, b"Tools reader does not cover the requested repository; stopped.\n")
        return 1
    except public.Refused as error:
        job.problem("POLICY-REFUSED", str(error), rule=error.rule)
        return 1
    except Exception:
        import traceback
        traceback.print_exc()
        job.problem("SOURCE-FETCH", "separate source acquisition failed; details remain private")
        return 1
    finally:
        for name in list(os.environ):
            if name.startswith("SOURCE_"):os.environ.pop(name)
        if operation == "producer":
            job.record["stage"] = "report"
            public.summary([dict(stage="report", programs=0, failed=int(bool(job.record["codes"])))], job.capture.directory)
            job.seal()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
