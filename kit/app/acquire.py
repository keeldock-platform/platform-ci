#!/usr/bin/env python3
"""Cross-job encrypted source acquisition: numeric-ID Tools App JWT, git bundle, multi-recipient age."""
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import traceback
import unicodedata
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard
import madeup
import seal

TOOLS_ID = 1464398253  # Opaque registered Tools repo ID; no private repo name in public code.
LIMIT = 256 * 1024 * 1024
WAIT_SECONDS = 1200  # Strictly below 30m acquire timeout and 60m run timeout.
SHA = re.compile(r"[0-9a-f]{40}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z")
ALIAS = re.compile(r"[a-z][a-z0-9._-]{0,95}\Z")
SLOT = re.compile(r"SOURCE_READ_(0[1-9]|[12][0-9]|3[0-2])\Z")
URL_RE = re.compile(r"https://github\.com/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z")
HELPER = '!f() { test "$1" = get && printf "username=x-access-token\\npassword=%s\\n" "$KD_TOKEN"; }; f'


def dispatch_inputs():
    if not os.environ.get("GITHUB_ACTIONS"):
        return {"core_sha": os.environ.get("CORE_SHA", ""), "tools_sha": os.environ.get("TOOLS_SHA", ""), "changed_files": os.environ.get("KD_CHANGED_FILES", "")}
    path = Path(os.environ["GITHUB_EVENT_PATH"])
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("dispatch event too large")
    inputs = json.loads(path.read_text(encoding="utf-8")).get("inputs", {})
    if not isinstance(inputs, dict) or any(not isinstance(inputs.get(k, ""), str) or len(inputs.get(k, "").encode("utf-8")) > 65536 for k in ("core_sha", "tools_sha", "changed_files")):
        raise ValueError("invalid dispatch inputs")
    return {k: inputs.get(k, "") for k in ("core_sha", "tools_sha", "changed_files")}


def binding():
    return {k: os.environ[k] for k in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA")}


def peer_name(system, slot):
    return f"app-peer-{os.environ['GITHUB_RUN_ATTEMPT']}-{system}-{slot}"


def gh_env(state):
    return dict(seal.env(state), GH_TOKEN=os.environ["ACTIONS_READ_TOKEN"])


def api(path, token, method="GET", body=None):
    req = urllib.request.Request(
        "https://api.github.com" + path,
        method=method,
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "app-ci"},
        data=None if body is None else json.dumps(body).encode(),
    )
    with urllib.request.urlopen(req, timeout=30) as response:
        raw = response.read(1 << 20)
        return json.loads(raw) if raw else None


def git(state, cwd, *args, token="", local=False):
    empty = Path(state) / "empty"
    empty.mkdir(parents=True, exist_ok=True)
    cmd = [
        "git", "-c", "credential.helper=", "-c", "credential.helper=" + HELPER,
        "-c", "credential.useHttpPath=true", "-c", "http.extraHeader=", "-c", "http.followRedirects=false",
        "-c", "http.proxy=", "-c", "core.hooksPath=" + str(empty), "-c", "core.fsmonitor=false",
        "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "filter.lfs.smudge=",
        "-c", "filter.lfs.required=false", "-c", "core.autocrlf=false", "-c", "core.longpaths=true",
    ]
    if local:
        cmd += ["-c", "protocol.file.allow=always"]
    if args and args[0] == "init":
        args = ("init", "--template=" + str(empty)) + args[1:]
    res = subprocess.run(cmd + list(args), cwd=cwd, env=seal.env(state, {"KD_TOKEN": token} if token else None),
                         capture_output=True, timeout=900)
    if res.returncode:
        raise RuntimeError(f"git {args[0]} failed")
    return res.stdout.decode("utf-8", "replace").strip()


def artifacts(state):
    for attempt in range(5):
        res = subprocess.run(
            ["gh", "api", "--paginate", "--slurp",
             f"repos/{guard.REPOSITORY}/actions/runs/{os.environ['GITHUB_RUN_ID']}/artifacts?per_page=100"],
            env=gh_env(state), capture_output=True, check=True,
        )
        pages = json.loads(res.stdout)
        entries = [a for page in pages for a in page["artifacts"]]
        unique = len({a["id"] for a in entries})
        complete = bool(pages) and all(type(p["total_count"]) is int and p["total_count"] == len(entries) for p in pages) and unique == len(entries)
        print("artifact inventory", json.dumps(dict(attempt=attempt + 1, counts=[p["total_count"] for p in pages], entries=len(entries), unique=unique, complete=complete)), file=sys.stderr)
        if complete:
            return entries
        if attempt < 4:
            time.sleep(1)
    raise ValueError("incomplete artifact inventory")


def _download_artifact(state, ident, deadline):
    for attempt in range(3):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("handoff timeout")
        try:
            result = subprocess.run(["gh", "api", "--allow-escape-sequences", f"repos/{guard.REPOSITORY}/actions/artifacts/{ident}/zip"], env=gh_env(state), capture_output=True, timeout=min(120, remaining))
        except subprocess.TimeoutExpired:
            status, code = 0, -1
        else:
            if result.returncode == 0:
                return result.stdout
            match = re.search(rb"HTTP ([0-9]{3})", result.stderr)
            status, code = (int(match[1]) if match else 0), result.returncode
            if status not in (404, 409, 429) and status < 500:
                print("artifact transport", json.dumps(dict(attempt=attempt+1, status=status, exit=code)), file=sys.stderr)
                raise RuntimeError("artifact download refused")
        print("artifact transport", json.dumps(dict(attempt=attempt+1, status=status, exit=code)), file=sys.stderr)
        if attempt < 2:
            time.sleep(min(5*(attempt+1), max(0, deadline-time.monotonic())))
    raise RuntimeError("artifact download incomplete")


def wait_art(state, name, member, timeout=WAIT_SECONDS):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        hits = [a for a in artifacts(state) if a["name"] == name]
        if hits:
            art = hits[0]
            run = art.get("workflow_run", {})
            if len(hits) != 1 or art["expired"] or str(run.get("id")) != os.environ["GITHUB_RUN_ID"] or run.get("head_sha") != os.environ["GITHUB_SHA"]:
                raise ValueError("artifact binding")
            raw = _download_artifact(state, art["id"], deadline)
            if len(raw) > LIMIT:
                raise ValueError("artifact too large")
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                if archive.namelist() != [member] or archive.getinfo(member).file_size > LIMIT:
                    raise ValueError("artifact layout")
                return archive.read(member)
        time.sleep(5)
    raise TimeoutError("handoff timeout")


def _valid_branch(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 200:
        return False
    if any(unicodedata.category(c) == "Cc" for c in value) or any(c in value for c in " ~^:?*[\\"):
        return False
    if any(x in value for x in ("..", "@{", "//")) or value.startswith(("-", "/")) or value.endswith(("/", ".", ".lock")):
        return False
    return not any(part.startswith(".") or part.endswith(".lock") for part in value.split("/"))


def read_map(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate field")
            result[key] = value
        return result

    if len(text.encode("utf-8")) > 16384:
        raise ValueError("map too large")
    data = json.loads(text, object_pairs_hook=unique)
    if (set(data) != {"schema_version", "concern", "root", "sources"} or type(data["schema_version"]) is not int
            or data["schema_version"] != 1 or data["concern"] != "core"
            or not isinstance(data["sources"], list) or not 1 <= len(data["sources"]) <= 32):
        raise ValueError("map schema")
    sources, ids, slots = {}, set(), set()
    for item in data["sources"]:
        if set(item) != {"alias", "owner", "repository", "repository_id", "branch", "secret_slot"}:
            raise ValueError("source schema")
        alias, owner, name = item["alias"], item["owner"], item["repository"]
        ident, slot, branch = item["repository_id"], item["secret_slot"], item["branch"]
        if (not ALIAS.fullmatch(alias) or not NAME.fullmatch(owner) or not NAME.fullmatch(name)
                or not SLOT.fullmatch(slot) or type(ident) is not int or not 0 < ident < 2 ** 63
                or alias in sources or ident in ids or slot in slots or not _valid_branch(branch)):
            raise ValueError("source identity")
        full = f"{owner}/{name}"
        sources[alias] = dict(url="https://github.com/" + full, full_name=full, id=ident, slot=slot, branch=branch)
        ids.add(ident)
        slots.add(slot)
    root = data["root"]
    if root not in sources or sources[root]["slot"] != "SOURCE_READ_01" or any(
            v["slot"] == "SOURCE_READ_01" for k, v in sources.items() if k != root):
        raise ValueError("root binding")
    return sources[root]


def mint():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "confinement"))
    import linux_source_build as donor

    key = donor._app_key_pem(os.environ["SOURCE_READER_PRIVATE_KEY"])
    cid, iid = os.environ["SOURCE_READER_CLIENT_ID"], os.environ["SOURCE_READER_INSTALLATION_ID"]
    if not key or not re.fullmatch(r"[A-Za-z0-9_.-]{3,100}", cid) or not re.fullmatch(r"[1-9][0-9]{0,18}", iid):
        raise ValueError("reader config")
    b64 = lambda v: base64.urlsafe_b64encode(v).rstrip(b"=")
    now = int(time.time())
    msg = b64(b'{"alg":"RS256","typ":"JWT"}') + b"." + b64(json.dumps(dict(iat=now - 60, exp=now + 540, iss=cid), separators=(",", ":")).encode())
    fd = os.memfd_create("app-reader", os.MFD_CLOEXEC)
    try:
        os.write(fd, key.encode())
        os.lseek(fd, 0, 0)
        sig = subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", f"/proc/self/fd/{fd}"],
                             pass_fds=(fd,), input=msg, capture_output=True, check=True,
                             env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}).stdout
    finally:
        os.close(fd)
    jwt = (msg + b"." + b64(sig)).decode()
    inst = api(f"/app/installations/{iid}", jwt)
    if inst.get("id") != int(iid) or inst.get("account", {}).get("login", "").lower() != os.environ["SOURCE_REPOSITORY_OWNER"].lower():
        raise ValueError("installation identity")
    issued = api(f"/app/installations/{iid}/access_tokens", jwt, "POST", {"repository_ids": [TOOLS_ID], "permissions": {"contents": "read"}})
    token = issued["token"]
    try:
        perms = issued.get("permissions", {})
        listing = api("/installation/repositories?per_page=100", token)
        repos = listing.get("repositories", [])
        if (perms.get("contents") != "read" or set(perms) - {"contents", "metadata"}
                or any(p != "read" for p in perms.values())
                or listing.get("total_count") != 1 or len(repos) != 1
                or repos[0]["id"] != TOOLS_ID or repos[0].get("fork") is not False):
            raise ValueError("token scope or permissions")
        repo = repos[0]
        return token, dict(url="https://github.com/" + repo["full_name"], full_name=repo["full_name"], id=TOOLS_ID)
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
    raise ValueError("token revocation unconfirmed")


def _parse_slots(text):
    slots = json.loads(text)
    if not isinstance(slots, list) or not slots or len(set(slots)) != len(slots) or any(type(s) is not str or not re.fullmatch(r"[1-5]", s) for s in slots):
        raise ValueError("invalid APP_SLOTS")
    return slots


def peer(state, system, slot):
    if not re.fullmatch(r"[1-5]", str(slot)):
        raise ValueError("invalid slot")
    state.mkdir(parents=True, exist_ok=True)
    keygen = seal.install_age(state, "age-keygen")
    key = state / "receiver.key"
    subprocess.run([str(keygen), "-o", str(key)], env=seal.env(state), capture_output=True, check=True)
    key.chmod(0o600)
    pub = subprocess.run([str(keygen), "-y", str(key)], env=seal.env(state), capture_output=True, check=True).stdout.decode().strip()
    (state / "public.json").write_text(json.dumps(dict(binding(), system=system, slot=str(slot), recipient=pub)), encoding="utf-8", newline="\n")


def produce(state, alias, system, slots, source, sha, faults):
    expected_keys = set(binding()) | {"system", "slot", "recipient"}
    recipients = []
    for slot in slots:
        record = json.loads(wait_art(state, peer_name(system, slot), "public.json"))
        if (set(record) != expected_keys or any(record.get(k) != v for k, v in binding().items())
                or record.get("system") != system or record.get("slot") != slot
                or not re.fullmatch(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}", record.get("recipient", ""))):
            raise ValueError("receiver identity")
        recipients.append(record["recipient"])
    if len(set(recipients)) != len(slots):
        raise ValueError("duplicate receiver")
    token = None
    try:
        if source == "made-up":
            sources, shas = madeup.build(state, faults)
            info, sha = dict(sources[alias], id=1 if alias == "core" else 2), shas[alias]
        elif alias == "core":
            info, token = read_map(os.environ["SOURCE_MAP"]), os.environ["SOURCE_READ_01"]
        else:
            token, info = mint()
        mirror = state / "mirror.git"
        mirror.mkdir()
        local = source == "made-up"
        git(state, mirror, "init", "--quiet", "--bare", ".", local=local)
        if not local:
            meta = api("/repos/" + info["full_name"], token)
            if meta.get("id") != info["id"] or meta.get("full_name") != info["full_name"] or meta.get("fork") is not False:
                guard.refuse(6, "repo identity mismatch")
        git(state, mirror, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", info.get("remote", info["url"]), sha + ":refs/heads/source", token=token or "", local=local)
        bundle = state / "source.bundle"
        git(state, mirror, "bundle", "create", str(bundle), "refs/heads/source")
        if bundle.stat().st_size > LIMIT // 2:
            raise ValueError("bundle too large")
    finally:
        for key in [n for n in os.environ if n.startswith("SOURCE_")]:
            os.environ.pop(key, None)
        if token and alias == "tools":
            revoke(token)
    manifest = dict(binding(), alias=alias, sha=sha, id=info["id"], url=info["url"], bundle_sha256=hashlib.sha256(bundle.read_bytes()).hexdigest())
    (state / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8", newline="\n")
    archive, output = state / "source.tar", state / "cipher/source.age"
    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "w") as tar:
        tar.add(bundle, arcname="source.bundle")
        tar.add(state / "manifest.json", arcname="manifest.json")
    cmd = [str(seal.install_age(state)), "--encrypt"]
    for recipient in recipients:
        cmd += ["--recipient", recipient]
    cmd += ["--output", str(output), str(archive)]
    subprocess.run(cmd, env=seal.env(state), capture_output=True, check=True)
    archive.unlink()
    bundle.unlink()
    shutil.rmtree(mirror)


def receive(state, sha, source, alias):
    key = Path(os.environ["RUNNER_TEMP"]) / "app-peer/receiver.key"
    try:
        envelope, archive = state / f"{alias}.age", state / f"{alias}.tar"
        envelope.write_bytes(wait_art(state, f"app-{alias}-{os.environ['GITHUB_RUN_ATTEMPT']}", "source.age"))
        subprocess.run([str(seal.install_age(state)), "--decrypt", "--identity", str(key), "--output", str(archive), str(envelope)],
                       env=seal.env(state), capture_output=True, check=True)
        with tarfile.open(archive, "r:") as tar:
            members = tar.getmembers()
            if {m.name for m in members} != {"source.bundle", "manifest.json"} or len(members) != 2 or any(not m.isfile() or m.size > LIMIT for m in members):
                raise ValueError("source archive")
            manifest = json.loads(tar.extractfile("manifest.json").read(32769))
            exp_id = (1 if alias == "core" else 2) if source == "made-up" else (TOOLS_ID if alias == "tools" else None)
            valid_id = type(manifest.get("id")) is int and manifest["id"] > 0 and (exp_id is None or manifest["id"] == exp_id)
            if manifest.get("alias") != alias or any(manifest.get(k) != v for k, v in binding().items()) or manifest.get("sha") != sha or not valid_id:
                raise ValueError("source binding")
            bundle = state / f"{alias}.bundle"
            with bundle.open("wb") as out_fh:
                shutil.copyfileobj(tar.extractfile("source.bundle"), out_fh)
        archive.unlink()
        envelope.unlink()
        if hashlib.sha256(bundle.read_bytes()).hexdigest() != manifest["bundle_sha256"]:
            raise ValueError("source digest")
        if not URL_RE.fullmatch(manifest["url"]):
            raise ValueError("source url")
        mirror, root = state / "m" / f"{alias}.git", state / "s" / alias
        mirror.mkdir(parents=True)
        root.mkdir(parents=True)
        git(state, mirror, "init", "--quiet", "--bare", ".", local=True)
        git(state, mirror, "bundle", "verify", str(bundle), local=True)
        git(state, mirror, "fetch", "--quiet", str(bundle), "refs/heads/source:refs/heads/source", local=True)
        if git(state, mirror, "rev-parse", "refs/heads/source", local=True) != sha:
            raise ValueError("source revision")
        git(state, root, "init", "--quiet", ".", local=True)
        git(state, root, "fetch", "--quiet", mirror.as_uri(), sha, local=True)
        git(state, root, "checkout", "--quiet", "--detach", sha, local=True)
        bundle.unlink()
        return root, mirror, manifest["url"]
    finally:
        if alias == "tools" or sys.exc_info()[0] is not None:
            key.unlink(missing_ok=True)


def main(op):
    seal.install_sigterm()
    alias = os.environ.get("APP_ACQUIRE_ALIAS", "tools")
    src = os.environ.get("KD_SOURCE", "made-up")
    system = os.environ["KD_SYSTEM"]
    faults = os.environ.get("KD_FAULTS", "").split() if src == "made-up" else []
    state = Path(os.environ["RUNNER_TEMP"]) / ("app-peer" if op == "peer" else f"app-{alias}")
    diag = state / "diag"
    diag.mkdir(parents=True, exist_ok=True)
    seal.redirect(diag / "driver.log")
    code, errors = 0, []
    try:
        if op == "producer":
            seal.reserve(state)
        guard.guard(src, system, faults)
        if op == "peer":
            peer(state, system, os.environ["KD_SLOT"])
        elif op == "producer":
            slots = _parse_slots(os.environ["APP_SLOTS"])
            sha = dispatch_inputs()[alias + "_sha"]
            if src == "private" and not SHA.fullmatch(sha):
                guard.refuse(5, "invalid sha")
            produce(state, alias, system, slots, src, sha, faults)
        else:
            raise ValueError("op")
    except guard.Refused as error:
        code, errors = 1, [dict(code="POLICY-REFUSED", rule=error.rule)]
    except seal.Terminated:
        code, errors = 1, [dict(code="TIMEOUT")]
    except Exception:
        traceback.print_exc(file=sys.stderr)
        code, errors = 1, [dict(code="SOURCE-FETCH")]
    finally:
        for key in [n for n in os.environ if n.startswith("SOURCE_")]:
            os.environ.pop(key, None)
        if op == "producer":
            fields = dict(stage="acquire", failed=int(bool(errors)))
            if errors:
                ec = errors[0]["code"]
                fields.update(code=ec, **{"class": guard.CODES[ec]})
                if "rule" in errors[0]:
                    fields["rule"] = errors[0]["rule"]
            seal.say(**fields)
            digest = None
            try:
                digest = seal.summary([fields], diag)
            except Exception:
                code = 1
                seal.say(code="SEAL-FAILED", **{"class": "CI"})
            rec = dict(stage="acquire", alias=alias, errors=errors)
            if digest is not None:
                rec["summary_sha256"] = digest
            sealed = seal.seal_safe(state, diag, rec)
            if sealed is None:
                code = 1
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
