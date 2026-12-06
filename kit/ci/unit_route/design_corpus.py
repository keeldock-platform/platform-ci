"""Provision pinned private design-contract plans and corpus into owner-private storage."""

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import ssl
import tarfile
import urllib.request


@contextmanager
def _temp_env(environment, updates):
    saved = {key: environment.get(key) for key in updates}
    for key, value in updates.items():
        if value is None:
            environment.pop(key, None)
        else:
            environment[key] = value
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                environment.pop(key, None)
            else:
                environment[key] = value

REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
MAX_CORPUS_BYTES = 1024 * 1024 * 1024
TOKEN_KEY = "DESIGN_PLANS_READ_TOKEN"
CONFIG_KEY = "DESIGN_PLANS_CONFIG"


class _NoAuthRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            redirected.headers.pop("Authorization", None)
        return redirected


def take(environment):
    """Pop design-contract provisioning secrets before untrusted commands can observe them."""
    token = environment.pop(TOKEN_KEY, "")
    config = environment.pop(CONFIG_KEY, "")
    if not token and not config:
        return {}
    return {TOKEN_KEY: token, CONFIG_KEY: config}


def _parse_config(raw):
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        raise ValueError("unit-design-corpus") from None
    if type(data) is not dict:
        raise ValueError("unit-design-corpus")
    repo = data.get("repository")
    commit = data.get("commit")
    asset_id = data.get("asset_id")
    asset_sha256 = data.get("asset_sha256")
    asset_size = data.get("asset_size")
    corpus_dir = data.get("corpus_dir")
    if (type(repo) is not str or REPO_RE.fullmatch(repo) is None
            or type(commit) is not str or HEX40_RE.fullmatch(commit) is None
            or type(asset_id) is not int or asset_id <= 0
            or type(asset_sha256) is not str or HEX64_RE.fullmatch(asset_sha256) is None
            or type(asset_size) is not int or not (0 < asset_size <= MAX_CORPUS_BYTES)
            or type(corpus_dir) is not str or corpus_dir in (".", "..")
            or SEGMENT_RE.fullmatch(corpus_dir) is None):
        raise ValueError("unit-design-corpus")
    return dict(repository=repo, commit=commit, asset_id=asset_id,
                asset_sha256=asset_sha256, asset_size=asset_size, corpus_dir=corpus_dir)


def _fetch_plans(capture, design_root, repo, commit, token):
    plans_dir = design_root / "plans"
    plans_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    askpass = design_root / "askpass.sh"
    token_file = design_root / "askpass.token"
    try:
        token_file.write_text(token, encoding="utf-8")
        token_file.chmod(0o600)
        askpass.write_text(
            "#!/bin/sh\n"
            "case \"$1\" in\n"
            "  *Username*|*username*) printf '%s\\n' x-access-token ;;\n"
            "  *) cat \"$KD_PLANS_TOKEN_FILE\" ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        askpass.chmod(0o700)
        updates = dict(GIT_ASKPASS=str(askpass), GIT_TERMINAL_PROMPT="0",
                       KD_PLANS_TOKEN_FILE=str(token_file))
        url = f"https://github.com/{repo}.git"
        with _temp_env(capture.environment, updates):
            for argv in (["git", "init", "--quiet"],
                         ["git", "remote", "add", "origin", url],
                         ["git", "fetch", "--quiet", "--no-tags", "--depth=1", "origin", commit],
                         ["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"],
                         ["git", "remote", "remove", "origin"]):
                capture.run(argv, plans_dir, timeout=300)
        head = capture.run(["git", "rev-parse", "HEAD"], plans_dir, timeout=60).strip().decode()
        if head != commit:
            raise ValueError("unit-design-corpus")
    finally:
        for secret_file in (token_file, askpass):
            if secret_file.exists():
                secret_file.unlink()
    return plans_dir


def _download_asset(repo, asset_id, token, target, expected):
    url = f"https://api.github.com/repos/{repo}/releases/assets/{asset_id}"
    req = urllib.request.Request(url)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/octet-stream")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    ctx = ssl.create_default_context(
        cafile=os.environ.get("SSL_CERT_FILE") or os.environ.get("CURL_CA_BUNDLE"))
    opener = urllib.request.build_opener(
        _NoAuthRedirect(), urllib.request.HTTPSHandler(context=ctx))
    digest = hashlib.sha256()
    total = 0
    try:
        with opener.open(req, timeout=300) as response, target.open("wb") as handle:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > expected["asset_size"]:
                    raise ValueError("unit-design-corpus")
                digest.update(chunk)
                handle.write(chunk)
    except ValueError:
        raise
    except Exception:
        raise ValueError("unit-design-corpus") from None
    if total != expected["asset_size"] or digest.hexdigest() != expected["asset_sha256"]:
        raise ValueError("unit-design-corpus")


def _extract_corpus(archive, cache_root, corpus_dir):
    cache_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    resolved_root = cache_root.resolve()
    with tarfile.open(archive, "r:gz") as bundle:
        members = bundle.getmembers()
        for member in members:
            parts = PurePosixPath(member.name).parts
            if (not parts or parts[0] != corpus_dir
                    or any(part in ("", ".", "..") or part.startswith("/") for part in parts)):
                raise ValueError("unit-design-corpus")
            if not (member.isfile() or member.isdir()):
                raise ValueError("unit-design-corpus")
            dest = (cache_root / Path(*parts)).resolve()
            if not dest.is_relative_to(resolved_root):
                raise ValueError("unit-design-corpus")
        bundle.extractall(cache_root, members=members, filter="data")
    if not (cache_root / corpus_dir).is_dir():
        raise ValueError("unit-design-corpus")


def provision(capture, state, secrets):
    """Fetch pinned plans commit and verified v59 corpus into private storage on web-linux."""
    if not secrets:
        return None
    token = secrets.get(TOKEN_KEY, "")
    raw_config = secrets.get(CONFIG_KEY, "")
    if type(token) is not str or not token.strip() or type(raw_config) is not str or not raw_config:
        raise ValueError("unit-design-corpus")
    config = _parse_config(raw_config)
    design_root = state / "private" / "design-contract"
    design_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    plans_dir = _fetch_plans(capture, design_root, config["repository"], config["commit"], token)
    archive = design_root / "corpus.tar.gz"
    cache_root = design_root / "cache"
    try:
        _download_asset(config["repository"], config["asset_id"], token, archive, config)
        _extract_corpus(archive, cache_root, config["corpus_dir"])
    finally:
        if archive.exists():
            archive.unlink()
    corpus_path = cache_root / config["corpus_dir"]
    capture.environment["DESIGN_CONTRACT_PLANS_REPOSITORY"] = str(plans_dir)
    capture.environment["DESIGN_CONTRACT_CACHE_ROOT"] = str(cache_root)
    capture.environment["DESIGN_CONTRACT_CORPUS"] = str(corpus_path)
    return design_root
