"""Fetch exact revisions; the token exists only in the environment of the fetch commands."""
import json
import os
from pathlib import Path
import re
import tomllib
import urllib.request
import unicodedata

import capture as capture_module
import public

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
LOCKED_GIT = re.compile(r"git\+([^?#]+)[^#]*#([0-9a-f]{40})\Z")
SKIPPED = {".git", "target", "node_modules", "vendor"}
HELPER = ('!f() { test "$1" = get && printf "username=x-access-token\\npassword=%s\\n" "$KD_TOKEN"; }; f')


class FetchFailed(Exception):
    pass


def read_map(text):
    """Adapter for ci-kit acquire.SourceMap v1; a Core map need not call its root 'core'."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate field")
            result[key] = value
        return result
    try:
        if len(text.encode("utf-8")) > 16 << 10:
            raise ValueError("oversize")
        data = json.loads(text, object_pairs_hook=unique)
        if (set(data) != {"schema_version", "concern", "root", "sources"} or type(data["schema_version"]) is not int or data["schema_version"] != 1
                or data["concern"] != "core" or not isinstance(data["sources"], list)
                or not 1 <= len(data["sources"]) <= 32):
            raise ValueError("map schema")
        sources, ids, slots = {}, set(), set()
        for item in data["sources"]:
            if set(item) != {"alias", "owner", "repository", "repository_id", "branch", "secret_slot"}:
                raise ValueError("source schema")
            alias, owner, name = item["alias"], item["owner"], item["repository"]
            branch, slot, ident = item["branch"], item["secret_slot"], item["repository_id"]
            if (not re.fullmatch(r"[a-z][a-z0-9._-]{0,95}", alias) or not NAME.fullmatch(owner)
                    or not NAME.fullmatch(name) or not re.fullmatch(r"SOURCE_READ_(0[1-9]|[12][0-9]|3[0-2])", slot)
                    or type(ident) is not int or not 0 < ident < 2**63 or alias in sources or ident in ids or slot in slots
                    or not valid_branch(branch)):
                raise ValueError("source identity")
            sources[alias] = dict(url="https://github.com/%s/%s" % (owner, name), full_name=owner+"/"+name,
                                  id=ident, slot=slot, branch=branch)
            ids.add(ident); slots.add(slot)
        root = data["root"]
        if root not in sources or sources[root]["slot"] != "SOURCE_READ_01" or any(
                value["slot"] == "SOURCE_READ_01" for key, value in sources.items() if key != root):
            raise ValueError("root binding")
        # Reuse exactly the registered Core credential; additional entries do not grant Tools access.
        return {"core": sources[root]}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise FetchFailed("SOURCE_MAP does not match the registered Core schema") from None


def valid_branch(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 200:
        return False
    if any(unicodedata.category(c) == "Cc" for c in value) or any(c in value for c in " ~^:?*[\\"):
        return False
    if any(x in value for x in ("..", "@{", "//")) or value.startswith(("-", "/")) or value.endswith(("/", ".", ".lock")):
        return False
    return not any(part.startswith(".") or part.endswith(".lock") for part in value.split("/"))


def check_identity(source, token):
    request = urllib.request.Request("https://api.github.com/repos/" + source["full_name"], headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "User-Agent": "app-ci"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = json.load(response)
    if data.get("id") != source["id"] or data.get("full_name") != source["full_name"] or data.get("fork") is not False:
        public.refuse(6, "the answer for the mapped repository differs", "correct the source map")


class Fetcher:
    def __init__(self, state, capture, sources, local):
        self.state, self.capture, self.sources, self.local = Path(state), capture, sources, local
        self.empty = self.state / "empty"
        self.empty.mkdir(parents=True, exist_ok=True)

    def git(self, cwd, *args, token=""):
        prefix = ["git", "-c", "credential.helper=", "-c", "credential.helper=" + HELPER,
                  "-c", "credential.useHttpPath=true", "-c", "http.extraHeader=", "-c", "http.followRedirects=false",
                  "-c", "http.proxy=", "-c", "core.hooksPath=" + str(self.empty), "-c", "core.fsmonitor=false",
                  "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "filter.lfs.smudge=",
                  "-c", "filter.lfs.required=false", "-c", "core.autocrlf=false", "-c", "core.longpaths=true"]
        if self.local:
            prefix += ["-c", "protocol.file.allow=always"]
        env = capture_module.environment(self.state, {"KD_TOKEN": token} if token else None)
        result = self.capture.run(prefix + list(args), cwd, env, 900)
        if not result.ok:
            raise FetchFailed("git %s failed" % args[0])
        return result.out.read_text(encoding="utf-8", errors="replace").strip()

    def token(self, alias):
        if self.local:
            return ""
        token = os.environ.get(self.sources[alias]["slot"], "")
        if not token or any(c in token for c in "\r\n\0"):
            raise FetchFailed("no read token for %s: check existing %s" % (alias, self.sources[alias]["slot"]))
        check_identity(self.sources[alias], token)
        return token

    def root(self, alias, sha):
        if not SHA.match(sha):
            public.refuse(5, "a revision for %s is not 40 hex digits" % alias, "pass the full commit id")
        source, target = self.sources[alias], self.state / "s" / alias
        target.mkdir(parents=True)
        token = self.token(alias)
        self.git(target, "init", "--quiet", "--template=" + str(self.empty), ".")
        self.git(target, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--depth=1",
                 source.get("remote", source["url"]), sha, token=token)
        self.git(target, "checkout", "--quiet", "--detach", sha)
        if self.git(target, "rev-parse", "HEAD") != sha:
            raise FetchFailed("checkout of %s is not the requested revision" % alias)
        return target

    def mirror(self, alias, revisions):
        source, target = self.sources[alias], self.state / "m" / (alias + ".git")
        target.mkdir(parents=True)
        token = self.token(alias)
        self.git(target, "init", "--quiet", "--bare", "--template=" + str(self.empty), ".")
        self.git(target, "config", "uploadpack.allowAnySHA1InWant", "true")
        for sha in sorted(revisions):
            self.git(target, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--depth=1",
                     source.get("remote", source["url"]), "%s:refs/heads/pin-%s" % (sha, sha), token=token)
        return target


def pinned(roots, sources):
    """Private revisions named by the lock files of the fetched trees."""
    wanted, by_url = {}, {source["url"].lower(): alias for alias, source in sources.items()}
    for root in roots:
        for current, folders, files in os.walk(root):
            folders[:] = [f for f in folders if f not in SKIPPED]
            if "Cargo.lock" not in files:
                continue
            lock = tomllib.loads((Path(current) / "Cargo.lock").read_text(encoding="utf-8"))
            for package in lock.get("package", []):
                found = LOCKED_GIT.match(package.get("source", ""))
                if found:
                    alias = by_url.get(found.group(1).lower().removesuffix(".git"))
                    if alias:
                        wanted.setdefault(alias, set()).add(found.group(2))
    return wanted


def cargo_settings(mirrors, sources):
    """Cargo reads private Git dependencies from the local mirrors through Git rewrite rules."""
    pairs = []
    for alias, mirror in sorted(mirrors.items()):
        url = sources[alias]["url"]
        for written in (url, url + ".git"):
            pairs.append(("url.%s.insteadOf" % Path(mirror).as_uri(), written))
    pairs.append(("protocol.file.allow", "always"))
    env = {"CARGO_NET_GIT_FETCH_WITH_CLI": "true", "GIT_CONFIG_COUNT": str(len(pairs))}
    for index, (key, value) in enumerate(pairs):
        env["GIT_CONFIG_KEY_%d" % index] = key
        env["GIT_CONFIG_VALUE_%d" % index] = value
    return env
