"""Shared-slot Rust supply-chain tools, external parsers and KD_CI_* bindings."""

import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
from urllib.request import Request, urlopen
import zipfile

from kit.devlane.rust_tooling import ADVISORY_REPO, TOOLS as RUST_TOOLS

# Matches kit/devlane/rust_matrix_runner.py ADVISORY_DB_DIRECTORY for cargo-deny --offline.
ADVISORY_DB_DIRECTORY = "advisory-db-3157b0e258782691"
RUST_TOOLCHAIN = "1.99.1"
RUST_TOOL_NAMES = ("cargo-deny", "cargo-audit", "cargo-vet")
CARGO_MANIFESTS = ("Cargo.toml", "runtime/Cargo.toml", "fuzz/Cargo.toml")
AST_GREP_URL = (
    "https://github.com/ast-grep/ast-grep/releases/download/0.51.3/"
    "app-x86_64-unknown-linux-gnu.zip"
)
AST_GREP_ZIP_SHA256 = "22803eb0c5bf83164fb7fd76d4721d355ecf0c8466ef47342c1ec7d80897ca47"
AST_GREP_BIN_SHA256 = "9abc33cdb0e75c909bead3cefb94deccb1e4d71751392ff5f5bff7d1d09d6861"
TYPESCRIPT_URL = "https://registry.npmjs.org/typescript/-/typescript-6.0.3.tgz"
TYPESCRIPT_MEMBER = "package/lib/typescript.js"
TYPESCRIPT_SHA256 = "569177652966bd528c319171c7dd22860dbf72bde116cbc4f644f1d02bb12e39"
MAX_ARCHIVE = 128 * 1024 * 1024
MAX_MEMBERS = 20_000


def download(url, expected_sha256=None):
    request = Request(url, headers={"User-Agent": "platform-ci-unit-route/1"})
    with urlopen(request, timeout=60) as response:
        if getattr(response, "status", 200) != 200:
            raise ValueError("unit-shared-tool-download")
        payload = response.read(MAX_ARCHIVE + 1)
    if not payload or len(payload) > MAX_ARCHIVE:
        raise ValueError("unit-shared-tool-size")
    if expected_sha256 is not None and hashlib.sha256(payload).hexdigest() != expected_sha256:
        raise ValueError("unit-shared-tool-digest")
    return payload


def _safe_member_path(raw_name):
    path = PurePosixPath(raw_name)
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise ValueError("unit-shared-tool-path")
    return path


def _check_tar_member(member):
    path = _safe_member_path(member.name)
    if member.issym() or member.islnk() or member.isdev() or member.isfifo():
        raise ValueError("unit-shared-tool-path")
    return path


def _safe_tar_member(archive, target_name, mode):
    with tarfile.open(fileobj=io.BytesIO(archive), mode=mode) as bundle:
        members = bundle.getmembers()
        if not members or len(members) > MAX_MEMBERS:
            raise ValueError("unit-shared-tool-members")
        exact = "/" in target_name
        matches = []
        for member in members:
            path = _check_tar_member(member)
            matched = path.as_posix() == target_name if exact else path.name == target_name
            if member.isfile() and matched:
                matches.append(member)
        if len(matches) != 1 or matches[0].size > MAX_ARCHIVE:
            raise ValueError("unit-shared-tool-missing")
        stream = bundle.extractfile(matches[0])
        if stream is None:
            raise ValueError("unit-shared-tool-missing")
        return stream.read()


def _safe_zip_member(archive, target_name):
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        infos = bundle.infolist()
        if not infos or len(infos) > MAX_MEMBERS:
            raise ValueError("unit-shared-tool-members")
        matches = []
        for info in infos:
            path = _safe_member_path(info.filename)
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                raise ValueError("unit-shared-tool-path")
            if not info.is_dir() and path.name == target_name:
                matches.append(info)
        if len(matches) != 1 or matches[0].file_size > MAX_ARCHIVE:
            raise ValueError("unit-shared-tool-missing")
        return bundle.read(matches[0])


def install_rust_tools(capture, bin_dir):
    for name in RUST_TOOL_NAMES:
        url, checksum, _, version, mode = RUST_TOOLS[name]
        binary = _safe_tar_member(download(url, checksum), name, mode)
        target = bin_dir / name
        with target.open("xb") as output:
            output.write(binary)
        target.chmod(0o500)
        observed = capture.run([str(target), "--version"], bin_dir).decode("ascii", "strict")
        if observed.strip() != version:
            raise ValueError("unit-shared-tool-version")


def install_ast_grep(bin_dir):
    binary = _safe_zip_member(download(AST_GREP_URL, AST_GREP_ZIP_SHA256), "ast-grep")
    if hashlib.sha256(binary).hexdigest() != AST_GREP_BIN_SHA256:
        raise ValueError("unit-shared-tool-digest")
    target = bin_dir / "ast-grep"
    with target.open("xb") as output:
        output.write(binary)
    target.chmod(0o500)
    return target.resolve()


def install_typescript(tools_root):
    compiler = _safe_tar_member(download(TYPESCRIPT_URL), TYPESCRIPT_MEMBER, "r:gz")
    if hashlib.sha256(compiler).hexdigest() != TYPESCRIPT_SHA256:
        raise ValueError("unit-shared-tool-digest")
    directory = tools_root / "typescript"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = directory / "typescript.js"
    with target.open("xb") as output:
        output.write(compiler)
    target.chmod(0o444)
    return target.resolve()


def _require_no_symlinks(directory):
    if directory.is_symlink():
        raise ValueError("unit-shared-advisory-link")
    for root, directories, files in os.walk(directory, followlinks=False):
        if any((Path(root) / entry).is_symlink() for entry in directories + files):
            raise ValueError("unit-shared-advisory-link")


def prepare_advisory_db(capture, cargo_home):
    advisory = cargo_home / "advisory-db"
    capture.run(
        ["git", "-c", "core.symlinks=false", "clone", "--quiet", "--depth=1",
         "--", ADVISORY_REPO, str(advisory)],
        cargo_home, timeout=180,
    )
    revision = capture.run(["git", "-C", str(advisory), "rev-parse", "--verify", "HEAD"],
                           cargo_home).decode("ascii", "strict").strip()
    if len(revision) != 40 or any(char not in "0123456789abcdef" for char in revision):
        raise ValueError("unit-shared-advisory-revision")
    _require_no_symlinks(advisory)
    deny_root = cargo_home / "advisory-dbs"
    deny_root.mkdir(mode=0o700, exist_ok=True)
    destination = deny_root / ADVISORY_DB_DIRECTORY
    shutil.copytree(advisory, destination, symlinks=True)
    _require_no_symlinks(destination)


SKIP_CARGO_DIRS = frozenset((".git", "target", "node_modules", ".ci-tools"))


def discover_cargo_manifests(project):
    found = []
    seen = set()
    for manifest in CARGO_MANIFESTS:
        path = project / manifest
        if path.is_file() and not path.is_symlink():
            found.append(manifest)
            seen.add(manifest)
    extra = []
    for root_str, dirs, files in os.walk(project, followlinks=False):
        root = Path(root_str)
        dirs[:] = sorted(
            name for name in dirs
            if name not in SKIP_CARGO_DIRS and not (root / name).is_symlink()
        )
        if "Cargo.lock" in files and "Cargo.toml" in files:
            manifest_path = root / "Cargo.toml"
            if manifest_path.is_file() and not manifest_path.is_symlink():
                rel = manifest_path.relative_to(project).as_posix()
                if rel not in seen:
                    extra.append(rel)
                    seen.add(rel)
    return found + sorted(extra)


def fetch_cargo_manifests(capture, project):
    for manifest in discover_cargo_manifests(project):
        capture.run(
            ["cargo", "fetch", "--config", "http.multiplexing=false",
             "--config", "net.retry=5", "--manifest-path", manifest, "--locked"],
            project, timeout=600,
        )


def _sync_default_cargo_cache(cargo_home, home_dir=None):
    base = Path(home_dir or os.environ.get("HOME") or Path.home())
    default_cargo = base / ".cargo"
    if default_cargo.is_symlink():
        raise ValueError("unit-shared-cargo-home")
    for subdir in ("registry", "git"):
        source = cargo_home / subdir
        if source.is_dir() and not source.is_symlink():
            default_cargo.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copytree(source, default_cargo / subdir, symlinks=False, dirs_exist_ok=True)


def _external_executable(name, search_path, project_root):
    found = shutil.which(name, path=search_path)
    if not found:
        raise ValueError("unit-shared-tool-missing")
    resolved = Path(found).resolve()
    if not resolved.is_file() or resolved.is_relative_to(project_root):
        raise ValueError("unit-shared-tool-inside-source")
    return str(resolved)


def _toolchain_cargo(capture, state, project_root):
    raw = capture.run(["rustup", "which", "--toolchain", RUST_TOOLCHAIN, "cargo"], state)
    found = raw.decode("ascii", "strict").strip()
    if not found:
        raise ValueError("unit-shared-tool-missing")
    resolved = Path(found).resolve()
    if not resolved.is_file() or resolved.is_relative_to(project_root):
        raise ValueError("unit-shared-tool-inside-source")
    return str(resolved)


def _private_dir(control, path):
    if control.call("private-dir", dict(path=str(path))) != {"path": str(path)}:
        raise ValueError("unit-shared-private-dir")
    return path


def prepare(context):
    capture, state, project, control = (
        context.capture, context.state, context.project, context.control
    )
    project_root = project.resolve()
    base_path = capture.environment.get("PATH", os.environ.get("PATH", ""))
    node_bin = _external_executable("node", base_path, project_root)
    cargo_bin = _toolchain_cargo(capture, state, project_root)
    tools_root = state / "public-tools"
    bin_dir = tools_root / "bin"
    bin_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    install_rust_tools(capture, bin_dir)
    ast_grep_bin = install_ast_grep(bin_dir)
    compiler_js = install_typescript(tools_root)
    capture.environment["PATH"] = f"{bin_dir}{os.pathsep}{base_path}" if base_path else str(bin_dir)
    cargo_home = (Path(capture.environment["CARGO_HOME"])
                  if "CARGO_HOME" in capture.environment
                  else _private_dir(control, state / "private/shared-cargo-home"))
    capture.environment["CARGO_HOME"] = str(cargo_home)
    prepare_advisory_db(capture, cargo_home)
    fetch_cargo_manifests(capture, project)
    _sync_default_cargo_cache(cargo_home)
    private_run = _private_dir(control, state / "private/graph-audit")
    kit_repo = (state / "public-kit").resolve()
    if not kit_repo.is_dir() or kit_repo.is_relative_to(project_root):
        raise ValueError("unit-shared-kit-repo")
    capture.run(["go", "mod", "download"], kit_repo, timeout=300)
    identity = context.planned[2].data()["identity"]
    capture.environment.update(
        KD_CI_SOURCE_SHA=identity["source_sha"],
        KD_CI_TOOL_KIT=str(kit_repo),
        KD_CI_TYPESCRIPT_COMPILER=str(compiler_js),
        KD_CI_NODE=node_bin,
        KD_CI_CARGO=cargo_bin,
        KD_CI_AST_GREP=str(ast_grep_bin),
        KD_CI_PRIVATE_RUN_DIR=str(private_run),
        KD_CI_GRAPH_AUDIT_REPORT=str(capture.directory / "graph-audit-report.json"),
    )
