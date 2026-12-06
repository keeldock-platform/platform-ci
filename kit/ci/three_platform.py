"""Captured three-platform validation and credential-free native qualification.

Source acquisition delegates to the pinned maintained wrapper; the existing
log_canary scanner is shared with the lane-H public observer.
"""

import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
import threading
import urllib.request
import zipfile
import production_profile
import cleanup_work
import linux_qualification
import process_ownership
from runtime_format import driver as runtime_format
from diagnostic import execution as diagnostic_execution
from diagnostic import selection as diagnostic_selection
from machines import catalog, environment as machine_environment
from machines import execution as machine_execution, provision as machine_provision

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "kit/confinement"))
import log_canary

RECIPIENT = "age1sd0qlq7jsjng2rcvjzq8nzpaaft2v3edfhuw96p9rly56w793e8s6anq45"
KIT_SHA = "7c1b0351ca49e6ec7a371ba65b75095edcfb5f72"
# Diagnostic ceiling for observing full-tree cleanup; Intel production budget is unproven.
CLEANUP_DIAGNOSTIC_SECONDS = 180
AGE = {
    ("Linux", "aarch64"): (
        "linux-arm64.tar.gz", "6b8dc4333c53a5a57c9e5834e3a48f92605d7154014cd07269ff3327db5d37f4"),
    ("Windows", "ARM64"): (
        "windows-arm64.zip", "fae351336c8d5f30f93cc3ccdec16d1ed7851d68cdd6656d41955cc31a447c9d"),
    ("Linux", "x86_64"): ("linux-amd64.tar.gz", "cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10"),
    ("Darwin", "arm64"): ("darwin-arm64.tar.gz", "e2020b073c44f692685a24d6abc378817eb81ffaaf49fd0531ef8565f767f2f5"),
    ("Darwin", "x86_64"): ("darwin-amd64.tar.gz", "1d1e4bc66e1427edad7739ae7616157de0e79db8b6d2a1497d7d9925fb06a539"),
    ("Windows", "AMD64"): ("windows-amd64.zip", "f48d8f8f9ebe903ab5027ed067652f2cc1db94bc206976430133b905dcd8e8c7"),
}
STAGES = ("helpers", "trusted-wrapper", "acquisition", "toolchains", "capture", "root-format", "root-check", "root-clippy", "root-test",
          "runtime-format", "runtime-check", "runtime-clippy", "runtime-test", "node-install",
          "kit-typecheck", "kit-test", "host-typecheck", "host-test", "shell-typecheck", "shell-test")
CAPTURE_LIMIT = 16 * 1024 * 1024
ACQUISITION_TEST_SHA256 = "d9a8760c9469a76ecfe449dd74ca836f18cf6d4e9dd1d3abd81c54f5f1dd61ea"


def clean_environment():
    # Preserve native process/toolchain prerequisites; omit provider output channels,
    # Git authentication/hooks, Node preloads and all source-token inputs.
    allowed = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
               "TEMP", "TMP", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME", "LOCALAPPDATA", "APPDATA",
               "SystemDrive", "ProgramFiles", "ProgramFiles(x86)",
               "VCINSTALLDIR", "VSINSTALLDIR", "VCToolsInstallDir", "WindowsSdkDir",
               "WindowsSDKVersion", "UCRTVersion", "UniversalCRTSdkDir", "LIB", "LIBPATH", "INCLUDE")
    env = {key: os.environ[key] for key in allowed if key in os.environ}
    if os.environ.get("VALIDATION_MACHINE") == "ios":
        env.update({key: os.environ[key] for key in ("USER", "LOGNAME") if key in os.environ})
    if os.name == "nt":
        # Match the kit's approved native tool layout; no ambient config roots.
        env.update(SYSTEMROOT=r"C:\Windows", WINDIR=r"C:\Windows", PROGRAMDATA=r"C:\ProgramData")
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0", CARGO_BUILD_JOBS="2", CI="true", CGO_ENABLED="0", GOTOOLCHAIN="local")
    return env


class PipeCapture:
    """Children inherit pipes, never runner capture-file handles; success waits for EOF."""
    def __init__(self, process, stdout, stderr):
        self.lock = threading.Lock()
        self.stopped = False
        self.total = 0
        self.overflow = False
        self.failed = False
        self.threads = []
        for source, destination in ((process.stdout, stdout), (process.stderr, stderr)):
            thread = threading.Thread(target=self.drain, args=(source, destination), daemon=True)
            self.threads.append(thread)
            thread.start()

    def drain(self, source, destination):
        try:
            while chunk := source.read1(65536):
                with self.lock:
                    if self.stopped:
                        return
                    remaining = max(0, CAPTURE_LIMIT + 1 - self.total)
                    self.overflow |= len(chunk) > remaining or self.total + len(chunk) > CAPTURE_LIMIT
                    chunk = chunk[:remaining]
                    destination.write(chunk)
                    destination.flush()
                    self.total += len(chunk)
        except Exception:
            with self.lock:
                if not self.stopped:
                    self.failed = True
        finally:
            try:
                source.close()
            except Exception:
                with self.lock:
                    self.failed = True

    def pending(self):
        return any(thread.is_alive() for thread in self.threads)

    def join(self, timeout):
        for thread in self.threads:
            thread.join(timeout / len(self.threads))

    def stop(self):
        # Synchronize with writers before the caller closes its files, including
        # exceptional termination. A blocked descendant can hold only a pipe.
        with self.lock:
            self.stopped = True


class Capture:
    def __init__(self, directory):
        self.directory = directory
        directory.mkdir(mode=0o700)
        self.records = []
        self.test_root = directory.parent.resolve() / (directory.name + "-test-root")
        self.test_root.mkdir(mode=0o700)
        self.environment = {"KEELDOCK_POLICY_TEST_ROOT": str(self.test_root)}
        self.deadline = time.monotonic() + 105 * 60

    def run(self, argv, cwd, expected=0, timeout=120):
        timeout = min(timeout, self.deadline - time.monotonic())
        assert timeout > 0
        index = len(self.records)
        started = time.monotonic()
        # Resolve Windows .cmd launchers through the executable, with no shell=True.
        if os.name == "nt" and argv[0] == "npm":
            node = Path(shutil.which("node"))
            argv = [str(node), str(node.parent / "node_modules/npm/bin/npm-cli.js")] + argv[1:]
        out = self.directory / (str(index) + ".stdout")
        err = self.directory / (str(index) + ".stderr")
        record = dict(argv=argv, cwd=str(cwd), exit=None, cause="launch", seconds=0)
        self.records.append(record)
        with out.open("xb") as stdout, err.open("xb") as stderr:
            allowed = {"PATH", "CARGO_HOME", "CARGO_NET_OFFLINE", "PLAYWRIGHT_BROWSERS_PATH",
                       "KEELDOCK_POLICY_TEST_ROOT", "ANDROID_SERIAL", "ANDROID_HOME",
                       "ANDROID_SDK_ROOT", "KD_CI_SIMULATOR_UDID",
                       "DESIGN_CONTRACT_EVIDENCE_ROOT", "DESIGN_CONTRACT_BASE_URL_OVERRIDE",
                       "DESIGN_CONTRACT_PLANS_REPOSITORY", "DESIGN_CONTRACT_CACHE_ROOT",
                       "DESIGN_CONTRACT_CORPUS",
                       "KD_CI_SOURCE_SHA", "KD_CI_TOOL_KIT", "KD_CI_TYPESCRIPT_COMPILER",
                       "KD_CI_NODE", "KD_CI_CARGO", "KD_CI_AST_GREP",
                       "KD_CI_PRIVATE_RUN_DIR", "KD_CI_GRAPH_AUDIT_REPORT"}
            assert set(self.environment) <= allowed
            assert self.environment["KEELDOCK_POLICY_TEST_ROOT"] == str(self.test_root)
            evidence = self.environment.get("DESIGN_CONTRACT_EVIDENCE_ROOT")
            assert not evidence or Path(evidence).resolve().is_relative_to(self.test_root.resolve())
            state_root = self.directory.parent.resolve()
            for key in ("DESIGN_CONTRACT_PLANS_REPOSITORY", "DESIGN_CONTRACT_CACHE_ROOT",
                        "DESIGN_CONTRACT_CORPUS"):
                value = self.environment.get(key)
                assert not value or Path(value).resolve().is_relative_to(state_root)
            report = self.environment.get("KD_CI_GRAPH_AUDIT_REPORT")
            assert not report or Path(report).resolve().is_relative_to(self.directory.resolve())
            assert "CARGO_NET_OFFLINE" not in self.environment or self.environment["CARGO_NET_OFFLINE"] == "true"
            owned = process_ownership.start(argv, cwd=cwd, env=dict(clean_environment(), **self.environment),
                                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            process = owned.process
            record["owned_pid"] = process.pid
            pipes = None
            cause = ""
            original_cause = ""
            cleanup_complete = True
            stop_at = time.monotonic() + timeout
            try:
                pipes = PipeCapture(process, stdout, stderr)
                while True:
                    remaining = stop_at - time.monotonic()
                    if remaining <= 0:
                        cause = "timeout"
                        break
                    if pipes.overflow or pipes.failed:
                        cause = "output_limit" if pipes.overflow else "capture"
                        break
                    try:
                        process.wait(timeout=min(0.2, remaining))
                        if not pipes.pending():
                            break
                        pipes.join(min(0.2, remaining))
                    except subprocess.TimeoutExpired:
                        pass
            except Exception:
                cause = "capture"
            finally:
                original_cause = cause
                try:
                    # Own the group/job independently of the direct child's exit.
                    # This also removes background descendants on normal completion.
                    owned.terminate()
                except Exception:
                    cleanup_complete = False
                finally:
                    try:
                        owned.close()
                    except Exception:
                        cleanup_complete = False
                if pipes is not None:
                    pipes.join(5)
                    cleanup_complete &= not pipes.pending()
                    pipes.stop()
                if not cleanup_complete:
                    cause = "capture_cleanup"
                elif pipes is not None and pipes.overflow:
                    cause = "output_limit"
                elif pipes is not None and pipes.failed:
                    cause = "capture"
                code = process.poll()
                record.update(exit=code, cause=cause, original_cause=original_cause,
                              cleanup_complete=cleanup_complete, readers_joined=pipes is not None and not pipes.pending(),
                              seconds=time.monotonic() - started)
        assert not cause and code == expected
        return out.read_bytes()


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def remove_tree(path):
    def writable(function, filename, unused_error):
        os.chmod(filename, stat.S_IREAD | stat.S_IWRITE)
        function(filename)
    shutil.rmtree(path, onerror=writable)


def cleanup_run(capture, project, source_mode, sealed):
    remove_tree(capture.test_root)
    if not source_mode:
        remove_tree(project)
    if sealed:
        remove_tree(capture.directory)


def prepare_bridge(capture, directory):
    assert capture.run(["go", "version"], directory).startswith(b"go version go1.27.4 ")
    kit = directory / "public-kit"
    kit.mkdir()
    capture.run(["git", "init", "--quiet"], kit)
    capture.run(["git", "remote", "add", "origin", "https://github.com/keeldock-platform/ci-kit.git"], kit)
    capture.run(["git", "fetch", "--quiet", "--no-tags", "--depth=1", "origin", KIT_SHA], kit)
    capture.run(["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"], kit)
    assert capture.run(["git", "rev-parse", "HEAD"], kit).decode().strip() == KIT_SHA
    target = kit / "cmd/three-platform-acquire/main.go"
    target.parent.mkdir()
    shutil.copyfile(ROOT / "kit/ci/trusted_acquisition.go", target)
    shutil.copyfile(ROOT / "kit/ci/trusted_acquisition_test.go", target.with_name("main_test.go"))
    capture.run(["go", "mod", "verify"], kit, timeout=600)
    fixture = kit / "internal/acquire/acquire_test.go"
    original = fixture.read_bytes()
    fixture.write_bytes(portable_acquisition_fixture(original))
    try:
        capture.run(["go", "test", "./internal/acquire", "./internal/process", "./internal/github", "./cmd/three-platform-acquire"], kit, timeout=600)
    finally:
        fixture.write_bytes(original)
    assert hashlib.sha256(fixture.read_bytes()).hexdigest() == ACQUISITION_TEST_SHA256
    capture.run(["git", "diff", "--exit-code", "--", "internal/acquire/acquire_test.go"], kit)
    binary = directory / ("trusted-acquisition.exe" if os.name == "nt" else "trusted-acquisition")
    capture.run(["go", "build", "-trimpath", "-mod=readonly", "-o", str(binary), "./cmd/three-platform-acquire"], kit, timeout=600)
    refusal_index = len(capture.records)
    capture.run([str(binary)], directory, expected=1)  # intentional negative control, not the lease
    capture.records[refusal_index]["purpose"] = "bridge-negative-control"
    assert (capture.directory / (str(refusal_index) + ".stderr")).read_bytes() == b"FAIL REPOSITORY\n"
    if os.name == "nt":
        import windows_verifier_preflight
        capture.run([sys.executable, "-B", str(ROOT / "kit/ci/test_windows_verifier_preflight.py")], directory)
        windows_verifier_preflight.qualify(capture, directory, kit, KIT_SHA, remove_tree)
    return kit, binary


def portable_acquisition_fixture(payload):
    # The pinned test's three POSIX root paths refuse before the intended Windows
    # callback. Correct only fixture path construction, retaining every assertion.
    assert hashlib.sha256(payload).hexdigest() == ACQUISITION_TEST_SHA256
    before = b'Git: "/trusted/git", CredentialHelper: "/trusted/helper"'
    after = b'Git: filepath.Join(root, "trusted-git"), CredentialHelper: filepath.Join(root, "trusted-helper")'
    assert payload.count(before) == 3
    return payload.replace(before, after)


class SourceLease:
    def __init__(self, capture, directory, authority):
        self.capture, self.directory, self.authority = capture, directory, authority
        self.process = None
        self.streams = []
        self.record = None

    def acquire(self):
        kit, binary = self.directory / "public-kit", self.directory / ("trusted-acquisition.exe" if os.name == "nt" else "trusted-acquisition")
        env = clean_environment()
        env.update(self.authority, ACQUISITION_STATE=str(self.directory), TRUSTED_KIT_ROOT=str(kit))
        self.streams = [(self.capture.directory / ("lease." + suffix)).open("xb") for suffix in ("stdout", "stderr")]
        self.started = time.monotonic()
        self.record = dict(argv=[str(binary)], cwd=str(Path.cwd()), exit=None, cause="launch", seconds=0,
                           purpose="trusted-acquisition-lease", stdout="lease.stdout", stderr="lease.stderr")
        self.capture.records.append(self.record)
        try:
            self.process = subprocess.Popen([str(binary)], env=env, stdin=subprocess.PIPE,
                                            stdout=self.streams[0], stderr=self.streams[1], start_new_session=os.name != "nt")
        except Exception:
            self.record["seconds"] = time.monotonic() - self.started
            for stream in self.streams:
                stream.close()
            raise
        finally:
            self.authority.clear()
            env.clear()
        self.record["cause"] = ""
        deadline = time.monotonic() + 600
        ready = self.directory / "acquired.json"
        while not ready.exists():
            code = self.process.poll()
            self.record.update(exit=code, seconds=time.monotonic() - self.started)
            assert code is None and time.monotonic() < deadline
            time.sleep(0.1)
        data = json.loads(ready.read_text())
        root = Path(data["root"])
        assert root.is_dir() and not root.is_symlink() and root.is_relative_to(self.directory / "owned-source")
        assert data["sha"] == os.environ["SOURCE_SHA"]
        return root

    def close(self):
        if self.process is None:
            return
        close_started = time.monotonic()
        self.record.update(close_allowance_seconds=CLEANUP_DIAGNOSTIC_SECONDS,
                           close_allowance_kind="diagnostic", release_complete=False)
        try:
            if self.process.stdin:
                try:
                    self.process.stdin.close()
                except BrokenPipeError:
                    pass
            code = self.process.wait(timeout=CLEANUP_DIAGNOSTIC_SECONDS)
            if code != 0:
                self.record["cause"] = "close_nonzero"
                raise AssertionError("source-close")
            self.record["release_complete"] = True
        except subprocess.TimeoutExpired:
            self.record.update(cause="timeout", original_cause="timeout")
            raise
        finally:
            self.record["close_seconds"] = time.monotonic() - close_started
            try:
                if self.process.poll() is None:
                    if os.name == "nt":
                        subprocess.run(
                            ["taskkill", "/PID", str(self.process.pid), "/T", "/F"],
                            stdout=self.streams[1], stderr=self.streams[1],
                            timeout=15, check=False)
                    else:
                        os.killpg(self.process.pid, signal.SIGKILL)
                    self.process.wait(timeout=15)
            finally:
                self.record["lease_reaped"] = self.process.poll() is not None
                if self.record["exit"] is None:
                    self.record.update(exit=self.process.returncode,
                                       seconds=time.monotonic() - self.started)
                for stream in self.streams:
                    stream.close()


def take_authority(environment):
    authority = {key: environment.get(key, "") for key in (
        "GITHUB_REPOSITORY", "GITHUB_EVENT_NAME", "GITHUB_REF", "GITHUB_WORKFLOW_REF", "GITHUB_SHA",
        "REVIEWED_CONTROL_SHA", "SOURCE_SHA", "BASE_SHA", "REVIEWED_SOURCE_SHA", "REVIEWED_BASE_SHA",
        "REVIEWED_SOURCE_MAP_SHA256")}
    for key in ("SOURCE_READ_01", "SOURCE_MAP"):
        authority[key] = environment.pop(key, "")
    return authority


def fixture(path, canary):
    # Generated, source-free fixture. No product paths or product test names.
    for scope in (path, path / "runtime"):
        name = "qualification-runtime" if scope.name == "runtime" else "qualification-root"
        write(scope / "Cargo.toml", '[package]\nname = "' + name + '"\nversion = "0.0.0"\nedition = "2021"\n[workspace]\n')
        write(scope / "Cargo.lock", 'version = 4\n\n[[package]]\nname = "' + name + '"\nversion = "0.0.0"\n')
        write(scope / "src/lib.rs", '#[test]\nfn works() {\n    assert_eq!(2 + 2, 4);\n}\n')
    package = linux_qualification.node_package()
    write(path / "package.json", json.dumps(package))
    shutil.copyfile(ROOT / "ci/three-platform-node-lock.json", path / "package-lock.json")
    for name in ("kit", "host", "shell"):
        write(path / name / "index.ts", "const value: number = 4;\nexport { value };\n")
        write(path / name / "test.mjs", "import { test } from 'node:test';\nimport assert from 'node:assert/strict';\ntest('fixture', () => assert.equal(2 + 2, 4));\n")
    write(path / (canary + ".txt"), canary)
    write(path / "probe.py", "import sys, subprocess, base64\nvalue = " + repr(canary) + "\nprint(value)\nprint(value, file=sys.stderr)\nprint('::error::' + value)\nprint('\\x1b[31m' + value + '\\x1b[0m')\nprint(base64.b64encode(value.encode()).decode())\nsubprocess.run([sys.executable, '-c', 'import sys; print(' + repr(value) + ', file=sys.stderr)'], check=True)\nsys.exit(7)\n")


def acquire(capture, source, destination, sha):
    assert re.fullmatch(r"[a-f0-9]{40}", sha)
    # Same exact-object Git shape as the existing trusted bootstrap/return lanes;
    # the only remote here is a local synthetic repository (no token/environment).
    git = ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "credential.helper=",
           "-c", "submodule.recurse=false"]
    destination.mkdir()
    capture.run(git + ["init", "--quiet"], destination)
    capture.run(git + ["config", "core.autocrlf", "false"], destination)
    capture.run(git + ["remote", "add", "origin", source.as_uri()], destination)
    capture.run(git + ["fetch", "--quiet", "--no-progress", "--no-tags", "--depth=1", "origin", sha], destination)
    capture.run(git + ["checkout", "--quiet", "--detach", "FETCH_HEAD"], destination)
    assert capture.run(git + ["rev-parse", "HEAD"], destination).decode().strip() == sha
    capture.run(git + ["remote", "remove", "origin"], destination)


def install_age(directory):
    suffix, digest = AGE[(platform.system(), platform.machine())]
    url = "https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-" + suffix
    with urllib.request.urlopen(url, timeout=60) as response:
        payload = response.read(32 * 1024 * 1024 + 1)
    assert len(payload) <= 32 * 1024 * 1024 and hashlib.sha256(payload).hexdigest() == digest
    member = "age/age.exe" if os.name == "nt" else "age/age"
    if suffix.endswith("zip"):
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            data = archive.read(member)
    else:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            data = archive.extractfile(member).read()
    binary = directory / ("age.exe" if os.name == "nt" else "age")
    binary.write_bytes(data)
    binary.chmod(0o700)
    return binary


def seal(capture, directory, recipient, binding):
    assert recipient == RECIPIENT
    capture.deadline = time.monotonic() + 120  # sealing reserve after the work deadline
    upload = directory / "upload"
    upload.mkdir(mode=0o700)  # preexisting upload path refuses
    output = upload / "diagnostics.age"
    pending = directory / "pending.age"
    age = install_age(directory)
    write(capture.directory / "manifest.json", json.dumps(dict(binding=binding, commands=capture.records)))
    archive = directory / "diagnostics.tar"
    with tarfile.open(archive, "w") as bundle:
        members = sorted(capture.directory.rglob("*"))
        assert len(members) <= 4096 and sum(p.stat().st_size for p in members if p.is_file()) <= 128 * 1024 * 1024
        for path in members:
            assert not path.is_symlink()
            if path.is_file():
                bundle.add(path, arcname=str(path.relative_to(capture.directory)))
    capture.run([str(age), "--encrypt", "--recipient", recipient, "--output", str(pending), str(archive)], directory)
    with pending.open("rb") as envelope:
        assert pending.is_file() and envelope.read(32).startswith(b"age-encryption.org/v1\n")
    pending.rename(output)
    archive.unlink()
    return output


def helper_checks(capture, directory):
    for name in ("test_three_platform.py", "test_production_profile.py",
                 "test_linux_qualification.py", "test_diagnostic.py", "test_machines.py",
                 "apt_downloads/test_policy.py", "owned_linux/test_supervisor.py",
                 "runtime_format/test_driver.py", "cleanup_work/test_metrics.py"):
        capture.run([sys.executable, "-B", str(ROOT / "kit/ci" / name)], directory)


def full_pipeline(capture, project, stage, context):
    source_mode, directory, probe = context["source_mode"], context["directory"], context["probe"]
    if source_mode:
        if platform.system() == "Linux":
            stage("linux-inputs", lambda: linux_qualification.configure_source(capture, directory, os.environ))
        stage("node-install", lambda: capture.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], project, timeout=600))
        stage("runtime-node-install", lambda: capture.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], project / "runtime", timeout=600))
        if platform.system() == "Linux":
            stage("cargo-fetch", lambda: linux_qualification.fetch_source(capture, project))
        stage("capture", lambda: capture.run([sys.executable, "-c", "print('capture')"], directory))
    else:
        stage("capture", probe)
    for scope in ("root", "runtime"):
        cwd = project if scope == "root" else project / "runtime"
        for verb, args in (("format", ["fmt", "--all", "--check"]),
                           ("check", ["check", "--workspace", "--all-targets", "--locked"]),
                           ("clippy", ["clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"]),
                           ("test", ["test", "--workspace", "--locked", "--no-fail-fast"])):
            stage(scope + "-" + verb, lambda cwd=cwd, args=args, verb=verb:
                  runtime_format.check(capture, cwd) if verb == "format" else
                  (production_profile.rust_nonzero(capture.run(
                      ["cargo", "+1.99.1"] + args, cwd, timeout=1800)) if verb == "test"
                   else capture.run(["cargo", "+1.99.1"] + args, cwd, timeout=1800)))
    if not source_mode:
        stage("node-install", lambda: capture.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], project, timeout=600))
    if source_mode:
        scopes = {}
        stage("node-profile", lambda: scopes.update(production_profile.node_checks(capture, project, stage)))
        if os.name == "nt":
            stage("windows-profile", lambda: production_profile.windows_checks(capture, project, stage))
        elif platform.system() == "Linux" and "host" in scopes:
            stage("browser-profile", lambda: production_profile.browser_check(capture, project, scopes["host"], stage))
        stage("reports", lambda: production_profile.collect_reports(capture, project, scopes))
    else:
        for scope in ("kit", "host", "shell"):
            stage(scope + "-typecheck", lambda scope=scope: capture.run(["node", "node_modules/typescript/bin/tsc", "--noEmit", scope + "/index.ts"], project))
            stage(scope + "-test", lambda scope=scope: capture.run(["node", "--test", scope + "/test.mjs"], project))


def manifest_binding(selection, source_mode, states, cleanup_sample):
    binding = {key: os.environ.get(key) for key in
               ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS")}
    binding.update(mode="source" if source_mode else "synthetic", kit_sha=KIT_SHA,
                   source_sha=os.environ.get("SOURCE_SHA", ""),
                   base_sha=os.environ.get("BASE_SHA", ""),
                   source_map_sha256=os.environ.get("REVIEWED_SOURCE_MAP_SHA256", ""),
                   workflow_ref=os.environ.get("GITHUB_WORKFLOW_REF", ""),
                   repository=os.environ.get("GITHUB_REPOSITORY", ""), stages=states)
    binding.update(selection)
    binding["machine"] = os.environ.get("VALIDATION_MACHINE", "")
    binding["cleanup_work"] = cleanup_sample
    return binding


def execute():
    selection = diagnostic_selection.from_environment(os.environ)
    targeted = bool(selection["target_ids"])
    source_mode = os.environ.get("VALIDATION_MODE", "synthetic") == "source"
    machine_environment.validate(source_mode)
    machine = catalog.selected(selection, os.environ)
    diagnostic_selection.summary(selection, os.environ)
    authority = take_authority(os.environ)
    recipient = (ROOT / "ci/diag-age-recipient.txt").read_text().strip()
    assert recipient == RECIPIENT
    directory = Path(os.environ["RUNNER_TEMP"]) / "three-platform"
    if platform.system() == "Linux" and not targeted and not machine:
        linux_qualification.require_provision(directory, os.environ)
    else:
        directory.mkdir(mode=0o700)
    capture = Capture(directory / "capture")
    if platform.system() == "Linux" and not targeted and not machine:
        shutil.copytree(directory / "provision-capture", capture.directory / "public-provision")
    canary = hashlib.sha256(("three-platform:" + os.environ["GITHUB_RUN_ID"] + ":" + os.environ["RUNNER_OS"]).encode()).hexdigest()
    write(directory / "canary-config.json", json.dumps(log_canary.compute_config(canary)))
    project = directory / "project"
    lease = SourceLease(capture, directory, authority) if source_mode else None
    states = {}

    def stage(name, action):
        try:
            action()
            states[name] = "PASS"
        except Exception:
            states[name] = "FAIL"
        print("QUAL " + name + " " + states[name], flush=True)

    def acquisition():
        seed = directory / "seed"
        seed.mkdir()
        fixture(seed, canary)
        capture.run(["git", "init", "--quiet"], seed)
        capture.run(["git", "add", "."], seed)
        capture.run(["git", "-c", "user.name=qualification", "-c", "user.email=qualification@example.invalid",
                     "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "fixture"], seed)
        sha = capture.run(["git", "rev-parse", "HEAD"], seed).decode().strip()
        acquire(capture, seed, project, sha)
        remove_tree(seed)

    stage("helpers", lambda: helper_checks(capture, directory))
    stage("trusted-wrapper", lambda: prepare_bridge(capture, directory))
    if source_mode:
        try:
            if targeted or machine:
                assert all(states[key] == "PASS" for key in
                           ("helpers", "trusted-wrapper"))
            project = lease.acquire()
            states["acquisition"] = "PASS"
        except Exception:
            states["acquisition"] = "FAIL"
        print("QUAL acquisition " + states["acquisition"], flush=True)
    else:
        stage("acquisition", acquisition)

    def toolchains():
        if machine:
            machine_provision.prepare(capture, directory, machine)
            return
        if targeted:
            diagnostic_execution.prepare(capture, directory)
            return
        assert capture.run(["node", "--version"], directory).strip() == b"v24.22.1"
        capture.run(["rustup", "toolchain", "install", "1.99.1", "--profile", "minimal", "--component", "rustfmt,clippy"], directory, timeout=600)
        assert b"1.99.1" in capture.run(["cargo", "+1.99.1", "--version"], directory)

    stage("toolchains", toolchains)

    def probe():
        first = len(capture.records)
        capture.run([sys.executable, "probe.py"], project, expected=7)
        for suffix in ("stdout", "stderr"):
            assert canary.encode() in (capture.directory / (str(first) + "." + suffix)).read_bytes()
        assert (capture.directory / (str(first) + ".stderr")).read_bytes().count(canary.encode()) == 2

    if machine:
        machine_execution.guarded(capture, project, selection, states, dict(
            machine=machine, source_mode=source_mode, directory=directory, root=ROOT, stage=stage,
            probe=probe))
    elif targeted:
        if all(states.get(key) == "PASS" for key in
               ("helpers", "trusted-wrapper", "acquisition", "toolchains")):
            diagnostic_execution.run(capture, project, selection, stage)
    else:
        full_pipeline(capture, project, stage, dict(
            source_mode=source_mode, directory=directory, probe=probe))
    cleanup_sample = cleanup_work.sample(project)
    if source_mode:
        stage("source-close", lease.close)
    binding = manifest_binding(selection, source_mode, states, cleanup_sample)
    sealed = False
    try:
        seal(capture, directory, recipient, binding)
        sealed = True
        print("QUAL seal PASS", flush=True)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write("sealed=true\n")
    except Exception:
        print("QUAL seal FAIL", flush=True)
    finally:
        try:
            cleanup_run(capture, project, source_mode, sealed)
            print("QUAL cleanup PASS", flush=True)
        except Exception:
            print("QUAL cleanup FAIL", flush=True)
            sealed = False
    required = diagnostic_execution.required_stages(selection) if targeted else set(STAGES)
    if machine:
        required = machine_execution.required(selection, machine, source_mode)
    return 0 if sealed and required <= set(states) and all(
        value == "PASS" for value in states.values()) else 1


def provision_linux():
    selection = diagnostic_selection.from_environment(os.environ)
    assert platform.system() == "Linux"
    assert not any(os.environ.get(key) for key in ("SOURCE_READ_01", "SOURCE_MAP", "SOURCE_READER_TOKEN"))
    directory = Path(os.environ["RUNNER_TEMP"]) / "three-platform"
    directory.mkdir(mode=0o700)
    capture = Capture(directory / "provision-capture")
    try:
        linux_qualification.provision(capture, directory, ROOT, os.environ)
        print("QUAL linux-provision PASS", flush=True)
        return 0
    except Exception:
        print("QUAL linux-provision FAIL", flush=True)
        try:
            binding = {key: os.environ.get(key) for key in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS")}
            binding.update(mode="public-provision", source_acquisition="not-run", kit_sha=KIT_SHA)
            binding.update(selection)
            seal(capture, directory, RECIPIENT, binding)
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                output.write("sealed=true\n")
        except Exception:
            print("QUAL seal FAIL", flush=True)
        return 1
    finally:
        write(capture.directory / "provision-manifest.json", json.dumps(capture.records))
        remove_tree(capture.test_root)


if __name__ == "__main__":
    try:
        status = provision_linux() if sys.argv[1:] == ["--provision-linux"] else execute()
    except Exception:
        print("QUAL bootstrap FAIL", flush=True)
        status = 1
    raise SystemExit(status)
