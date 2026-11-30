"""Synthetic-only qualification of exact Git acquisition and age diagnostics.

No production credential input or private source mode is implemented here.
The existing log_canary scanner is shared with the lane-H public observer.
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
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "kit/confinement"))
import log_canary

RECIPIENT = "age1sd0qlq7jsjng2rcvjzq8nzpaaft2v3edfhuw96p9rly56w793e8s6anq45"
AGE = {
    ("Linux", "x86_64"): ("linux-amd64.tar.gz", "cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10"),
    ("Darwin", "arm64"): ("darwin-arm64.tar.gz", "e2020b073c44f692685a24d6abc378817eb81ffaaf49fd0531ef8565f767f2f5"),
    ("Darwin", "x86_64"): ("darwin-amd64.tar.gz", "1d1e4bc66e1427edad7739ae7616157de0e79db8b6d2a1497d7d9925fb06a539"),
    ("Windows", "AMD64"): ("windows-amd64.zip", "f48d8f8f9ebe903ab5027ed067652f2cc1db94bc206976430133b905dcd8e8c7"),
}
STAGES = ("helpers", "acquisition", "toolchains", "capture", "root-format", "root-check", "root-clippy", "root-test",
          "runtime-format", "runtime-check", "runtime-clippy", "runtime-test", "node-install",
          "kit-typecheck", "kit-test", "host-typecheck", "host-test", "shell-typecheck", "shell-test")


def clean_environment():
    # Preserve native process/toolchain prerequisites; omit provider output channels,
    # Git authentication/hooks, Node preloads and all source-token inputs.
    allowed = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
               "TEMP", "TMP", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME", "LOCALAPPDATA", "APPDATA",
               "SystemDrive", "ProgramFiles", "ProgramFiles(x86)", "ProgramData",
               "VCINSTALLDIR", "VSINSTALLDIR", "VCToolsInstallDir", "WindowsSdkDir",
               "WindowsSDKVersion", "UCRTVersion", "UniversalCRTSdkDir", "LIB", "LIBPATH", "INCLUDE")
    env = {key: os.environ[key] for key in allowed if key in os.environ}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0", CARGO_BUILD_JOBS="2", CI="true")
    return env


class Capture:
    def __init__(self, directory):
        self.directory = directory
        directory.mkdir(mode=0o700)
        self.records = []

    def run(self, argv, cwd, expected=0, timeout=120):
        index = len(self.records)
        started = time.monotonic()
        # Resolve Windows .cmd launchers through the executable, with no shell=True.
        if os.name == "nt" and argv[0] == "npm":
            node = Path(shutil.which("node"))
            argv = [str(node), str(node.parent / "node_modules/npm/bin/npm-cli.js")] + argv[1:]
        out = self.directory / (str(index) + ".stdout")
        err = self.directory / (str(index) + ".stderr")
        with out.open("xb") as stdout, err.open("xb") as stderr:
            process = subprocess.Popen(argv, cwd=cwd, env=clean_environment(), stdin=subprocess.DEVNULL,
                                       stdout=stdout, stderr=stderr, start_new_session=os.name != "nt")
            try:
                code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                   stdout=stderr, stderr=stderr, timeout=15, check=False)
                else:
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=15)
                code = -999
        self.records.append(dict(argv=argv, cwd=str(cwd), exit=code,
                                 seconds=time.monotonic() - started))
        assert out.stat().st_size + err.stat().st_size <= 16 * 1024 * 1024
        assert code == expected
        return out.read_bytes()


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def remove_tree(path):
    def writable(function, filename, unused_error):
        os.chmod(filename, stat.S_IREAD | stat.S_IWRITE)
        function(filename)
    shutil.rmtree(path, onerror=writable)


def fixture(path, canary):
    # Generated, source-free fixture. No product paths or product test names.
    for scope in (path, path / "runtime"):
        name = "qualification-runtime" if scope.name == "runtime" else "qualification-root"
        write(scope / "Cargo.toml", '[package]\nname = "' + name + '"\nversion = "0.0.0"\nedition = "2021"\n[workspace]\n')
        write(scope / "Cargo.lock", 'version = 4\n\n[[package]]\nname = "' + name + '"\nversion = "0.0.0"\n')
        write(scope / "src/lib.rs", '#[test]\nfn works() {\n    assert_eq!(2 + 2, 4);\n}\n')
    package = {"name": "qualification", "version": "0.0.0", "private": True,
               "devDependencies": {"typescript": "5.9.3"}}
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
    upload = directory / "upload"
    upload.mkdir(mode=0o700)  # preexisting upload path refuses
    output = upload / "diagnostics.age"
    pending = directory / "pending.age"
    age = install_age(directory)
    write(capture.directory / "manifest.json", json.dumps(dict(binding=binding, commands=capture.records)))
    archive = directory / "diagnostics.tar"
    with tarfile.open(archive, "w") as bundle:
        for path in sorted(capture.directory.iterdir()):
            assert path.is_file() and not path.is_symlink()
            bundle.add(path, arcname=path.name)
    capture.run([str(age), "--encrypt", "--recipient", recipient, "--output", str(pending), str(archive)], directory)
    assert pending.is_file() and pending.read_bytes().startswith(b"age-encryption.org/v1\n")
    pending.rename(output)
    archive.unlink()
    return output


def execute():
    assert os.environ.get("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch")
    assert os.environ.get("GITHUB_REPOSITORY") == "keeldock-platform/platform-ci"
    assert os.environ.get("GITHUB_REF") == "refs/heads/Moh-Bakr/exp-core-three-platform-1130"
    assert os.environ.get("RUNNER_DEBUG", "0") != "1"
    assert os.environ.get("ACTIONS_STEP_DEBUG", "false").lower() != "true"
    assert os.environ.get("ACTIONS_RUNNER_DEBUG", "false").lower() != "true"
    assert not any(os.environ.get(key) for key in ("SOURCE_READ_01", "SOURCE_READER_TOKEN"))
    recipient = (ROOT / "ci/diag-age-recipient.txt").read_text().strip()
    assert recipient == RECIPIENT
    directory = Path(os.environ["RUNNER_TEMP"]) / "three-platform"
    directory.mkdir(mode=0o700)
    capture = Capture(directory / "capture")
    canary = hashlib.sha256(("three-platform:" + os.environ["GITHUB_RUN_ID"] + ":" + os.environ["RUNNER_OS"]).encode()).hexdigest()
    write(directory / "canary-config.json", json.dumps(log_canary.compute_config(canary)))
    project = directory / "project"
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

    stage("helpers", lambda: capture.run([sys.executable, "-B", str(ROOT / "kit/ci/test_three_platform.py")], directory))
    stage("acquisition", acquisition)

    def toolchains():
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

    stage("capture", probe)
    for scope in ("root", "runtime"):
        cwd = project if scope == "root" else project / "runtime"
        for verb, args in (("format", ["fmt", "--all", "--check"]),
                           ("check", ["check", "--workspace", "--all-targets", "--locked"]),
                           ("clippy", ["clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"]),
                           ("test", ["test", "--workspace", "--locked"])):
            stage(scope + "-" + verb, lambda cwd=cwd, args=args: capture.run(["cargo", "+1.99.1"] + args, cwd, timeout=300))
    stage("node-install", lambda: capture.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], project, timeout=300))
    for scope in ("kit", "host", "shell"):
        stage(scope + "-typecheck", lambda scope=scope: capture.run(["node", "node_modules/typescript/bin/tsc", "--noEmit", scope + "/index.ts"], project))
        stage(scope + "-test", lambda scope=scope: capture.run(["node", "--test", scope + "/test.mjs"], project))
    binding = {key: os.environ.get(key) for key in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS")}
    binding.update(mode="synthetic", stages=states)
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
            remove_tree(project)
            remove_tree(capture.directory)
            print("QUAL cleanup PASS", flush=True)
        except Exception:
            print("QUAL cleanup FAIL", flush=True)
            sealed = False
    return 0 if sealed and len(states) == len(STAGES) and all(value == "PASS" for value in states.values()) else 1


if __name__ == "__main__":
    try:
        status = execute()
    except Exception:
        print("QUAL bootstrap FAIL", flush=True)
        status = 1
    raise SystemExit(status)
