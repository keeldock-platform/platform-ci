"""Run commands with all output in private files, and seal those files for the coordinator."""
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import tomllib
import urllib.request
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
import process_ownership
import public

ROOT = Path(__file__).resolve().parents[2]
RECIPIENT = (ROOT / "ci/diag-age-recipient.txt").read_text(encoding="ascii").strip()
OUTPUT_LIMIT = 16 * 1024 * 1024
RESERVE_BYTES = 64 * 1024 * 1024
AGE = {
    ("Linux", "x86_64"): ("linux-amd64.tar.gz", "cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10"),
    ("Linux", "aarch64"): ("linux-arm64.tar.gz", "6b8dc4333c53a5a57c9e5834e3a48f92605d7154014cd07269ff3327db5d37f4"),
    ("Darwin", "arm64"): ("darwin-arm64.tar.gz", "e2020b073c44f692685a24d6abc378817eb81ffaaf49fd0531ef8565f767f2f5"),
    ("Darwin", "x86_64"): ("darwin-amd64.tar.gz", "1d1e4bc66e1427edad7739ae7616157de0e79db8b6d2a1497d7d9925fb06a539"),
    ("Windows", "AMD64"): ("windows-amd64.zip", "f48d8f8f9ebe903ab5027ed067652f2cc1db94bc206976430133b905dcd8e8c7"),
    ("Windows", "ARM64"): ("windows-arm64.zip", "fae351336c8d5f30f93cc3ccdec16d1ed7851d68cdd6656d41955cc31a447c9d"),
}
PASSED_ON = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT",
             "SystemDrive", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "APPDATA",
             "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "RUSTUP_HOME", "DEVELOPER_DIR",
             "ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_NDK_HOME", "ANDROID_NDK_LATEST_HOME",
             "JAVA_HOME", "USER", "LOGNAME")


def environment(state, extra=None):
    """An allow list: no runner command files, no tokens, no ambient Git configuration."""
    env = {key: os.environ[key] for key in PASSED_ON if key in os.environ}
    temp = Path(state) / "tmp"
    temp.mkdir(parents=True, exist_ok=True)
    env.update(TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp), CI="true", LANG="C.UTF-8",
               CARGO_HOME=str(Path(state) / "cargo"), CARGO_TERM_COLOR="never", CARGO_INCREMENTAL="0",
               CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0", RUST_BACKTRACE="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GIT_LFS_SKIP_SMUDGE="1", RUSTUP_AUTO_INSTALL="0")
    env.update(extra or {})
    return env


class Capture:
    """One stage's private folder: numbered output files and a list of what ran."""
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.commands = []

    def run(self, argv, cwd, env, timeout):
        index = len(self.commands)
        out = self.directory / ("%03d.stdout" % index)
        err = self.directory / ("%03d.stderr" % index)
        env = dict(env)
        if Path(str(argv[0])).name in ("cargo", "rustc", "rustdoc"):
            # An explicit installed channel ignores rust-toolchain target auto-install requests.
            for folder in (Path(cwd), *Path(cwd).parents):
                spec = folder / "rust-toolchain.toml"
                if spec.is_file():
                    env["RUSTUP_TOOLCHAIN"] = tomllib.loads(spec.read_text())["toolchain"]["channel"]
                    break
        started = time.monotonic()
        record = dict(index=index, argv=[str(a) for a in argv], cwd=str(cwd), exit=None, cause="launch",
                      seconds=0.0)
        self.commands.append(record)
        try:
            program = shutil.which(str(argv[0]), path=env.get("PATH")) or str(argv[0])
            with out.open("wb") as stdout, err.open("wb") as stderr:
                owned = process_ownership.start([program] + record["argv"][1:], cwd=str(cwd), env=env,
                                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                                stderr=subprocess.PIPE)
                record["cause"] = _wait(owned, stdout, stderr, max(1.0, timeout))
                record["exit"] = owned.process.poll()
        except Exception as error:
            record["cause"] = ("disk-full" if isinstance(error, OSError) and error.errno == errno.ENOSPC else
                               "capture-io" if isinstance(error, OSError) else "launch")
            try:
                err.write_bytes(("could not run: %r\n" % error).encode("utf-8", "replace"))
            except OSError:
                pass
        record["seconds"] = round(time.monotonic() - started, 1)
        return Result(record, out, err)


class Result:
    def __init__(self, record, out, err):
        self.record, self.out, self.err = record, out, err
        self.ok = record["cause"] == "" and record["exit"] == 0

    def text(self):
        parts = [p.read_text(encoding="utf-8", errors="replace") for p in (self.err, self.out) if p.is_file()]
        return "\n".join(parts)


def _wait(owned, stdout, stderr, timeout):
    process, issues = owned.process, []

    def drain(source, target):
        total = 0
        try:
            while chunk := source.read1(65536):
                total += len(chunk)
                if total > OUTPUT_LIMIT:
                    if "capture-limit" not in issues:
                        issues.append("capture-limit")
                    # Keep the useful tail; this is explicitly incomplete, never a successful capture.
                    target.seek(0)
                    target.truncate()
                    total = len(chunk)
                target.write(chunk)
                target.flush()
        except OSError as error:
            issues.append("disk-full" if error.errno == errno.ENOSPC else "capture-io")
            # Keep draining so the child cannot deadlock on a full pipe.
            try:
                while source.read1(65536):
                    pass
            except OSError:
                pass

    threads = [threading.Thread(target=drain, args=pair, daemon=True)
               for pair in ((process.stdout, stdout), (process.stderr, stderr))]
    for thread in threads:
        thread.start()
    cause = ""
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        cause = "timeout"
    finally:
        try:
            owned.terminate()
        finally:
            owned.close()
        for thread in threads:
            thread.join(10)
        if any(t.is_alive() for t in threads):
            issues.append("capture-io")
        else:
            process.stdout.close()
            process.stderr.close()
    return "disk-full" if "disk-full" in issues else issues[0] if issues else cause


def install_age(directory, program="age"):
    if program not in ("age", "age-keygen"):
        raise ValueError("age member")
    override = os.environ.get("KD_AGE")
    if override:
        if os.environ.get("GITHUB_ACTIONS"):
            public.refuse(7, "KD_AGE", "unset it")
        return Path(override).with_name(program + (".exe" if os.name == "nt" else ""))
    binary = Path(directory) / (program + (".exe" if os.name == "nt" else ""))
    if binary.is_file():
        return binary
    suffix, digest = AGE[(platform.system(), platform.machine())]
    url = "https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-" + suffix
    with urllib.request.urlopen(url, timeout=60) as response:
        payload = response.read(32 * 1024 * 1024 + 1)
    if hashlib.sha256(payload).hexdigest() != digest:
        raise RuntimeError("age download does not match its pinned hash")
    member = "age/" + binary.name
    if suffix.endswith("zip"):
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            data = archive.read(member)
    else:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            data = archive.extractfile(member).read()
    binary.write_bytes(data)
    binary.chmod(0o700)
    return binary


def recipient():
    override = os.environ.get("KD_TEST_RECIPIENT")
    if override:
        if os.environ.get("GITHUB_ACTIONS"):
            public.refuse(7, "KD_TEST_RECIPIENT", "unset it")
        return override
    return RECIPIENT


def reserve(state):
    path = Path(state) / "reserve"
    if path.exists() or shutil.disk_usage(state).free < 3 * RESERVE_BYTES:
        return
    with path.open("wb") as handle:
        for _ in range(RESERVE_BYTES // (8 * 1024 * 1024)):
            handle.write(b"\0" * (8 * 1024 * 1024))


def seal(state, stage_directory, record, seq):
    """Encrypt one stage folder into the upload folder of this step."""
    state, stage_directory = Path(state), Path(stage_directory)
    (state / "reserve").unlink(missing_ok=True)
    age = install_age(state)
    stage_directory.mkdir(parents=True, exist_ok=True)
    (stage_directory / "record.json").write_text(json.dumps(record), encoding="utf-8")
    archive = state / ("part-%02d.tar" % seq)
    target = state / "upload" / ("%02d" % seq)
    target.mkdir(parents=True, exist_ok=True)
    pending = state / ("part-%02d.pending" % seq)
    with tarfile.open(archive, "w:gz") as bundle:
        for path in sorted(stage_directory.rglob("*")):
            if path.is_file() and not path.is_symlink():
                bundle.add(path, arcname=str(path.relative_to(stage_directory)))
    done = subprocess.run([str(age), "--encrypt", "--recipient", recipient(), "--output", str(pending),
                           str(archive)], stdin=subprocess.DEVNULL, capture_output=True, timeout=600,
                          env=environment(state))
    archive.unlink()
    if done.returncode and any(text in done.stderr.lower() for text in
                               (b"no space left", b"not enough space", b"disk full", b"os error 28", b"os error 112")):
        raise OSError(errno.ENOSPC, "sealing storage exhausted")
    if done.returncode or not pending.read_bytes()[:22] == b"age-encryption.org/v1\n":
        raise RuntimeError("sealing failed: %r" % done.stderr)
    output = target / ("part-%02d.age" % seq)
    os.replace(pending, output)
    shutil.rmtree(stage_directory, ignore_errors=True)
    return output
