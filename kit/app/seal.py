"""Private capture, pinned age installer, tar+age sealing, and closed-vocabulary output."""
import errno
import hashlib
import io
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import tomllib
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
import guard
import process_ownership

ROOT = Path(__file__).resolve().parents[2]
RECIPIENT = (ROOT / "ci/diag-age-recipient.txt").read_text(encoding="ascii").strip()
LIMIT = 16 * 1024 * 1024
RESERVE = 64 * 1024 * 1024
_OUT_FD = None
DISK_SIGNS = (b"no space left", b"not enough space", b"disk full", b"os error 28", b"os error 112")
AGE = {
    ("Linux", "x86_64"): ("linux-amd64.tar.gz", "cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10"),
    ("Linux", "aarch64"): ("linux-arm64.tar.gz", "6b8dc4333c53a5a57c9e5834e3a48f92605d7154014cd07269ff3327db5d37f4"),
    ("Darwin", "arm64"): ("darwin-arm64.tar.gz", "e2020b073c44f692685a24d6abc378817eb81ffaaf49fd0531ef8565f767f2f5"),
    ("Darwin", "x86_64"): ("darwin-amd64.tar.gz", "1d1e4bc66e1427edad7739ae7616157de0e79db8b6d2a1497d7d9925fb06a539"),
    ("Windows", "AMD64"): ("windows-amd64.zip", "f48d8f8f9ebe903ab5027ed067652f2cc1db94bc206976430133b905dcd8e8c7"),
    ("Windows", "ARM64"): ("windows-arm64.zip", "fae351336c8d5f30f93cc3ccdec16d1ed7851d68cdd6656d41955cc31a447c9d"),
}
ALLOW = (
    "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT",
    "SystemDrive", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "APPDATA",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "RUSTUP_HOME", "DEVELOPER_DIR", "JAVA_HOME",
    "USER", "LOGNAME",
)


class Terminated(BaseException):
    pass


def install_sigterm():
    def _stop(_sig, _frame):
        raise Terminated()
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _stop)


def env(state, extra=None):
    tmp = Path(state) / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    result = {k: os.environ[k] for k in ALLOW if k in os.environ}
    backtrace = "full" if os.environ.get("KD_DEBUG", "").lower() == "true" else "1"
    result.update(
        TMPDIR=str(tmp), TEMP=str(tmp), TMP=str(tmp), CI="true", LANG="C.UTF-8",
        CARGO_HOME=str(Path(state) / "cargo"), CARGO_TERM_COLOR="never", CARGO_INCREMENTAL="0",
        CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0", RUST_BACKTRACE=backtrace,
        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
        GIT_LFS_SKIP_SMUDGE="1", RUSTUP_AUTO_INSTALL="0",
    )
    result.update(extra or {})
    return result


def redirect(log_path):
    global _OUT_FD
    if _OUT_FD is None:
        _OUT_FD = os.dup(1)
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.dup2(fd, 1)
    os.dup2(fd, 2)
    os.close(fd)


def cap_file(path, limit=LIMIT):
    p = Path(path)
    if p.is_file() and p.stat().st_size > limit:
        with p.open("rb") as handle:
            handle.seek(-limit, os.SEEK_END)
            tail = handle.read(limit)
        p.write_bytes(tail)


def reserve(state):
    path = Path(state) / "reserve"
    if not path.exists() and shutil.disk_usage(state).free >= 3 * RESERVE:
        with path.open("wb") as handle:
            for _ in range(RESERVE // (8 * 1024 * 1024)):
                handle.write(b"\0" * (8 * 1024 * 1024))


def say(**fields):
    text = guard.line(fields)
    if text == "app-ci code=POLICY-REFUSED class=CI rule=8" or fields.get("code", "OK") != "OK":
        text = "::error::" + text
    os.write(_OUT_FD if _OUT_FD is not None else 1, (text + "\n").encode("ascii"))
    return text


def summary(rows, diag_dir):
    directory = Path(diag_dir)
    directory.mkdir(parents=True, exist_ok=True)
    payload = "".join(f"    {guard.line(row)}\n" for row in rows).encode("ascii")
    digest = hashlib.sha256(payload).hexdigest()
    (directory / "summary-status.txt").write_text("pending\n", encoding="ascii")
    (directory / "summary.txt").write_bytes(payload)
    (directory / "summary.sha256").write_text(digest + "\n", encoding="ascii")
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if os.environ.get("GITHUB_ACTIONS") and not target:
        raise RuntimeError("summary command file unavailable")
    if target:
        path = Path(target)
        if path.exists() and path.read_bytes():
            raise RuntimeError("unexpected pre-existing summary text")
        path.write_bytes(payload)
        if path.read_bytes() != payload:
            raise RuntimeError("summary readback differs")
    (directory / "summary-status.txt").write_text("written\n" if target else "local\n", encoding="ascii")
    return digest


def install_age(directory, prog="age"):
    if prog not in ("age", "age-keygen"):
        raise ValueError("age member")
    override = os.environ.get("KD_AGE")
    if override:
        if os.environ.get("GITHUB_ACTIONS"):
            guard.refuse(7, "KD_AGE on hosted runner")
        return Path(override).with_name(prog + (".exe" if os.name == "nt" else ""))
    binary = Path(directory) / (prog + (".exe" if os.name == "nt" else ""))
    if binary.is_file():
        return binary
    suffix, digest = AGE[(platform.system(), platform.machine())]
    url = f"https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-{suffix}"
    with urllib.request.urlopen(url, timeout=60) as response:
        payload = response.read(32 * 1024 * 1024 + 1)
    if hashlib.sha256(payload).hexdigest() != digest:
        raise RuntimeError("age hash mismatch")
    member = "age/" + binary.name
    if suffix.endswith("zip"):
        raw = zipfile.ZipFile(io.BytesIO(payload)).read(member)
    else:
        raw = tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz").extractfile(member).read()
    pending = binary.with_suffix(binary.suffix + ".tmp")
    pending.write_bytes(raw)
    pending.chmod(0o700)
    os.replace(pending, binary)
    return binary


def toolchain_channel(cwd):
    for folder in (Path(cwd), *Path(cwd).parents):
        spec = folder / "rust-toolchain.toml"
        if spec.is_file():
            return tomllib.loads(spec.read_text(encoding="utf-8"))["toolchain"]["channel"]
    return None


def run(argv, cwd, run_env, timeout, out_file, err_file):
    cause, issues = "", []
    run_env = dict(run_env)
    if Path(str(argv[0])).name in ("cargo", "rustc", "rustdoc"):
        channel = toolchain_channel(cwd)
        if channel:
            run_env["RUSTUP_TOOLCHAIN"] = channel

    def drain(src, dst):
        count = 0
        try:
            while chunk := src.read1(65536):
                count += len(chunk)
                if count > LIMIT:
                    if "capture-limit" not in issues:
                        issues.append("capture-limit")
                    dst.seek(0)
                    dst.truncate()
                    count = len(chunk)
                dst.write(chunk)
                dst.flush()
        except OSError as error:
            issues.append("disk-full" if error.errno == errno.ENOSPC else "capture-io")
            try:
                while src.read1(65536):
                    pass
            except OSError:
                pass

    exe = shutil.which(str(argv[0]), path=run_env.get("PATH")) or str(argv[0])
    cmd = [exe] + [str(arg) for arg in argv[1:]]
    with Path(out_file).open("wb") as stdout, Path(err_file).open("wb") as stderr:
        owned = process_ownership.start(
            cmd, cwd=str(cwd), env=run_env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        threads = [
            threading.Thread(target=drain, args=pair, daemon=True)
            for pair in ((owned.process.stdout, stdout), (owned.process.stderr, stderr))
        ]
        for thread in threads:
            thread.start()
        try:
            owned.process.wait(timeout=max(1.0, timeout))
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
                owned.process.stdout.close()
                owned.process.stderr.close()
        status = "disk-full" if "disk-full" in issues else (issues[0] if issues else cause)
        return owned.process.poll(), status


def seal(state, diag_dir, record, name="diag.age"):
    state, directory = Path(state), Path(diag_dir)
    (state / "reserve").unlink(missing_ok=True)
    directory.mkdir(parents=True, exist_ok=True)
    cap_file(directory / "driver.log")
    (directory / "record.json").write_text(json.dumps(record), encoding="utf-8", newline="\n")
    age = install_age(state)
    override = os.environ.get("KD_TEST_RECIPIENT")
    if override and os.environ.get("GITHUB_ACTIONS"):
        guard.refuse(7, "KD_TEST_RECIPIENT on hosted runner")
    archive = state / "diag.tar.gz"
    output = state / "upload" / name
    pending = state / (name + ".pending")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "w:gz") as bundle:
        for path in sorted(directory.rglob("*")):
            if path.is_file() and not path.is_symlink():
                bundle.add(path, arcname=path.relative_to(directory).as_posix())
    cmd = [str(age), "--encrypt", "--recipient", override or RECIPIENT, "--output", str(pending), str(archive)]
    done = subprocess.run(cmd, env=env(state), capture_output=True, timeout=300)
    archive.unlink(missing_ok=True)
    if done.returncode and any(s in done.stderr.lower() for s in DISK_SIGNS):
        raise OSError(errno.ENOSPC, "sealing storage exhausted")
    if done.returncode or not pending.read_bytes().startswith(b"age-encryption.org/v1\n"):
        raise RuntimeError("seal failed")
    os.replace(pending, output)
    return output


def seal_safe(state, diag_dir, record, name="diag.age"):
    try:
        return seal(state, diag_dir, record, name)
    except OSError as error:
        code = "DISK-FULL" if error.errno == errno.ENOSPC else "SEAL-FAILED"
        say(code=code, **{"class": guard.CODES[code]})
        return None
    except Exception:
        say(code="SEAL-FAILED", **{"class": "CI"})
        return None
