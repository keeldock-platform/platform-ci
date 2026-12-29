"""Private capture, pinned age installer, tar+age sealing, and closed-vocabulary output."""
import errno
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
import guard
import process_ownership

ROOT = Path(__file__).resolve().parents[2]
RECIPIENT = (ROOT / "ci/diag-age-recipient.txt").read_text(encoding="ascii").strip()
LIMIT = 16 * 1024 * 1024
_OUT_FD = None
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


def env(state, extra=None):
    tmp = Path(state) / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    result = {k: os.environ[k] for k in ALLOW if k in os.environ}
    result.update(
        TMPDIR=str(tmp), TEMP=str(tmp), TMP=str(tmp), CI="true", LANG="C.UTF-8",
        CARGO_HOME=str(Path(state) / "cargo"), CARGO_TERM_COLOR="never", CARGO_INCREMENTAL="0",
        CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0", RUST_BACKTRACE="1",
        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
        GIT_LFS_SKIP_SMUDGE="1", RUSTUP_AUTO_INSTALL="0",
    )
    result.update(extra or {})
    return result


def redirect(log_path):
    global _OUT_FD
    _OUT_FD = os.dup(1)
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.dup2(fd, 1)
    os.dup2(fd, 2)
    os.close(fd)


def _neutral_list(value):
    return all(p in ("all", "none") or re.fullmatch(r"a[0-9]{2}", p) for p in str(value).split(",") if p)


def say(**fields):
    parts = ["app-ci"]
    for key, value in fields.items():
        if key == "code" and value not in guard.CODES:
            raise ValueError("unknown code")
        if key == "class" and value not in ("APP", "MACHINE", "CI"):
            raise ValueError("unknown class")
        if key in ("area", "areas", "ran", "not_run") and not _neutral_list(value):
            raise ValueError("non-neutral area id")
        if not re.fullmatch(r"[a-z_]+", key) or not re.fullmatch(r"[A-Za-z0-9,._-]+", str(value)):
            raise ValueError("unsafe public token")
        parts.append(f"{key}={value}")
    data = (" ".join(parts) + "\n").encode("ascii")
    os.write(_OUT_FD if _OUT_FD is not None else 1, data)
    return data.decode("ascii")


def summary(lines, diag_dir):
    directory = Path(diag_dir)
    directory.mkdir(parents=True, exist_ok=True)
    data = ("\n".join(lines) + "\n").encode("ascii")
    (directory / "summary.txt").write_bytes(data)
    (directory / "summary.sha256").write_text(hashlib.sha256(data).hexdigest() + "\n", encoding="ascii")
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "ab") as handle:
            handle.write(data)
    (directory / "summary-status.txt").write_text("written\n" if target else "local\n", encoding="ascii")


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
    binary.write_bytes(raw)
    binary.chmod(0o700)
    return binary


def run(argv, cwd, run_env, timeout, out_file, err_file):
    cause, issues = "", []

    def drain(src, dst):
        count = 0
        try:
            while chunk := src.read1(65536):
                count += len(chunk)
                if count > LIMIT:
                    issues.append("capture-limit")
                    dst.seek(0)
                    dst.truncate()
                    count = len(chunk)
                dst.write(chunk)
                dst.flush()
        except OSError as error:
            issues.append("disk-full" if error.errno == errno.ENOSPC else "capture-io")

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
            if not any(t.is_alive() for t in threads):
                owned.process.stdout.close()
                owned.process.stderr.close()
        status = "disk-full" if "disk-full" in issues else (issues[0] if issues else cause)
        return owned.process.poll(), status


def seal(state, diag_dir, record, name="diag.age"):
    state, directory = Path(state), Path(diag_dir)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "record.json").write_text(json.dumps(record), encoding="utf-8", newline="\n")
    age = install_age(state)
    override = os.environ.get("KD_TEST_RECIPIENT")
    if override and os.environ.get("GITHUB_ACTIONS"):
        guard.refuse(7, "KD_TEST_RECIPIENT on hosted runner")
    archive = state / "diag.tar.gz"
    output = state / "upload" / name
    output.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "w:gz") as bundle:
        for path in sorted(directory.rglob("*")):
            if path.is_file() and not path.is_symlink():
                bundle.add(path, arcname=path.relative_to(directory).as_posix())
    cmd = [str(age), "--encrypt", "--recipient", override or RECIPIENT, "--output", str(output), str(archive)]
    done = subprocess.run(cmd, env=env(state), capture_output=True, timeout=300)
    archive.unlink(missing_ok=True)
    if done.returncode or not output.read_bytes().startswith(b"age-encryption.org/v1\n"):
        raise RuntimeError("seal failed")
    return output
