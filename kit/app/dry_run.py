"""Run the stages on this computer with the made-up project, then look for the marker in every public channel."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import why

HERE = Path(__file__).resolve().parent
MARKER = b"zzmarker"


def job(work, name, system, faults, key, recipient, age):
    """One job: the same stage calls, in the same order, as the composite action."""
    base = work / name
    state, public_log = base / "state", base / "public.log"
    base.mkdir(parents=True)
    channels = {key_name: base / key_name for key_name in ("GITHUB_STEP_SUMMARY", "GITHUB_OUTPUT", "GITHUB_ENV")}
    for path in channels.values():
        path.write_bytes(b"")
    env = dict(os.environ, KD_STATE=str(state), KD_SOURCE="made-up", KD_SYSTEM=system, KD_PART="1", KD_OF="1",
               KD_FAULTS=faults, KD_AGE=age, KD_TEST_RECIPIENT=recipient, KD_JOB=name,
               **{k: str(v) for k, v in channels.items()})
    env.pop("GITHUB_ACTIONS", None)
    uploads, codes = base / "artifacts", []
    stages = [("fetch", 0), ("prepare", 1)] + [("batch", n) for n in range(2, 8)] + [("rest", 8), ("report", 40)]
    with public_log.open("wb") as log:
        for stage, seq in stages:
            done = subprocess.run([sys.executable, "-I", "-B", str(HERE / "run.py"), stage],
                                  env=dict(env, KD_SEQ=str(seq)), stdout=log, stderr=log, check=False)
            codes.append((stage, done.returncode))
            if (state / "upload").is_dir():
                shutil.copytree(state / "upload", uploads, dirs_exist_ok=True)
    ended = time.time()
    public_files = [public_log] + list(channels.values()) + sorted(uploads.rglob("*"))
    leaks = [str(p.relative_to(base)) for p in public_files
             if MARKER in p.name.encode() or (p.is_file() and MARKER in p.read_bytes())]
    return base, ended, leaks, codes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--age", default=shutil.which("age"))
    parser.add_argument("--system", default="macos" if sys.platform == "darwin" else "linux")
    parser.add_argument("--only", help="one scenario by name")
    args = parser.parse_args()
    work = args.work.resolve()
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    key = work / "throwaway.key"
    keygen = str(Path(args.age).with_name("age-keygen"))
    subprocess.run([keygen, "-o", str(key)], check=True, capture_output=True)
    recipient = subprocess.run([keygen, "-y", str(key)], check=True, capture_output=True, text=True).stdout.strip()
    scenarios = {"clean": "", "faults": "compile failing-test crash endless-test missing-package",
                 "disk-full": "disk-full", "refused-policy": "refused-policy"}
    failed = 0
    for name, faults in scenarios.items():
        if args.only and name != args.only:
            continue
        base, ended, leaks, codes = job(work, name, args.system, faults, key, recipient, args.age)
        records, broken = why.open_parts(base / "artifacts", base / "opened", key)
        text = why.page(records, [])
        seconds = time.time() - ended
        (base / "cause.txt").write_text(text, encoding="utf-8")
        marked = sum(1 for p in (base / "opened").rglob("*") if p.is_file() and MARKER in p.read_bytes())
        print("== %s: exit codes %s" % (name, " ".join("%s=%d" % c for c in codes if c[1])or "all zero"))
        print((base / "public.log").read_text().rstrip())
        print("marker in public channels: %s; files with marker after opening: %d; parts: %d; unopened: %d; "
              "job end to cause: %.1f s" % (leaks or "none", marked, len(records), len(broken), seconds))
        failed += bool(leaks) or bool(broken) or not marked and name in ("clean", "faults")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
