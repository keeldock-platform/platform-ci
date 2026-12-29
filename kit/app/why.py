#!/usr/bin/env python3
"""Open age-sealed CI evidence locally and print concise failure class, areas, and JUnit results."""
import argparse
import hashlib
import json
import shutil
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

KEY = Path.home() / ".config/keeldock-ci/diag-age.key"


def open_envelope(path, dest, key):
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    tar_path = dest / "diag.tar.gz"
    subprocess.run(["age", "--decrypt", "--identity", str(key), "--output", str(tar_path), str(path)], check=True)
    with tarfile.open(tar_path, "r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile() or member.name.startswith("/") or ".." in Path(member.name).parts:
                raise ValueError("unsafe tar member")
        tar.extractall(dest, filter="data")
    tar_path.unlink()
    rec = json.loads((dest / "record.json").read_text(encoding="utf-8"))
    if (dest / "summary.txt").is_file():
        digest = hashlib.sha256((dest / "summary.txt").read_bytes()).hexdigest()
        rec["summary_ok"] = (dest / "summary.sha256").read_text(encoding="ascii").strip() == digest
        rec["summary_status"] = (dest / "summary-status.txt").read_text(encoding="ascii").strip()
    return rec


def format_record(rec, dest):
    header = rec.get("system", rec.get("alias", "job"))
    out = [f"== {header} ({rec.get('stage', 'report')}) summary_ok={rec.get('summary_ok')} status={rec.get('summary_status')}"]
    for area in rec.get("ran", []):
        out.append(f"  ran {area['id']} ({area['label']}): {area['status']}")
    for area in rec.get("not_run", []):
        out.append(f"  not-run {area['id']} ({area['label']})")
    for err in rec.get("errors", []):
        out.append(f"  error code={err['code']} area={err.get('area', '')} {err.get('text', '')}".rstrip())
    for jp in sorted(Path(dest).glob("*.junit.xml")):
        for tc in ET.parse(jp).getroot().iter("testcase"):
            bad = tc.find("failure")
            if bad is None:
                bad = tc.find("error")
            if bad is not None:
                msg = (bad.get("message") or bad.text or "").splitlines()[0][:200]
                out.append(f"  FAIL {tc.get('name')}: {msg}")
    for ep in sorted(Path(dest).glob("*.stderr")):
        lines = ep.read_text(errors="replace").splitlines()
        if lines and rec.get("errors"):
            out.append(f"  stderr({ep.name}): " + " | ".join(lines[-5:]))
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("--key", type=Path, default=KEY)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    tmp = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="ci-why-"))
    try:
        src = Path(args.target)
        if not src.exists():
            dl = tmp / "dl"
            dl.mkdir(parents=True, exist_ok=True)
            subprocess.run(["gh", "run", "download", args.target, "--dir", str(dl)], check=True)
            src = dl
        ages = list(src.rglob("*.age"))
        for zpath in src.rglob("*.zip"):
            with zipfile.ZipFile(zpath) as zf:
                for name in zf.namelist():
                    if name.endswith(".age"):
                        out = tmp / "z" / Path(name).name
                        out.parent.mkdir(parents=True, exist_ok=True)
                        out.write_bytes(zf.read(name))
                        ages.append(out)
        for idx, age_path in enumerate(sorted(ages)):
            dest = tmp / f"open-{idx:02d}"
            print(format_record(open_envelope(age_path, dest, args.key), dest))
    finally:
        if not args.out:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
