#!/usr/bin/env python3
"""Open age-sealed CI evidence locally, verify summaries/public surfaces, and print concise causes."""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard

KEY = Path.home() / ".config/keeldock-ci/diag-age.key"


def _is_diag(name):
    p = Path(name)
    if p.name == "source.age" or p.name == "public.json":
        return False
    return p.suffix == ".age" and ("diag" in name or p.name.startswith("part-"))


def verify_summary(rec, dest):
    digest_exp = rec.get("summary_sha256")
    sum_path = Path(dest) / "summary.txt"
    if not digest_exp or not sum_path.is_file():
        return False
    status = (Path(dest) / "summary-status.txt").read_text(encoding="ascii").strip()
    if status not in ("written", "local"):
        raise ValueError("summary delivery incomplete")
    raw = sum_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != digest_exp or (Path(dest) / "summary.sha256").read_text(encoding="ascii").strip() != digest:
        raise ValueError("summary digest mismatch")
    for text in raw.decode("ascii").splitlines():
        if not text.startswith("    app-ci "):
            raise ValueError("summary layout mismatch")
        fields = dict(word.split("=", 1) for word in text[len("    app-ci "):].split())
        typed = {k: int(v) if v.lstrip("-").isdigit() else v for k, v in fields.items()}
        if "    " + guard.line(typed) != text:
            raise ValueError("summary vocabulary violation")
    rec["summary_delivery"] = status
    return True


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
    rec["summary_ok"] = verify_summary(rec, dest)
    return rec


def leak_alarm(records, public_text, canaries=()):
    names = set(canaries)
    for rec in records:
        for area in rec.get("ran", []) + rec.get("not_run", []):
            if area.get("label") and area["label"] != area.get("id"):
                names.add(area["label"])
        for case in rec.get("cases", []):
            if case.get("name"):
                names.add(case["name"])
    names.discard("")
    folded = public_text.casefold()
    hits = sorted(n for n in names if n.casefold() in folded)
    return hits


def public_surfaces(run, repo, jobs):
    def gh(*args):
        return subprocess.check_output(["gh", args[0], "--allow-escape-sequences", *args[1:]], text=True, errors="replace")

    surfaces = {f"log-{j['id']}": gh("api", f"repos/{repo}/actions/jobs/{j['id']}/logs") for j in jobs
                if j.get("conclusion") not in ("cancelled", "skipped") or j.get("runner_id")}
    head = json.loads(gh("api", f"repos/{repo}/actions/runs/{run}"))["head_sha"]
    for name, path in (
        ("artifacts", f"repos/{repo}/actions/runs/{run}/artifacts?per_page=100"),
        ("caches", f"repos/{repo}/actions/caches?per_page=100"),
        ("checks", f"repos/{repo}/commits/{head}/check-runs?per_page=100"),
    ):
        surfaces[name] = gh("api", "--paginate", path)
    for job in jobs:
        surfaces[f"annotations-{job['id']}"] = gh("api", "--paginate", f"repos/{repo}/check-runs/{job['id']}/annotations?per_page=100")
    return surfaces


def format_record(rec, dest):
    header = rec.get("system", rec.get("alias", "job"))
    out = [f"== {header} ({rec.get('stage', 'report')}) summary_ok={rec.get('summary_ok')} delivery={rec.get('summary_delivery', 'missing')}"]
    for area in rec.get("ran", []):
        out.append(f"  ran {area['id']} ({area['label']}): {area['status']}")
    for area in rec.get("not_run", []):
        out.append(f"  not-run {area['id']} ({area['label']})")
    for err in rec.get("errors", []):
        ec = err["code"]
        rule = f" rule={err['rule']}" if "rule" in err else ""
        out.append(f"  error code={ec} class={guard.CODES.get(ec, 'CI')}{rule} area={err.get('area', '')} {err.get('text', '')}".rstrip())
    for jp in sorted(Path(dest).glob("*.junit.xml")):
        for tc in ET.parse(jp).getroot().iter("testcase"):
            bad = tc.find("failure")
            if bad is None:
                bad = tc.find("error")
            if bad is not None:
                raw_msg = bad.get("message") or bad.text or ""
                first = (raw_msg.splitlines() or [""])[0][:200]
                out.append(f"  FAIL {tc.get('name')}: {first}")
    if rec.get("errors"):
        for log_name in ("driver.log",):
            lp = Path(dest) / log_name
            if lp.is_file():
                lines = lp.read_text(errors="replace").splitlines()
                if lines:
                    out.append(f"  {log_name}: " + " | ".join(lines[-8:]))
        for pat in ("*.stderr", "*.stdout"):
            for fp in sorted(Path(dest).glob(pat)):
                lines = fp.read_text(errors="replace").splitlines()
                if lines:
                    out.append(f"  {fp.name}: " + " | ".join(lines[-5:]))
    return "\n".join(out)


def collect_diag_paths(src, tmp):
    ages = [p for p in src.rglob("*.age") if _is_diag(str(p.relative_to(src)))]
    for idx, zpath in enumerate(sorted(src.rglob("*.zip"))):
        with zipfile.ZipFile(zpath) as zf:
            for member in zf.namelist():
                if _is_diag(member):
                    out = tmp / f"zip-{idx:02d}" / Path(member).name
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(zf.read(member))
                    ages.append(out)
    return sorted(ages)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("--repo", default=guard.REPOSITORY)
    parser.add_argument("--key", type=Path, default=KEY)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--canary", action="append", default=[])
    args = parser.parse_args()
    tmp = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="ci-why-"))
    records, jobs, failed = [], [], False
    try:
        src = Path(args.target)
        if not src.exists():
            dl = tmp / "dl"
            dl.mkdir(parents=True, exist_ok=True)
            subprocess.run(["gh", "run", "download", args.target, "-R", args.repo, "--dir", str(dl)], check=True)
            raw_jobs = subprocess.check_output(["gh", "api", f"repos/{args.repo}/actions/runs/{args.target}/jobs?per_page=100"], text=True)
            jobs = json.loads(raw_jobs).get("jobs", [])
            src = dl
        ages = collect_diag_paths(src, tmp)
        for idx, age_path in enumerate(ages):
            dest = tmp / f"open-{idx:02d}"
            rec = open_envelope(age_path, dest, args.key)
            records.append(rec)
            print(format_record(rec, dest))
            if rec.get("errors"):
                failed = True
        for job in jobs:
            if job.get("conclusion") not in (None, "success", "skipped"):
                print(f"== job {job['name']}: {job['conclusion']}")
                failed = True
        if not ages and not jobs:
            print("== no diagnostic envelopes found")
            failed = True
        if jobs:
            surfaces = public_surfaces(args.target, args.repo, jobs)
            hits = leak_alarm(records, "\n".join(surfaces.values()), args.canary)
            if hits:
                print(f"LEAK ALARM: {', '.join(hits[:20])}")
                failed = True
            else:
                print("public surfaces: clean")
    finally:
        if not args.out:
            shutil.rmtree(tmp, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
