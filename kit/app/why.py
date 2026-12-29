#!/usr/bin/env python3
"""ci-why: download the sealed results of a run, open them locally and say what failed and why."""
import argparse
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import public

KEY = Path.home() / ".config/keeldock-ci/diag-age.key"
MEND = {
    "COMPILE": "mend the source", "TEST-FAILED": "mend the test or the source", "TEST-CRASHED": "find the crash",
    "TEST-TIMEOUT": "find what never ends", "STEP-FAILED": "read the step output",
    "SETUP-TOOLCHAIN": "check the toolchain file and the runner image", "DEPENDENCY-FETCH": "start the part again",
    "MISSING-PACKAGE": "add the package to the setup action", "DISK-FULL": "use more parts",
    "OUT-OF-MEMORY": "build fewer jobs at once", "RUNNER-LOST": "start the part again",
    "SOURCE-FETCH": "check the revision, the source map and the token", "SEAL-FAILED": "read the open log of the step",
    "POLICY-REFUSED": "see the rule below", "TIMEOUT": "use more parts or a longer budget",
    "CI-FAULT": "mend the driver; the traceback is in the part",
}


def gh(*args):
    return subprocess.run(["gh"] + list(args), check=True, capture_output=True, text=True).stdout


def download(run, repository, folder):
    if run == "latest":
        listed = json.loads(gh("run", "list", "-R", repository, "-L", "30", "--json", "databaseId,workflowName"))
        run = str(next(r["databaseId"] for r in listed if r["workflowName"].startswith("App ")))
    jobs = json.loads(gh("api", "--paginate", "--slurp", "repos/%s/actions/runs/%s/jobs?per_page=100" % (repository, run)))
    jobs = [job for page in jobs for job in page["jobs"]]
    subprocess.run(["gh", "run", "download", run, "-R", repository, "-D", str(folder / "sealed")],
                   capture_output=True, check=False)
    return run, jobs


def open_parts(sealed, opened, key):
    records, broken = [], []
    for number, envelope in enumerate(sorted(sealed.rglob("*.age"))):
        target = opened / ("%03d-%s" % (number, envelope.stem))
        target.mkdir(parents=True)
        archive = target / "part.tar"
        done = subprocess.run(["age", "--decrypt", "--identity", str(key), "--output", str(archive), str(envelope)],
                              capture_output=True, check=False)
        if done.returncode:
            broken.append(envelope.name)
            continue
        try:
            with tarfile.open(archive, "r:*") as bundle:
                bundle.extractall(target, filter="data")
            record = json.loads((target / "record.json").read_text(encoding="utf-8"))
        except (OSError, ValueError, tarfile.TarError):
            broken.append(envelope.name)
            continue
        finally:
            archive.unlink(missing_ok=True)
        record["folder"] = str(target)
        records.append(record)
    return records, broken


def repeat(program):
    if program["kind"] == "step":
        return "cd %s && %s" % (program["folder"], shlex.join(program["argv"]))
    command = ["cargo", "test", "--locked", "-p", program["package"]] + program["features"]
    command += {"lib": ["--lib"], "doc": ["--doc"]}.get(program["kind"], ["--" + program["kind"], program["target"]])
    folder = program["alias"] if program["folder"] == "." else program["alias"] + "/" + program["folder"]
    return "cd %s && %s" % (folder, shlex.join(command))


def page(records, jobs):
    lines, grouped = [], {}
    for record in records:
        key = "%s part %s of %s" % (record.get("system"), record.get("part"), record.get("of"))
        grouped.setdefault(key, []).append(record)
    for key, parts in sorted(grouped.items()):
        parts.sort(key=lambda r: r["seq"])
        names = next((r["names"] for r in reversed(parts) if r["names"]), [])
        names = {p["id"]: p for p in names}
        results = {}
        for record in parts:
            results.update({r["id"]: r for r in record["results"]})
        errors = [(r, e) for r in parts for e in r["errors"]]
        ended = any(r["stage"] == "report" for r in parts)
        passed = sum(1 for r in results.values() if r["status"] == "passed")
        state = "all passed" if ended and not errors else "%d problems" % len(errors) if errors else "not finished"
        lines.append("== %s: %s (%d programs passed)" % (key, state, passed))
        for record, error in errors:
            program = names.get(error["id"])
            title = "%s / %s / %s" % (program["package"] or program["alias"], program["kind"],
                                      program["target"]) if program else "stage " + record["stage"]
            code = error["code"]
            lines.append("  %s [%s] %s %s" % (code, public.CODES[code], error["id"], title))
            lines.append("    mend: " + MEND.get(code, ""))
            lines += ["    | " + text for text in error["text"].strip().splitlines()[:12]]
            if program:
                lines.append("    repeat here: " + repeat(program))
                lines.append("    repeat in CI: ids=%s" % error["id"])
            lines.append("    full output: " + record["folder"])
        if not ended:
            lines.append("  no final part yet: the job still runs, or ended without one")
    for job in jobs:
        if job["conclusion"] in (None, "success", "skipped"):
            continue
        bad = [s["name"] for s in job.get("steps", []) if s["conclusion"] not in ("success", "skipped", None)]
        have = any(all(word in job["name"] for word in (str(r.get("system")), "part %s " % r.get("part")))
                   for r in records)
        if not have:
            lines.append("== %s: RUNNER-LOST or failed before anything was sealed [MACHINE]" % job["name"])
        lines.append("== %s ended as %s; failed steps: %s; open log: %s" % (
            job["name"], job["conclusion"], ", ".join(bad) or "none", job.get("html_url", "")))
    return "\n".join(lines) or "nothing to show yet"


def private_names(records):
    names = set()
    for record in records:
        for program in record["names"]:
            names.update([program["package"], program["target"]])
        for result in record["results"]:
            names.update(t.rsplit("::", 1)[-1] for t in result.get("tests", []))
    return {n for n in names if len(n) > 7 and ("-" in n or "_" in n)}


def leak_alarm(records, public_text):
    found = sorted(n for n in private_names(records) if n in public_text)
    if found:
        return "LEAK ALARM: %d private names are in the public log: %s" % (len(found), ", ".join(found[:20]))
    return "public log holds none of %d private names" % len(private_names(records))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", nargs="?", default="latest", help="run number or latest")
    parser.add_argument("--repo", default=public.REPOSITORY)
    parser.add_argument("--local", type=Path, help="folder of sealed parts instead of a run")
    parser.add_argument("--key", type=Path, default=KEY, help="identity file; used, never printed")
    parser.add_argument("--out", type=Path, help="where the opened parts go")
    args = parser.parse_args(argv)
    started = time.time()
    folder = args.out or Path(tempfile.mkdtemp(prefix="ci-why-"))
    jobs = []
    if args.local:
        sealed = args.local
    else:
        run, jobs = download(args.run, args.repo, folder)
        sealed = folder / "sealed"
        print("run %s" % run)
    records, broken = open_parts(sealed, folder / "opened", args.key)
    print(page(records, jobs))
    for name in broken:
        print("could not open " + name)
    if not args.local:
        log = subprocess.run(["gh", "run", "view", run, "-R", args.repo, "--log"], capture_output=True, text=True,
                             check=False)
        print(leak_alarm(records, log.stdout) if log.stdout else "public log not available yet: leak check skipped")
    print("parts opened: %d in %s; took %.1f s" % (len(records), folder, time.time() - started))


if __name__ == "__main__":
    main()
