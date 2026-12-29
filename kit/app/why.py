#!/usr/bin/env python3
"""ci-why: download the sealed results of a run, open them locally and say what failed and why."""
from html.parser import HTMLParser
import argparse
import hashlib
import io
import re
import zipfile
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent))
import public

KEY = Path.home() / ".config/keeldock-ci/diag-age.key"
MEND = {
    "COMPILE": "mend the source", "TEST-FAILED": "mend the test or the source", "TEST-CRASHED": "find the crash",
    "TEST-TIMEOUT": "find what never ends", "STEP-FAILED": "read the step output",
    "SETUP-TOOLCHAIN": "check the toolchain file and the runner image", "DEPENDENCY-FETCH": "start the part again",
    "MISSING-PACKAGE": "add the package to the setup action", "DISK-FULL": "use more parts",
    "OUT-OF-MEMORY": "build fewer jobs at once", "RUNNER-LOST": "start the part again",
    "SOURCE-FETCH": "check the revision, the source map and the token", "SEAL-FAILED": "inspect an earlier sealed part; detailed cause may be unavailable",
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
    def artifacts():
        pages = json.loads(gh("api", "--paginate", "--slurp",
            "repos/%s/actions/runs/%s/artifacts?per_page=100" % (repository, run)))
        listed = [item for page in pages for item in page["artifacts"]]
        if (not pages or any(page["total_count"] != len(listed) for page in pages)
                or len({item["id"] for item in listed}) != len(listed)):
            raise ValueError("artifact enumeration incomplete")
        return listed
    expected = artifacts()
    if not expected:
        raise ValueError("no diagnostic artifacts available")
    sealed = folder / "sealed"
    sealed.mkdir(parents=True, exist_ok=True)
    if any(sealed.iterdir()):
        raise ValueError("download directory must be empty")
    for item in expected:
        if item.get("expired") or not re.fullmatch(r"[A-Za-z0-9_.-]+", item["name"]):
            raise ValueError("unavailable or invalid artifact")
        payload = subprocess.run(["gh", "api", "repos/%s/actions/artifacts/%s/zip" %
            (repository, item["id"])], capture_output=True, check=True).stdout
        target = sealed / item["name"]
        target.mkdir()
        peer = re.fullmatch(r"app-peer-([1-9][0-9]*)-(linux|windows|macos)-([1-5])", item["name"])
        if peer:
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                if archive.namelist() != ["public.json"] or archive.getinfo("public.json").file_size > 4096:
                    raise ValueError("receiver public artifact layout")
                record = json.loads(archive.read("public.json"))
                if (set(record) != {"GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "system", "part", "recipient"}
                        or record["GITHUB_RUN_ID"] != str(run) or record["GITHUB_RUN_ATTEMPT"] != peer[1]
                        or record["system"] != peer[2] or type(record["part"]) is not int or record["part"] != int(peer[3])
                        or not re.fullmatch(r"[0-9a-f]{40}", record["GITHUB_SHA"]) or not re.fullmatch(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}", record["recipient"])):
                    raise ValueError("receiver public artifact identity")
            export = folder / "public-artifacts";export.mkdir(exist_ok=True)
            (export / (str(item["id"])+".zip")).write_bytes(payload)
            (export / (str(item["id"])+"-public.json")).write_text(json.dumps(record))
            target.rmdir()
            continue
        if re.fullmatch(r"app-(?:core|tools)-[1-9][0-9]*", item["name"]):
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                if archive.namelist() != ["source.age"] or archive.getinfo("source.age").file_size > 256 * 1024 * 1024 or not archive.read("source.age").startswith(b"age-encryption.org/v1\n"):
                    raise ValueError("source transfer artifact layout")
            export = folder / "public-artifacts";export.mkdir(exist_ok=True)
            (export / (str(item["id"])+".zip")).write_bytes(payload)
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                (export / (str(item["id"])+"-source.age")).write_bytes(archive.read("source.age"))
            target.rmdir()
            continue
        extract_artifact(payload, target)
    if expected != artifacts():
        raise ValueError("artifact inventory changed during download")
    return run, jobs


def extract_artifact(payload, target):
    """Only the single sequence-directory envelope emitted by app-step is accepted."""
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        members = archive.infolist()
        if len(members) != 1:
            raise ValueError("expected exactly one envelope per artifact")
        member = members[0]
        if not re.fullmatch(r"(?P<seq>0[0-9]|[1-9][0-9]+)/part-(?P=seq)\.age", member.filename):
            raise ValueError("unexpected public artifact entry")
        if (member.external_attr >> 16) & 0o170000 not in (0, 0o100000):
            raise ValueError("artifact entry is not a regular file")
        data = archive.read(member)
        if not data.startswith(b"age-encryption.org/v1\n"):
            raise ValueError("artifact is not an age envelope")
        output = target / member.filename
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(data)


class SummaryText(HTMLParser):
    """Fail closed unless a distinct summary section contains the report-stage result."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.text = [], []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        classes = attrs.get("class", "").split()
        summary = attrs.get("id") == "job-summary" or attrs.get("data-testid") == "job-summary" or bool(
            {"job-summary", "step-summary"} & set(classes))
        blocked = tag in ("script", "style", "include-fragment", "template", "annotation-message") or any("annotation" in c for c in classes)
        parent = self.stack[-1] if self.stack else (False, False)
        if tag not in ("br", "hr", "img", "meta", "link", "input", "wbr", "source", "area", "base", "embed", "param", "track", "col"):
            self.stack.append((tag, parent[-2] or summary, parent[-1] or blocked))

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                break

    def handle_data(self, text):
        if self.stack and self.stack[-1][-2:] == (True, False):
            self.text.append(text)


def require_summary(rendered, job):
    parser = SummaryText()
    parser.feed(rendered)
    if not re.search(r"app-ci\s+stage=report(?:\s|$)", " ".join(parser.text)):
        raise ValueError("job %s (%s): stage=report summary unavailable; annotations/login/deferred HTML are not evidence" %
                         (job.get("name", "unnamed"), job["id"]))


def verify_summary(record, target):
    if "summary_sha256" not in record:
        return
    status = (target / "summary-status.txt").read_text().strip()
    if status not in ("written", "local"):
        raise ValueError("summary write/readback incomplete")
    record["summary_delivery"] = status
    text = (target / "summary.txt").read_bytes()
    digest = hashlib.sha256(text).hexdigest()
    if digest != record["summary_sha256"] or (target / "summary.sha256").read_text().strip() != digest:
        raise ValueError("sealed summary digest differs")
    for line in text.decode("ascii").splitlines():
        if not line.startswith("    app-ci "):
            raise ValueError("sealed summary layout")
        fields = dict(word.split("=", 1) for word in line[len("    app-ci "):].split())
        typed = {k: int(v) if re.fullmatch(r"-?[0-9]+", v) else v for k,v in fields.items()}
        if "    " + public.line(typed) != line:
            raise ValueError("sealed summary vocabulary")
    record["summary_verified"] = True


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
            verify_summary(record, target)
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
    if "cases" in program:
        import cases
        import run
        command = ["cargo", "nextest", "run", "--locked", "--offline", "--no-tests=fail", "-p", program["package"]] + program["features"] + run.selectors([program]) + cases.native_args(program["cases"])
        folder = program["alias"] if program["folder"] == "." else program["alias"] + "/" + program["folder"]
        return "cd %s && %s" % (folder, shlex.join(command))
    command = ["cargo", "test", "--locked", "-p", program["package"]] + program["features"]
    command += {"lib": ["--lib"], "doc": ["--doc"]}.get(program["kind"], ["--" + program["kind"], program["target"]])
    folder = program["alias"] if program["folder"] == "." else program["alias"] + "/" + program["folder"]
    return "cd %s && %s" % (folder, shlex.join(command))


def page(records, jobs, public_log=""):
    lines, grouped = [], {}
    for record in records:
        key = ("source acquisition " + record.get("source_alias", "tools") if record.get("role") == "acquisition" else
               "%s part %s of %s" % (record.get("system"), record.get("part"), record.get("of")))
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
        state = ("all passed" if ended and names and results and not errors and all(
            r["status"] in ("passed", "excluded") for r in results.values()) else
            "%d problems" % len(errors) if errors else "incomplete evidence" if ended else "not finished")
        if key.startswith("source acquisition ") and ended and not errors:
            state = "completed; no project program executed here"
        case_census = next((r["case_census"] for r in reversed(parts) if "case_census" in r), None)
        if case_census and case_census["expected"] == 0 and not errors:
            state = "no listed cases assigned; programs intentionally excluded"
        lines.append("== %s: %s (%d programs passed)" % (key, state, passed))
        if case_census:
            lines.append("  selected cases: " + json.dumps(case_census, sort_keys=True))
        for receipt in (r for r in parts if r.get("summary_verified")):
            lines.append("  sealed summary verified (" + receipt["summary_delivery"] + "): SHA256 " + receipt["summary_sha256"] + "; exact text: " + receipt["folder"] + "/summary.txt")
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
                lines.append("    repeat in CI: full pinned case list; program narrowing refused" if "cases" in program else "    repeat in CI: ids=%s" % error["id"])
            lines.append("    full output: " + record["folder"])
        if not ended:
            lines.append("  no final part yet: the job still runs, or ended without one")
    for job in jobs:
        if job["conclusion"] in (None, "success", "skipped"):
            continue
        bad = [s["name"] for s in job.get("steps", []) if s["conclusion"] not in ("success", "skipped", None)]
        have = any(r.get("role") == "acquisition" and job["name"] == r.get("source_alias", "tools") + "-acquire" for r in records) or any(all(word in job["name"] for word in (str(r.get("system")), "part %s " % r.get("part")))
                   for r in records)
        if not have:
            if job["conclusion"] == "cancelled":
                lines.append("== %s: cancelled without evidence" % job["name"])
            else:
                setup = any("kit/app/setup@" in step for step in bad)
                text = "SETUP-TOOLCHAIN: preparation failed before source acquisition" if setup else "RUNNER-LOST or failed before anything was sealed"
                relevant = [line for line in public_log.splitlines() if line.startswith(job["name"] + "\t")]
                if setup and any("127.0.0.1" in line and "404" in line and "nonexistent rust version" in line for line in relevant):
                    text += "; local mirror /dist manifest unavailable, followed by legacy archive fallback HTTP 404"
                lines.append("== %s: %s [MACHINE]" % (job["name"], text))
        lines.append("== %s ended as %s; failed steps: %s; open log: %s" % (
            job["name"], job["conclusion"], ", ".join(bad) or "none", job.get("html_url", "")))
    return "\n".join(lines) or "nothing to show yet"


def private_names(records):
    names = set()
    for record in records:
        for program in record["names"]:
            names.update([program["package"], program["target"]])
        for command in record.get("commands", []):
            names.add(command.get("cwd", ""))
        for result in record["results"]:
            names.update(t.rsplit("::", 1)[-1] for t in result.get("tests", []))
        for path in Path(record.get("folder", ".")).glob("junit-*.xml"):
            for case in ET.parse(path).getroot().iter("testcase"):
                names.add(case.get("name", ""))
    return names - {"", "."}


def leak_alarm(records, public_text, canaries=()):
    names = private_names(records) | set(canaries)
    found = sorted(n for n in names if n.casefold() in public_text.casefold())
    if found:
        return "LEAK ALARM: %d private values in public surfaces: %s" % (len(found), ", ".join(found[:20]))
    return "public surfaces hold none of %d private values" % len(names)


def public_surfaces(run, repository, jobs):
    # Failures remain visible as incomplete proof; never silently skip a surface.
    surfaces = {"log": gh("run", "view", run, "-R", repository, "--log")}
    for name, suffix in (("artifacts", "actions/runs/%s/artifacts" % run),
                         ("caches", "actions/caches"), ("checks", "commits/" +
                          json.loads(gh("api", "repos/%s/actions/runs/%s" % (repository, run)))["head_sha"] + "/check-runs")):
        surfaces[name] = gh("api", "--paginate", "repos/%s/%s?per_page=100" % (repository, suffix))
    checks = json.loads(gh("api", "--paginate", "--slurp", "repos/%s/commits/%s/check-runs?per_page=100" % (repository,
        json.loads(gh("api", "repos/%s/actions/runs/%s" % (repository, run)))["head_sha"])))
    for check in [check for page in checks for check in page["check_runs"]]:
        surfaces["annotations-%s" % check["id"]] = gh("api", "--paginate",
            "repos/%s/check-runs/%s/annotations?per_page=100" % (repository, check["id"]))
    missing = []
    for job in jobs:
        try:
            with urllib.request.urlopen(job["html_url"], timeout=60) as response:
                rendered = response.read().decode("utf-8")
            surfaces["summary-%s" % job["id"]] = rendered
            require_summary(rendered, job)
        except Exception as error:
            missing.append("job %s (%s): %s" % (job.get("name", "unnamed"), job["id"], str(error)))
    if missing:
        raise ValueError("; ".join(missing))
    return surfaces


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", nargs="?", default="latest", help="run number or latest")
    parser.add_argument("--repo", default=public.REPOSITORY)
    parser.add_argument("--local", type=Path, help="folder of sealed parts instead of a run")
    parser.add_argument("--key", type=Path, default=KEY, help="identity file; used, never printed")
    parser.add_argument("--out", type=Path, help="where the opened parts go")
    parser.add_argument("--canary", action="append", default=[], help="source-local canary, checked on every surface")
    args = parser.parse_args(argv)
    started = time.time()
    folder = args.out or Path(tempfile.mkdtemp(prefix="ci-why-"))
    jobs = []
    if args.local:
        sealed = args.local
    else:
        try:
            run, jobs = download(args.run, args.repo, folder)
        except Exception as error:
            print("PUBLIC PROOF INCOMPLETE: %s: %s" % (type(error).__name__, error))
            return 1
        sealed = folder / "sealed"
        print("run %s" % run)
    records, broken = open_parts(sealed, folder / "opened", args.key)
    public_log = ""
    if not args.local:
        try:
            public_log = gh("run", "view", run, "-R", args.repo, "--log")
        except subprocess.CalledProcessError:
            pass
    print(page(records, jobs, public_log))
    for name in broken:
        print("could not open " + name)
    if not args.local:
        try:
            surfaces = public_surfaces(run, args.repo, jobs)
            surfaces["artifact-paths"] = "\n".join(str(p.relative_to(sealed)) for p in sealed.rglob("*"))
            for number, path in enumerate(p for base in (sealed, folder / "public-artifacts") for p in base.rglob("*") if p.is_file()):
                surfaces["artifact-bytes-%d" % number] = path.read_bytes().decode("utf-8", "replace")
            alarm = leak_alarm(records, "\n".join(surfaces.values()), args.canary)
            print(alarm)
            if alarm.startswith("LEAK ALARM"):
                return 1
            print("public surfaces inspected: " + ", ".join(sorted(surfaces)))
        except Exception as error:
            print("PUBLIC PROOF INCOMPLETE: %s: %s" % (type(error).__name__, error))
            return 1
    print("parts opened: %d in %s; took %.1f s" % (len(records), folder, time.time() - started))
    return int(bool(broken) or not records)


if __name__ == "__main__":
    sys.exit(main())
