"""Stages of one hosted job: fetch, prepare, batch, rest, report."""
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
import traceback
import urllib.request
import xml.etree.ElementTree as ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture as capture_module
import fetch as fetch_module
import madeup
import cases as case_module
import plan as plan_module
import public

LOW_BYTES, STOP_BYTES = 5 * 1024 ** 3, 1024 ** 3
MACHINE_SIGNS = (
    ("SETUP-TOOLCHAIN", r"toolchain .{1,120} is not installed|can.t find crate for `std`|target may not be installed"),
    ("DISK-FULL", r"No space left on device|not enough space on the disk|os error (112|28)\b"),
    ("OUT-OF-MEMORY", r"SIGKILL|LLVM ERROR: out of memory|memory allocation of \d+ bytes failed|os error 1455\b"),
    ("MISSING-PACKAGE", r"[Cc]ould not find system library|system library .{0,80} required|linker `[^`]+` not found|"
                        r"unable to find library -l|cannot find -l|library '[^']+' not found|LNK1181|"
                        r"Unable to find libclang|pkg-config .{0,80}(not found|failed)"),
)
BUILD_MARKS = r"could not compile|error\[E\d+\]|linking with .{0,40} failed|failed to run custom build command"


def classify(text, fallback):
    for code, pattern in MACHINE_SIGNS:
        if re.search(pattern, text):
            return code
    return fallback


def excerpt(text, limit=40):
    lines = [value[:400] for value in text.splitlines()]
    for index, value in enumerate(lines):
        if re.match(r"\s*(error|thread '.*' panicked|fatal:|FAIL\b|.*panicked at)", value):
            return "\n".join(lines[index:index + limit])
    return "\n".join(lines[-limit:])


class Job:
    def __init__(self, state, stage):
        self.state, self.stage = state, stage
        self.seq = int(os.environ.get("KD_SEQ") or 0)
        self.capture = capture_module.Capture(state / "stage")
        self.record = dict(schema=1, stage=stage, seq=self.seq, codes=[], results=[], errors=[], notes=[],
                           run=os.environ.get("GITHUB_RUN_ID", "local"), job=os.environ.get("KD_JOB", "local"))

    def load(self, name, fallback=None):
        path = self.state / (name + ".json")
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else fallback

    def save(self, name, value):
        (self.state / (name + ".json")).write_text(json.dumps(value), encoding="utf-8")

    def problem(self, code, text, program="", rule=0):
        if code in ("DISK-FULL", "CAPTURE-INCOMPLETE"):
            (self.state / "reserve").unlink(missing_ok=True)
        self.record["codes"].append(code)
        self.record["errors"].append(dict(code=code, id=program, text=text[:8000]))
        codes = self.load("codes", [])
        codes.append(code)
        self.save("codes", codes)
        fields = dict(code=code, **{"class": public.CODES[code]})
        if program and not self.load("config", {}).get("case_specs"):
            fields["id"] = program
        if rule:
            fields["rule"] = rule
        public.say(**fields)

    def seal(self):
        config = self.load("config", {})
        self.record.update({k: config.get(k) for k in ("system", "part", "of", "shas", "source")})
        self.record["names"] = self.load("plan", [])
        self.record["commands"] = self.capture.commands
        try:
            (self.state / "reserve").unlink(missing_ok=True)
            log = self.state / "driver.log"
            if log.is_file():
                with log.open("rb") as handle:
                    handle.seek(max(0, log.stat().st_size - capture_module.OUTPUT_LIMIT))
                    (self.capture.directory / "driver.log").write_bytes(handle.read())
            summary = self.capture.directory / "summary.txt"
            if summary.exists():
                self.record["summary_sha256"] = hashlib.sha256(summary.read_bytes()).hexdigest()
            capture_module.seal(self.state, self.capture.directory, self.record, self.seq)
        except public.Refused:
            raise
        except Exception as error:
            if isinstance(error, OSError) and error.errno == errno.ENOSPC:
                public.say(code="DISK-FULL", **{"class": "MACHINE"})
            else:
                traceback.print_exc()
            public.say(code="SEAL-FAILED", **{"class": "CI"})
            sys.exit(1)

    def env(self, extra=None):
        config = self.load("config", {})
        merged = dict(config.get("cargo_env", {}))
        if config.get("debug"):
            merged["RUST_BACKTRACE"] = "full"
        merged.update(extra or {})
        return capture_module.environment(self.state, merged)


def guard(source, system, faults):
    """Rules that must hold before a token or private source is touched."""
    hosted = bool(os.environ.get("GITHUB_ACTIONS"))
    if hosted:
        for name in ("KD_AGE", "KD_TEST_RECIPIENT"):
            if os.environ.get(name):
                public.refuse(7, name, "remove it from the workflow")
    if "refused-policy" in faults:
        public.refuse(4, "planted for the made-up project", "nothing to mend")
    for name in ("ACTIONS_RUNNER_DEBUG", "ACTIONS_STEP_DEBUG", "RUNNER_DEBUG"):
        if os.environ.get(name, "").lower() in ("1", "true"):
            public.refuse(4, name + " is on", "switch debug logging off and start again")
    if source not in ("made-up", "private"):
        public.refuse(7, "an unknown kind of source", "choose made-up or private")
    if source == "private":
        if system in ("ios", "android"):
            public.refuse(9, "mobile source is deferred", "desktop releases first")
        if not hosted:
            public.refuse(10, "private execution needs hosted custody", "use the approved environment")
        if os.environ.get("APP_SOURCE_RISK_ACCEPTED") != "accepted-v1":
            public.refuse(11, "owner risk acceptance is absent", "owner sets the environment variable")
        if os.environ.get("APP_PUBLIC_PROOF") != "reviewed-v1":
            public.refuse(11, "hosted public surface proof is absent", "owner records independent hosted review")
        if os.environ.get("GITHUB_ACTOR_ID") != "36836206":
            public.refuse(10, "actor id differs", "only the owner may dispatch")
        actor = os.environ.get("GITHUB_TRIGGERING_ACTOR", "")
        if not re.fullmatch(r"[A-Za-z0-9-]{1,39}", actor):
            public.refuse(10, "triggering actor absent", "only the owner may rerun")
        with urllib.request.urlopen("https://api.github.com/users/" + actor, timeout=30) as response:
            triggering = json.load(response)
        if triggering.get("id") != 36836206:
            public.refuse(10, "triggering actor id differs", "only the owner may rerun")
        if os.environ.get("GITHUB_REPOSITORY") != public.REPOSITORY:
            public.refuse(1, "another repository", "start it in the CI repository")
        if os.environ.get("GITHUB_REF") != "refs/heads/main":
            public.refuse(2, "another branch", "merge first, then start from main")
        if os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch":
            public.refuse(3, "another event", "start the workflow by hand")


def stage_fetch(job):
    source, system = os.environ.get("KD_SOURCE", "made-up"), os.environ["KD_SYSTEM"]
    ids = [i for i in re.split(r"[\s,]+", os.environ.get("KD_IDS", "")) if i]
    if any(not re.fullmatch(r"u[0-9]{4}", i) for i in ids):
        public.refuse(12, "invalid selection", "use ordinal program ids")
    config = dict(source=source, system=system, part=int(os.environ.get("KD_PART") or 1),
                  of=int(os.environ.get("KD_OF") or 1), ids=ids, debug=os.environ.get("KD_DEBUG") == "true",
                  started=time.time(), budget=int(os.environ.get("KD_BUDGET_MINUTES") or 210),
                  faults=os.environ.get("KD_FAULTS", "").split() if source == "made-up" else [],
                  shas={}, roots={}, cargo_env={},
                  expected_census=os.environ.get("APP_SOURCE_CENSUS", ""))
    job.save("config", config)
    public.say(stage="fetch", system=system, source=source if source == "made-up" else "private",
               part=config["part"], of=config["of"])
    guard(source, system, config["faults"])
    capture_module.reserve(job.state)
    aliases = ("mobile",) if system in ("ios", "android") else ("core", "tools")
    try:
        if source == "made-up":
            sources, shas = madeup.build(job.state, job.capture, config["faults"])
        else:
            sources = {} if os.environ.get("APP_TOOLS_TRANSFER") == "true" else fetch_module.read_map(os.environ.get("SOURCE_MAP", ""))
            shas = {a: os.environ.get(a.upper() + "_SHA", "") for a in aliases}
        fetcher = fetch_module.Fetcher(job.state, job.capture, sources, source == "made-up")
        if any((a not in sources and not (a in ("core", "tools") and os.environ.get("APP_TOOLS_TRANSFER") == "true")) or not fetch_module.SHA.fullmatch(shas.get(a, "")) for a in aliases):
            public.refuse(5, "required source or revision absent", "supply all source revisions")
        broker = os.environ.get("APP_TOOLS_TRANSFER") == "true" and system not in ("ios", "android")
        if source == "private" and not broker:
            public.refuse(12, "separate source acquisition required", "use the reviewed desktop workflow")
        if broker:
            import tools_transfer
            core_root, core_mirror, core_info = tools_transfer.receive(job, shas["core"], source, "core")
            roots = {"core": core_root}
            sources["core"] = core_info
            root, tools_mirror, info = tools_transfer.receive(job, shas["tools"], source)
            roots["tools"] = root
            sources["tools"] = info
        else:
            roots = {a: fetcher.root(a, shas[a]) for a in aliases}
        if not roots:
            public.refuse(5, "no revision was given", "pass the commit ids")
        mirrors = {a: fetcher.mirror(a, revisions)
                   for a, revisions in fetch_module.pinned(roots.values(), sources).items() if not broker}
        if broker:
            mirrors.update(core=core_mirror, tools=tools_mirror)
            for alias, revisions in fetch_module.pinned(roots.values(), sources).items():
                for revision in revisions:
                    fetcher.git(mirrors[alias], "cat-file", "-e", revision + "^{commit}")
    except (fetch_module.FetchFailed, KeyError, OSError) as error:
        traceback.print_exc()
        job.problem("SOURCE-FETCH", str(error))
        return 1
    finally:
        for name in [n for n in os.environ if n.startswith("SOURCE_")]:
            del os.environ[name]
    limited = case_module.enabled(source, system, config["faults"])
    if limited:
        case_module.complete_parts(os.environ.get("KD_PARTS", "" if os.environ.get("GITHUB_ACTIONS") else json.dumps(list(range(1,config["of"]+1)))) , config["of"])
        config["case_specs"] = {alias: case_module.parse(fetcher.git(root, "show", shas[alias] + ":" + case_module.FILE)) for alias,root in roots.items()}
    config.update(shas={a: shas[a] for a in roots}, roots={a: str(p) for a, p in roots.items()},
                  cargo_env=fetch_module.cargo_settings(mirrors, sources))
    job.save("config", config)
    return 0


def stage_prepare(job):
    config = job.load("config", {})
    if not config.get("roots"):
        return 0
    system, found, unresolved = config["system"], [], []
    for alias, root in sorted(config["roots"].items()):
        chosen = plan_module.settings(root)
        if system in ("ios", "android"):
            if not plan_module.steps(root, alias, system):
                public.refuse(9, "no steps for this system", "add them to the settings file of the source")
        else:
            for folder in plan_module.workspaces(root):
                cwd = Path(root) / folder
                result = job.capture.run(["cargo", "--version"], cwd, job.env(), 1200)
                if not result.ok:
                    job.problem("SETUP-TOOLCHAIN", excerpt(result.text()))
                    return 1
                result = job.capture.run(["cargo", "metadata", "--no-deps", "--locked", "--format-version", "1"],
                                         cwd, job.env(), 600)
                if not result.ok:
                    job.problem(classify(result.text(), "COMPILE"), excerpt(result.text()))
                    unresolved.append(dict(alias=alias, folder=folder, status="unresolved"))
                    continue
                metadata = json.loads(result.out.read_text(encoding="utf-8"))
                found += plan_module.programs(metadata, alias, folder, chosen, system)
                result = job.capture.run(["cargo", "fetch", "--locked"], cwd, job.env(), 2400)
                if not result.ok:
                    job.problem(classify(result.text(), "DEPENDENCY-FETCH"), excerpt(result.text()))
        found += plan_module.steps(root, alias, system)
    job.save("unresolved", unresolved)
    if unresolved:
        public.refuse(12, "workspace census unresolved", "repair metadata before assigning any ordinal ids")
    found = plan_module.number(found)
    for program in found:
        program["minutes"] = program.get("minutes") or plan_module.settings(config["roots"][program["alias"]])[
            "test_minutes"]
    if config["source"] == "private":
        if not any({"gpui-fast", "jq"}.issubset({f for arg in p.get("features", []) for f in arg.split(",")}) for p in found):
            public.refuse(12, "required engine profile absent", "use a reviewed source revision with the official features")
        expected = json.loads(config.get("expected_census") or "{}").get(system, {})
        census = [{k: v for k, v in item.items() if k != "minutes"} for item in found]
        digest = hashlib.sha256(json.dumps(census, sort_keys=True).encode()).hexdigest()
        job.record["census"] = dict(count=len(found), sha256=digest)
        if expected != dict(count=len(found), sha256=digest):
            public.refuse(12, "full census differs from the owner-reviewed set", "inspect and approve exact census")
    share = plan_module.selection(found, config["part"], config["of"], config["ids"])
    if config.get("case_specs"):
        if config["ids"]:public.refuse(12, "program narrowing would omit private selected cases", "use the complete pinned case list")
        case_module.apply(found, config["case_specs"], system)
        job.record["selected_cases"] = sum(len(p.get("cases", [])) for p in share)
    job.save("plan", found)
    if len(plan_module.batches(share)) > plan_module.MAX_BATCHES:
        public.refuse(12, "too many batches for independent uploads", "increase the number of job parts")
    job.save("share", share)
    job.save("results", {p["id"]: dict(status="excluded", reason=p["excluded"]) for p in share if p["excluded"]})
    job.save("cursor", 0)
    public.say(stage="prepare", total=len(found), programs=len(share))
    return 0


def free_bytes(job):
    if "disk-full" in job.load("config", {}).get("faults", []):
        return 0
    return shutil.disk_usage(job.state).free


def target_folder(job, program):
    key = "%s-%s" % (program["alias"], re.sub(r"[^A-Za-z0-9]", "", program["folder"]) or "r")
    return job.state / "t" / key


def display(command):
    """Window tests on Linux need an X server and a session bus."""
    if sys.platform.startswith("linux") and shutil.which("xvfb-run") and shutil.which("dbus-run-session"):
        return ["xvfb-run", "-a", "dbus-run-session", "--", "sh", "-c",
                'command -v openbox >/dev/null && { openbox >/dev/null 2>&1 & }; exec "$@"', "sh"] + command
    return command


def selectors(programs):
    result = []
    for p in programs:
        result += ["--lib"] if p["kind"] == "lib" else ["--" + p["kind"], p["target"]]
    return result


class Batch:
    def __init__(self, job, programs, deadline):
        self.job, self.programs, self.deadline = job, programs, deadline
        self.config = job.load("config")
        self.done = {}

    def left(self):
        return self.deadline - time.time()

    def set(self, program, status, code="", text="", tests=()):
        previous = self.done.get(program["id"])
        attempts = [] if previous is None else previous.get("attempts", []) + [
            {k: v for k, v in previous.items() if k != "attempts"}]
        self.done[program["id"]] = dict(status=status, code=code, tests=list(tests), attempts=attempts)
        if code:
            self.job.problem(code, text, program["id"])

    def run(self):
        first = self.programs[0]
        if first["kind"] == "step":
            return self.step(first)
        groups = {}
        for program in self.programs:
            key = (program["package"], tuple(program["features"]), program["runner"],
                   program["id"] if program["runner"] != "nextest" or "cases" in program else "")
            groups.setdefault(key, []).append(program)
        for group in groups.values():
            if self.left() < 120:
                return
            self.group(group)

    def step(self, program):
        root = Path(self.config["roots"][program["alias"]])
        env = self.job.env({"CARGO_TARGET_DIR": str(target_folder(self.job, program))})
        result = self.job.capture.run(program["argv"], root / program["folder"], env,
                                      min(self.left(), program["minutes"] * 60))
        if result.ok:
            return self.set(program, "passed")
        if result.record["cause"] == "timeout":
            return self.set(program, "timeout", "TEST-TIMEOUT", excerpt(result.text()))
        if (result.record["exit"] or 0) < 0 or re.search(r"signal: |SIGABRT|process didn.t exit successfully.*signal", result.text()):
            return self.set(program, "crashed", "TEST-CRASHED", excerpt(result.text()))
        fallback = {"build": "COMPILE", "test": "TEST-FAILED"}.get(program["step_kind"], "STEP-FAILED")
        self.set(program, "failed", classify(result.text(), fallback), excerpt(result.text()))

    def group(self, group):
        first = group[0]
        cwd = Path(self.config["roots"][first["alias"]]) / first["folder"]
        target = target_folder(self.job, first)
        env = self.job.env({"CARGO_TARGET_DIR": str(target)})
        common = ["--locked", "--offline", "-p", first["package"]] + first["features"]
        if first["runner"] == "doc":
            return self.single(first, ["cargo", "test", "--doc"] + common, cwd, env)
        build = self.job.capture.run(["cargo", "test", "--no-run", "--message-format=json-render-diagnostics"]
                                     + common + selectors(group), cwd, env, min(self.left(), 5400))
        if build.record["cause"] in ("capture-limit", "capture-io", "disk-full"):
            shutil.rmtree(target, ignore_errors=True)
            code = "DISK-FULL" if build.record["cause"] == "disk-full" else "CAPTURE-INCOMPLETE"
            for program in group:
                self.set(program, "compile", code, "build capture was incomplete; target removed")
            return
        executables = self.executables(build)
        if not build.ok:
            if len(group) > 1:
                for program in group:
                    self.group([program])
                return
            status = "timeout" if build.record["cause"] == "timeout" else "compile"
            code = "TIMEOUT" if status == "timeout" else classify(build.text(), "COMPILE")
            said = build.err.read_text(encoding="utf-8", errors="replace") if build.err.is_file() else ""
            return self.set(first, status, code, excerpt(said))
        if first["runner"] == "cargo":
            self.single(first, ["cargo", "test"] + common + selectors(group), cwd, env)
        else:
            self.nextest(group, common, cwd, env, target)
        for path in executables:
            path.unlink(missing_ok=True)

    def executables(self, build):
        found = []
        if build.out.is_file():
            for value in build.out.read_text(encoding="utf-8", errors="replace").splitlines():
                if value.startswith("{"):
                    try:
                        item = json.loads(value)
                    except ValueError:
                        self.job.problem("CAPTURE-INCOMPLETE", "compiler JSON was incomplete")
                        continue
                    if item.get("reason") == "compiler-artifact" and item.get("executable"):
                        found.append(Path(item["executable"]))
        return found

    def single(self, program, command, cwd, env):
        result = self.job.capture.run(display(command), cwd, env, min(self.left(), program["minutes"] * 60 + 1800))
        text = result.text()
        if result.ok:
            return self.set(program, "passed")
        if result.record["cause"] == "timeout":
            return self.set(program, "timeout", "TEST-TIMEOUT", excerpt(text))
        if re.search(BUILD_MARKS, text) and "test result: FAILED" not in text:
            return self.set(program, "compile", classify(text, "COMPILE"), excerpt(text))
        if re.search(r"\(signal: |STATUS_ACCESS_VIOLATION|STATUS_STACK_BUFFER_OVERRUN|exit code: 0xc", text):
            return self.set(program, "crashed", "TEST-CRASHED", excerpt(text))
        self.set(program, "failed", classify(text, "TEST-FAILED"), excerpt(text))

    def nextest(self, group, common, cwd, env, target):
        if "cases" in group[0]:
            pieces = list(case_module.chunks(group[0]["cases"]))
            if len(pieces) > 1:
                outcomes = []
                for names in pieces:
                    program = dict(group[0], cases=names)
                    self.done.pop(program["id"], None)
                    self.nextest([program], common, cwd, env, target)
                    outcomes.append(self.done[program["id"]])
                # Preserve any failed chunk; later success cannot erase it.
                worst = next((r for r in outcomes if r["status"] != "passed"), outcomes[0])
                self.done[group[0]["id"]] = dict(worst, tests=[n for r in outcomes for n in r["tests"]], case_results=[c for r in outcomes for c in r.get("case_results", [])], chunks=len(pieces))
                return
        profile = self.job.state / "nextest.toml"
        minutes = group[0]["minutes"]
        period = minutes * 30
        profile.write_text('[store]\ndir = "%s"\n[profile.kd]\nfail-fast = false\n'
                           'slow-timeout = { period = "%ds", terminate-after = 2 }\n'
                           '[profile.kd.junit]\npath = "junit.xml"\n' % ((target / "nextest").as_posix(), period),
                           encoding="utf-8")
        report = target / "nextest" / "kd" / "junit.xml"
        report.unlink(missing_ok=True)
        command = ["cargo", "nextest", "run", "--no-fail-fast", "--no-tests=pass", "--config-file", str(profile),
                   "--profile", "kd"] + common + selectors(group)
        if "cases" in group[0]:
            command[command.index("--no-tests=pass")] = "--no-tests=fail"
            command += case_module.native_args(group[0]["cases"])
        result = self.job.capture.run(display(command), cwd, env, min(self.left(), 5400))
        suites = None
        if report.is_file():
            shutil.copyfile(report, self.job.capture.directory / ("junit-%03d.xml" % result.record["index"]))
            suites = {s.get("name"): s for s in ElementTree.parse(report).getroot().iter("testsuite")}
        if "cases" in group[0]:
            try:
                actual_cases = case_module.verify(group[0]["cases"], suites)
                if result.record["exit"] == 100 and not any(c.find("failure") is not None or c.find("error") is not None for c in actual_cases):raise ValueError("runner exit disagrees with case results")
                if not result.ok and result.record["exit"] != 100:raise ValueError("runner did not complete selected cases")
            except ValueError as error:
                self.set(group[0], "failed", "CI-FAULT", str(error) + "\n" + excerpt(result.text()))
                observed = [c for suite in (suites or {}).values() for c in suite.iter("testcase")]
                self.done[group[0]["id"]]["case_results"] = [dict(name=c.get("name"), status="skipped" if c.find("skipped") is not None else "failed" if c.find("failure") is not None or c.find("error") is not None else "passed") for c in observed]
                return
        for program in group:
            name = program["package"]
            if program["kind"] == "test":
                name += "::" + program["target"]
            elif program["kind"] in ("bin", "example"):
                name += "::%s/%s" % (program["kind"], program["target"])
            if "cases" in program and name not in (suites or {}):
                self.set(program, "failed", "CI-FAULT", "selected binary suite missing")
                continue
            self.judge(program, name, suites, result)
            if "cases" in program:
                self.done[program["id"]]["case_results"] = [dict(name=c.get("name"), status="failed" if c.find("failure") is not None or c.find("error") is not None else "passed") for c in actual_cases]

    def judge(self, program, name, suites, result):
        suite = (suites or {}).get(name)
        if suite is None:
            empty = suites is not None and (result.ok or result.record["exit"] == 100 and any(
                s.find("testcase/failure") is not None or s.find("testcase/error") is not None
                for s in suites.values()))
            if empty:
                return self.set(program, "passed")
            text = result.text()
            status = "timeout" if result.record["cause"] == "timeout" else "crashed"
            code = "TEST-TIMEOUT" if status == "timeout" else classify(text, "CI-FAULT" if result.ok else "TEST-CRASHED")
            return self.set(program, status, code, excerpt(text))
        worst, texts, names = "", [], []
        rank = {"": 0, "failed": 1, "timeout": 2, "crashed": 3}
        for case in suite.iter("testcase"):
            problem = case.find("failure")
            problem = case.find("error") if problem is None else problem
            if problem is None:
                continue
            said = " ".join(filter(None, [problem.get("type"), problem.get("message"), problem.text,
                                          case.findtext("system-out"), case.findtext("system-err")]))
            kind = str(problem.get("type")) + " " + str(problem.get("message"))
            status = ("timeout" if "timeout" in kind.lower() or "timed out" in kind.lower() else
                      "crashed" if re.search(r"abort|signal|SIG|ACCESS_VIOLATION|exit code 0xc", kind) else "failed")
            worst = status if rank[status] > rank[worst] else worst
            names.append(case.get("name"))
            texts.append("%s\n%s" % (case.get("name"), excerpt(said, 25)))
        if not worst:
            return self.set(program, "passed", tests=program.get("cases", []))
        code = {"failed": "TEST-FAILED", "timeout": "TEST-TIMEOUT", "crashed": "TEST-CRASHED"}[worst]
        self.set(program, worst, code, "\n\n".join(texts), program.get("cases", names))


def one_batch(job):
    config, share = job.load("config", {}), job.load("share")
    if share is None:
        return False
    slices = plan_module.batches(share)
    cursor = job.load("cursor", 0)
    if cursor >= len(slices):
        return False
    deadline = config["started"] + config["budget"] * 60
    programs = slices[cursor]
    started = time.time()
    if deadline - started < 600:
        return False
    capture_module.reserve(job.state)
    keep = target_folder(job, programs[0])
    if (job.state / "t").is_dir():
        for other in (job.state / "t").iterdir():
            if other != keep:
                shutil.rmtree(other, ignore_errors=True)
    if free_bytes(job) < LOW_BYTES:
        shutil.rmtree(keep, ignore_errors=True)
    job.save("cursor", cursor + 1)
    batch = Batch(job, programs, deadline)
    if free_bytes(job) < STOP_BYTES:
        job.problem("DISK-FULL", "less than 1 GiB free before the batch of " + " ".join(p["id"] for p in programs))
        for program in programs:
            batch.set(program, "not-run")
    else:
        batch.run()
        full = [p for p in programs if batch.done.get(p["id"], {}).get("code") == "DISK-FULL"]
        if full:
            shutil.rmtree(keep, ignore_errors=True)
            batch.programs = full
            job.record["notes"].append("disk filled; target removed and these programs tried again")
            batch.run()
    results = job.load("results", {})
    results.update(batch.done)
    job.save("results", results)
    job.record["results"] = [dict(id=key, **value) for key, value in batch.done.items()]
    passed = sum(1 for v in batch.done.values() if v["status"] == "passed")
    public.say(stage="batch", seq=cursor + 1, of=len(slices), programs=len(programs), passed=passed,
               failed=len(batch.done) - passed, seconds=int(time.time() - started))
    return True


def stage_report(job):
    config = job.load("config", {})
    share, results = job.load("share"), job.load("results", {})
    codes = job.load("codes", [])
    if share is None:
        job.record["notes"].append("no plan: an earlier stage ended the job")
        rows = [dict(code=c, **{"class": public.CODES[c]}) for c in sorted(set(codes)) or ["CI-FAULT"]]
        for row in rows + [dict(stage="report", programs=0, failed=1)]:
            public.say(**row)
        public.summary(rows + [dict(stage="report", programs=0, failed=1)], job.capture.directory)
        return 1
    missing = [p for p in share if p["id"] not in results]
    for program in missing:
        results[program["id"]] = dict(status="not-run")
    if missing:
        job.problem("TIMEOUT", "%d programs were not started before the time budget ended" % len(missing))
        codes.append("TIMEOUT")
    job.save("results", results)
    job.record["results"] = [dict(id=key, **value) for key, value in results.items()]
    rows = []
    for code in sorted(set(codes)):
        rows.append(dict(code=code, count=codes.count(code), **{"class": public.CODES[code]}))
    count = {state: sum(1 for v in results.values() if v["status"] == state) for state in ("passed", "excluded")}
    rows.append(dict(stage="report", programs=len(share), passed=count["passed"], skipped=count["excluded"],
                     failed=len(share) - count["passed"] - count["excluded"], left=len(missing)))
    if config.get("case_specs"):
        expected = sum(len(p.get("cases", [])) for p in share)
        actual = [c for r in results.values() for c in r.get("case_results", [])]
        executed = [c for c in actual if c["status"] != "skipped"]
        passed = sum(c["status"] == "passed" for c in executed)
        failed = len(executed) - passed
        job.record["case_census"] = dict(expected=expected, observed=len(actual), executed=len(executed), passed=passed, failed=failed)
        if len(executed) != expected and "CI-FAULT" not in codes:
            job.problem("CI-FAULT", "selected case execution count differs")
            codes.append("CI-FAULT")
            rows.append(dict(code="CI-FAULT", count=1, **{"class":"CI"}))
        rows.append(dict(stage="report", count=expected, total=len(executed), passed=passed, failed=failed, skipped=len(actual)-len(executed), left=max(0,expected-len(executed))))
    for row in rows:
        public.say(**row)
    public.summary(rows, job.capture.directory)
    return 1 if codes or count["passed"] + count["excluded"] != len(share) else 0


def main(stage):
    state = Path(os.environ.get("KD_STATE") or Path(os.environ["RUNNER_TEMP"]) / "app").resolve()
    (state / "reserve").unlink(missing_ok=True)
    state.mkdir(parents=True, exist_ok=True)
    public.redirect(state / "driver.log")
    shutil.rmtree(state / "upload", ignore_errors=True)
    shutil.rmtree(state / "stage", ignore_errors=True)
    job = Job(state, stage)
    code = 0
    try:
        if stage in ("prepare", "report"):
            capture_module.reserve(state)
        if stage == "fetch":
            code = stage_fetch(job)
        elif stage == "prepare":
            code = stage_prepare(job)
        elif stage in ("batch", "rest"):
            ran = one_batch(job)
            if not ran:
                return 0
        else:
            code = stage_report(job)
    except public.Refused as refused:
        job.problem("POLICY-REFUSED", str(refused), rule=refused.rule)
        code = 1
    except Exception as error:
        if isinstance(error, OSError) and error.errno == errno.ENOSPC:
            job.problem("DISK-FULL", "driver storage exhausted")
        else:
            traceback.print_exc()
            job.problem("CI-FAULT", traceback.format_exc())
        code = 1
    for command in job.capture.commands:
        if command["cause"] == "disk-full":
            job.problem("DISK-FULL", "capture storage exhausted")
            code = 1
        if command["cause"] in ("capture-limit", "capture-io"):
            job.problem("CAPTURE-INCOMPLETE", command["cause"])
            code = 1
    for name in [n for n in os.environ if n.startswith("SOURCE_")]:
        del os.environ[name]
    job.seal()
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
