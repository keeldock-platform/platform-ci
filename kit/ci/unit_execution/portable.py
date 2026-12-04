"""Selected Linux checks using L4's authenticated lifecycle and captured runner contract."""

from dataclasses import dataclass, replace
import json
import re
import time

from kit.ci.unit_results.manifest import validate
from kit.ci.unit_results.matrix import resolve_row
from .cwd import bind
from .native import Gate, _finalize
from .policy import Budget, check_budget, command

@dataclass(frozen=True, repr=False)
class Work:
    """Validated private slot and runner evidence verifier, supplied by trusted control."""

    slot: str
    budget: Budget
    commands: list
    verify: object


def budget_for(runtime, slot, profiles):
    """Reuse native limits while restricting each executor's provisioning profiles."""
    budget = runtime.budgets.get(slot)
    if type(budget) is not Budget or budget.profile not in profiles:
        raise ValueError("unit-budget")
    check_budget(replace(budget, profile="rust"), runtime.capacity)
    return budget


def entries(request):
    """Resolve the existing opaque batch; never reconstruct selection from source paths."""
    validate(request.manifest, request.identity, request.digest)
    if (type(request.row) is not dict or request.row.get("slot") != request.batch
            or request.row.get("platform") != request.platform):
        raise ValueError("unit-matrix-row")
    return resolve_row(request.manifest, request.row, request.digest)


def pinned_commands(project, values):
    """Retain L4's directory identity snapshots from selection through each launch."""
    commands = []
    for value in values:
        argv, path, seconds = command(project, value)
        commands.append((argv, bind(project, path.relative_to(project)), seconds))
    return commands


def zero_retries(argv, option):
    """An explicit singleton CLI option overrides runner defaults and per-test config."""
    options = [arg for arg in argv if arg == option or arg.startswith(option + "=")]
    if options != [option + "=0"]:
        raise ValueError("unit-retry-policy")


class RetryEvidence(ValueError):
    """Private runner output records an earlier failed attempt; later success cannot admit."""


def npm_script(argv, cwd):
    """Refuse missing npm scripts before any command or provisioning side effect."""
    if len(argv) < 3 or argv[:2] != ["npm", "run"]:
        raise ValueError("unit-npm-command")
    manifest = cwd / "package.json"
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 65536:
        raise ValueError("unit-npm-script")
    scripts = json.loads(manifest.read_text()).get("scripts", {})
    if (type(scripts) is not dict or not isinstance(scripts.get(argv[2]), str)
            or not scripts[argv[2]]):
        raise ValueError("unit-npm-script")
    if len(argv) > 3 and argv[3] != "--":
        raise ValueError("unit-npm-command")
    if any(arg in ("--workspace", "--workspaces", "-w", "--prefix", "--if-present")
           or arg.startswith(("--workspace=", "--prefix=")) for arg in argv[3:]):
        raise ValueError("unit-npm-scope")


def cargo_args(argv):
    """Require one exact Cargo package, including compilation, for every portable command."""
    args = argv[1:]
    if args and args[0].startswith("+"):
        args = args[1:]
    if (not args or "--locked" not in args or args.count("-p") != 1
            or any(arg in ("--workspace", "--all", "--exclude", "--package", "--manifest-path",
                           "--config", "--filter-expr") for arg in args)
            or any(arg.startswith(("--package=", "-p=", "--manifest-path=", "--config=",
                                   "--filter-expr=")) for arg in args)
            or any(arg.startswith("-p") and arg != "-p" for arg in args)):
        raise ValueError("unit-cargo-scope")
    index = args.index("-p") + 1
    if index == len(args) or re.fullmatch(r"[A-Za-z0-9_-]+", args[index]) is None:
        raise ValueError("unit-cargo-scope")
    return args, args[index]


def rust_commands(commands):
    """Nextest's test filter and Cargo's build scope must agree; doctests run separately."""
    packages, nextest, doctest = set(), False, False
    for argv, _, _ in commands:
        args, package = cargo_args(argv)
        packages.add(package)
        if args[:2] == ["nextest", "run"]:
            zero_retries(args, "--retries")
            if args.count("-E") != 1 or args[-1] == "-E":
                raise ValueError("unit-nextest-filter")
            if args[args.index("-E") + 1] != f"package(={package})":
                raise ValueError("unit-nextest-filter")
            nextest = True
        elif args[0] == "test" and "--doc" in args:
            doctest = True
        else:
            raise ValueError("unit-portable-command")
    if len(packages) != 1 or not nextest or not doctest:
        raise ValueError("unit-portable-doctest")


def portable_results(outputs, allow_empty=frozenset()):
    """Original exits remain authoritative; zero or skipped-only suites cannot qualify."""
    if not outputs or any(type(output) is not bytes for output in outputs):
        raise ValueError("unit-portable-results")
    patterns = (rb"test result: ok\. [1-9][0-9]* passed",
                rb"[1-9][0-9]* (?:tests? )?passed", rb"Tests\s+[1-9][0-9]*\s+passed")
    outputs = [re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", output) for output in outputs]
    retry = rb"\b(?:retried|retrying)\b|\b[1-9][0-9]*\s+(?:flaky|retries)\b"
    retry += rb"|\b(?:retry|flaky)\s*\["
    if any(re.search(retry, output, re.I) for output in outputs):
        raise RetryEvidence("unit-first-attempt-failed")
    if any(re.search(rb"\b[1-9][0-9]*\s+failed\b|\bFAIL\s*\[", output)
           for output in outputs):
        raise ValueError("unit-portable-failed")
    executed = [any(re.search(pattern, output) for pattern in patterns) for output in outputs]
    invalid = [index for index, passed in enumerate(executed) if not passed
               and (index not in allow_empty or b"test result: ok. 0 passed" not in outputs[index])]
    if not any(executed) or invalid:
        raise ValueError("unit-portable-empty")


def suite_verifier(runtime, commands):
    """Nextest writes its maintained summary to captured stderr; keep that output private."""
    def verify(outputs, window):
        directory = getattr(runtime.capture, "directory", None)
        start = len(runtime.capture.records) - len(outputs)
        combined = []
        for index, output in enumerate(outputs, start):
            stderr = b""
            if directory is not None:
                path = directory / f"{index}.stderr"
                if path.is_symlink() or path.stat().st_size > 8 * 1024 * 1024:
                    raise ValueError("unit-portable-results")
                stderr = path.read_bytes()
            combined.append(output + b"\n" + stderr)
        empty_docs = {i for i, (argv, _, _) in enumerate(commands) if "--doc" in argv}
        portable_results(combined, empty_docs)
    return verify


def selected(request, runtime):
    """Portable unit suites only; affected lint/type/format belong to the shared job."""
    if request.platform != "linux-debian":
        raise ValueError("unit-portable-venue")
    work = []
    for slot, entry in entries(request):
        if entry["Platform"] != request.platform or entry["Check"] != "unit":
            raise ValueError("unit-portable-check")
        budget = budget_for(runtime, slot, ("rust", "node"))
        commands = [command(runtime.project, value) for value in entry["Commands"]]
        if budget.profile == "rust":
            if any(argv[0] != "cargo" for argv, _, _ in commands):
                raise ValueError("unit-portable-command")
            rust_commands(commands)
        else:
            for argv, cwd, _ in commands:
                npm_script(argv, cwd)
                zero_retries(argv, "--retry")
        commands = pinned_commands(runtime.project, entry["Commands"])
        work.append(Work(slot, budget, commands, suite_verifier(runtime, commands)))
    return work


def _one(runtime, item):
    capture, outputs = runtime.capture, []
    started = time.time()
    original = capture.deadline
    capture.deadline = min(original, time.monotonic() + item.budget.seconds)
    try:
        for argv, directory, seconds in item.commands:
            runtime.hooks.current()
            with directory.pin() as cwd:
                outputs.append(capture.run(argv, cwd, timeout=min(
                    seconds or item.budget.seconds, item.budget.seconds)))
        item.verify(outputs, (started, time.time()))
    finally:
        capture.deadline = original


def execute(request, gate, runtime, select):
    """Common L4-compatible lifecycle; selection and proof happen inside the source boundary."""
    outcomes, failures = [], []
    try:
        gate.require(request)
        project = runtime.project.absolute()
        if project != project.resolve() or project != runtime.project:
            raise ValueError("unit-source-root")
        work = select(request, runtime)
        if not work:
            raise ValueError("unit-empty-work")
        runtime.hooks.authorize(request)
        runtime.hooks.prepare(frozenset(item.budget.profile for item in work))
        failed = False
        for item in work:
            start, state = len(runtime.capture.records), "blocked" if failed else "passed"
            first_failure = None
            if not failed:
                try:
                    getattr(runtime.hooks, "slot", lambda _: None)(item.slot)
                    _one(runtime, item)
                except Exception as error:
                    state, failed = "failed", True
                    if isinstance(error, RetryEvidence):
                        first_failure = "retry-observed"
            outcome = dict(slot=item.slot, state=state, records=runtime.capture.records[start:])
            if first_failure is not None:
                outcome["first_failure"] = first_failure
            outcomes.append(outcome)
        runtime.hooks.current()
    except Exception:
        failures.append("execution")
    finally:
        _finalize(runtime, outcomes, failures)
    passed = bool(outcomes) and all(item["state"] == "passed" for item in outcomes)
    return dict(passed=passed and not failures, outcomes=outcomes, failures=failures)


def run(request, gate, runtime):
    """Execute only selected portable suites after fresh shared prerequisite success."""
    if type(gate) is not Gate:
        raise ValueError("unit-prerequisite")
    return execute(request, gate, runtime, selected)
