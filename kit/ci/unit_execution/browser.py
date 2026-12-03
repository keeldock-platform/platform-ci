"""Exact browser variants and mandatory private UI proof from maintained runner owners."""

from dataclasses import dataclass

from .policy import command
from .native import Gate
from .portable import Work, budget_for, entries, execute, npm_script, pinned_commands, zero_retries

BROWSERS = frozenset(("chromium", "firefox", "webkit"))
PROOFS = frozenset(("interactions", "visual", "coverage"))


@dataclass(frozen=True, repr=False)
class Variant:
    """Reviewed variant mapping and existing reporter/comparator/coverage validator hooks.

    validate receives the exact private entry, outputs and wall-clock execution window. It must
    authenticate fresh maintained-runner reports, refuse zero/all-skipped/flaky/retried suites,
    and return executed test count plus the three required UI gate outcomes. The composition
    supplies this owner; a source command cannot grant its own proof by printing a verdict.
    """

    browser: str
    project: str
    validate: object


@dataclass(frozen=True, repr=False)
class Policy:
    """Trusted per-slot variant mapping, never inferred from arbitrary descriptor names."""

    variants: dict

    def selected(self, request, runtime):
        if request.platform != "web-linux":
            raise ValueError("unit-browser-venue")
        work = []
        for slot, entry in entries(request):
            variant = self.variants.get(slot)
            if (type(variant) is not Variant or variant.browser not in BROWSERS
                    or not callable(variant.validate) or not variant.project
                    or entry["Platform"] != request.platform or not entry["Variant"]
                    or entry["Check"] not in ("unit", "integration", "e2e", "visual")):
                raise ValueError("unit-browser-variant")
            commands = [command(runtime.project, value) for value in entry["Commands"]]
            for argv, cwd, _ in commands:
                npm_script(argv, cwd)
                zero_retries(argv, "--retries")
                project = f"--project={variant.project}"
                if (argv.count(project) != 1 or "--reporter=json" not in argv
                        or "--retries=0" not in argv
                        or any(arg in ("--workspace", "--workspaces", "--all") for arg in argv)
                        or sum(arg.startswith("--project") for arg in argv) != 1):
                    raise ValueError("unit-browser-command")
            budget = budget_for(runtime, slot, ("browser",))
            verify = self._verifier(variant, entry)
            commands = pinned_commands(runtime.project, entry["Commands"])
            work.append(Work(slot, budget, commands, verify))
        return work

    def _verifier(self, variant, entry):
        def verify(outputs, window):
            evidence = variant.validate(entry, outputs, window)
            if (type(evidence) is not dict or set(evidence) != {"tests", *PROOFS}
                    or type(evidence["tests"]) is not int or evidence["tests"] < 1
                    or any(evidence[proof] is not True for proof in PROOFS)):
                raise ValueError("unit-browser-proof")
        return verify


def run(request, gate, runtime, policy):
    """Execute a selected variant only after shared success and validate all UI evidence."""
    if type(policy) is not Policy or type(gate) is not Gate:
        raise ValueError("unit-browser-policy")
    return execute(request, gate, runtime, policy.selected)
