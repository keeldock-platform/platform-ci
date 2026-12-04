"""Exact source-free diagnostic composition; archived proof definitions stay immutable."""

import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = ".github/workflows/windows-confinement-diagnostic.yml"
INVENTORY = json.loads(Path(__file__).with_name("inventory.json").read_text())
MODES = {row["mode"]: row for row in INVENTORY}


def migrated_pins(expected):
    """Carry every historical pin obligation to its exact archive plus executable owner."""
    mapping = {row["old"]: row["archive"] for row in INVENTORY}
    return {mapping.get(name, name) for name in expected} | set(mapping.values()) | {
        WORKFLOW, "kit/bootstrap/diagnostics/catalog.py",
        "kit/bootstrap/diagnostics/inventory.json",
        "kit/bootstrap/diagnostics/test_catalog.py", "kit/bootstrap/diagnostics/test_provider.py",
        "kit/bootstrap/diagnostics/legacy.json", "kit/bootstrap/diagnostics/semantics.cjs"}


def deadline_definition(filename):
    """Original deadline assertions are fixtures; semantic parity binds the new job body."""
    if filename == "devlane-encrypted.yml":
        return ROOT / ".github/workflows/devlane-encrypted.yml"
    if filename == "devlane-synthetic.yml":
        return ROOT / MODES["devlane-synthetic"]["archive"]
    raise ValueError("diagnostic-deadline-definition")


CACHE_REFERENCE = ("uses: $/kit/confinement/macos_cache_client " + chr(35)
                   + " zizmor: ignore[self-repository]"
                   " -- Relative dependency binds to the same reviewed control commit.")


def executable_reference(text):
    """Correct the inherited invalid local-action spelling to its existing policy template."""
    return text.replace(CACHE_REFERENCE, "uses: ./kit/confinement/macos_cache_client")


def original(mode):
    """Old bytes are integrity fixtures, never eligible provider workflow identities."""
    row = MODES[mode]
    raw = (ROOT / row["archive"]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != row["sha256"]:
        raise ValueError("diagnostic-original-integrity")
    return raw.decode("utf-8")


def job_id(mode, old):
    if mode not in MODES or old not in {job["id"] for job in MODES[mode]["jobs"]}:
        raise ValueError("diagnostic-job-identity")
    return mode + "--" + old


def blocks(text):
    """Closed two-space job definitions; proof scripts are retained as uninterpreted bytes."""
    before, body = text.split("\njobs:\n", 1)
    starts = list(re.finditer(r"(?m)^  ([A-Za-z_][A-Za-z0-9_-]*):\n", body))
    if not starts or body[:starts[0].start()].strip():
        raise ValueError("diagnostic-layout")
    return before, {match[1]: body[match.start():starts[index + 1].start()
                                  if index + 1 < len(starts) else len(body)]
                    for index, match in enumerate(starts)}


def _name(mode, job):
    """Skipped matrix jobs have a fixed exact identity; selected names retain their axes."""
    identity = job_id(mode, job["id"])
    name, expressions = mode + "--" + job["name"], []
    def argument(match):
        expressions.append(match[1].strip())
        return "{" + str(len(expressions) - 1) + "}"
    name = re.sub(r"\$\{\{(.*?)\}\}", argument, name)
    if not expressions and name == identity:
        return json.dumps(name)
    name = name.replace("'", "''")
    selected = ("format('" + name + "', " + ", ".join(expressions) + ")"
                if expressions else "'" + name + "'")
    return json.dumps("${{ inputs.diagnostic == '" + mode + "' && " + selected
                      + " || '" + identity + "' }}")


def _attestation(text, mode, jobs):
    if mode != "attestation-probe":
        return text
    for job in jobs:
        old, new = job["id"], job_id(mode, job["id"])
        text = text.replace("job=" + old + "`n", "job=" + new + "`n")
        text = text.replace("job_key = '" + old + "'", "job_key = '" + new + "'")
        text = text.replace("'" + old + "-ubuntu", "'" + new + "-ubuntu")
        text = text.replace("'" + old + "-windows", "'" + new + "-windows")
    return text.replace('"without-$missing-$runner"',
                        '"attestation-probe--without-$missing-$runner"')


def compose_job(row, job, text):
    """Only routing/provenance identities and inherited workflow context may change."""
    mode, old = row["mode"], job["id"]
    text = text.replace("  " + old + ":\n", "  " + job_id(mode, old) + ":\n", 1)
    for sibling in row["jobs"]:
        prior, new = sibling["id"], job_id(mode, sibling["id"])
        text = re.sub(r"needs\." + re.escape(prior) + r"(?=[.\s}])", "needs." + new, text)
    text = re.sub(r"(?m)^    needs:.*(?:\n      - [^\n]+)*\n", "", text)
    text = re.sub(r"(?m)^    name:.*\n", "", text)
    condition = re.search(r"(?m)^    if: (.*)\n", text)
    old_if = condition[1].strip() if condition else "success()"
    if old_if.startswith("${{") and old_if.endswith("}}"):
        old_if = old_if[3:-2].strip()
    text = re.sub(r"(?m)^    if:.*\n", "", text)
    header, rest = text.split("\n", 1)
    additions = "    name: " + _name(mode, job) + "\n"
    additions += ("    if: ${{ needs.diagnostic-selection.result == 'success' && "
                  "inputs.diagnostic == '" + mode + "' && (" + old_if + ") }}\n")
    needs = job["needs"] if isinstance(job["needs"], list) else [job["needs"]]
    additions += "    needs: " + json.dumps(
        ["diagnostic-selection"] + [job_id(mode, name) for name in needs]) + "\n"
    if row["concurrency"]:
        additions += "    concurrency: " + json.dumps(row["concurrency"]) + "\n"
    if row["env"]:
        existing = re.search(r"(?m)^    env:\n((?:      .*\n)*)", rest)
        overridden = set(re.findall(r"(?m)^      ([A-Za-z_][A-Za-z0-9_]*):",
                                    existing[1])) if existing else set()
        inherited = "".join("      " + key + ": " + json.dumps(value) + "\n"
                            for key, value in row["env"].items() if key not in overridden)
        if "\n    env:\n" in "\n" + rest:
            rest = rest.replace("    env:\n", "    env:\n" + inherited, 1)
        else:
            additions += "    env:\n" + inherited
    text = header + "\n" + additions + rest
    text = text.replace(row["old"], WORKFLOW)
    return executable_reference(_attestation(text, mode, row["jobs"]))


def render():
    header = ("name: windows-confinement-diagnostic\non:\n  workflow_dispatch:\n    inputs:\n"
              "      diagnostic:\n        description: Exact source-free proof owner\n"
              "        type: choice\n        required: true\n"
              "        default: windows-confinement-diagnostic\n        options:\n")
    header += "".join("          - " + mode + "\n" for mode in MODES)
    header += ("permissions: {}\nconcurrency:\n"
               "  group: diagnostics-${{ github.run_id }}-${{ github.run_attempt }}\n"
               "  cancel-in-progress: false\njobs:\n")
    output = []
    for row in INVENTORY:
        _, jobs = blocks(original(row["mode"]))
        if set(jobs) != {job["id"] for job in row["jobs"]}:
            raise ValueError("diagnostic-job-census")
        output.extend(compose_job(row, job, jobs[job["id"]]) for job in row["jobs"])
    guard = ("  diagnostic-selection:\n    runs-on: ubuntu-24.04\n"
             "    timeout-minutes: 5\n    permissions: {}\n    steps:\n"
             "      - name: Refuse unknown diagnostic or control identity\n        shell: bash\n"
             "        env:\n          DIAGNOSTIC: ${{ inputs.diagnostic }}\n        run: |\n"
             "          set -euo pipefail\n"
             "          [[ \"$GITHUB_EVENT_NAME\" == workflow_dispatch ]] || exit 1\n"
             "          [[ \"$GITHUB_REF\" == refs/heads/main ]] || exit 1\n"
             "          [[ \"$GITHUB_REPOSITORY\" == keeldock-platform/platform-ci ]] || exit 1\n"
             "          [[ \"$GITHUB_SERVER_URL\" == https://github.com ]] || exit 1\n"
             "          case \"$DIAGNOSTIC\" in\n          "
             + "|".join(MODES) + ") ;;\n          *) exit 1 ;;\n          esac\n")
    return header + guard + "\n" + "\n".join(output)


def recover(text, mode):
    """Existing exact template/hash enforcers still validate all original proof assertions."""
    if mode not in MODES or text != render():
        raise ValueError("diagnostic-composition-integrity")
    return original(mode)


def require_identity(path, mode, job):
    names = {job_id(mode, item["id"]) for item in MODES[mode]["jobs"]}
    if path != WORKFLOW or job not in names:
        raise ValueError("diagnostic-provider-identity")


def selected_jobs(jobs, mode, identity):
    """Foreign modes must be exact known skipped jobs with this same provider run binding."""
    own = {job_id(mode, item["id"]) for item in MODES[mode]["jobs"]}
    foreign = {job_id(row["mode"], job["id"]) for row in INVENTORY
               if row["mode"] != mode for job in row["jobs"]}
    names, selected = set(), []
    for job in jobs:
        name = job.get("name")
        if name == "diagnostic-selection":
            if name in names:
                raise ValueError("diagnostic-selection-failed")
            completed(job, "success", identity)
            names.add(name)
            continue
        if name in names or name not in own | foreign:
            raise ValueError("diagnostic-provider-job")
        names.add(name)
        if name in own:
            selected.append(job)
        else:
            completed(job, "skipped", identity)
    return selected


def completed(job, conclusion, identity):
    if (job.get("status") != "completed" or job.get("conclusion") != conclusion
            or any(job.get(key) != value for key, value in identity.items())):
        reason = ("diagnostic-selection-failed" if conclusion == "success"
                  else "diagnostic-foreign-job-active")
        raise ValueError(reason)
