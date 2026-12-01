"""Evidence scope checks; these guards alone do not establish source admission."""

from diagnostic.selection import parse
from machines import execution, pipeline
from machines.catalog import CONTAINERS, DEFAULTS, FULL, has_macos, has_native, job_identities

SOURCE_SELECTION = "Validate source scope"
SYNTHETIC_SELECTION = "Validate synthetic scope"
ADMISSION = "admission (all machines)"

# Provider rendering of a skipped matrix job: its template, not an evaluated name.
SKIPPED_SYNTHETIC_NAME = "synthetic (${{ (matrix.machine || matrix.runner) }})"
SKIPPED_SYNTHETIC_MACOS_NAME = "synthetic (${{ (matrix.machine || matrix.runner || 'macos') }})"
SKIPPED_CORE_NAME = (
    "matrix.runner && format('{0} ({1})',\n"
    "    needs.source-selection.outputs.label, matrix.machine || matrix.runner) || 'core'"
)
SKIPPED_CORE_MACOS_NAME = (
    "${{ needs.source-selection.outputs.label }} "
    "(${{ (matrix.machine || matrix.runner || 'macos') }})"
)
PASS = "PASS"


def skipped_literal_source(machine):
    return "${{ needs.source-selection.outputs.label }} (" + machine + ")"


def require_full_manifest(manifest):
    """Refuse partial or legacy unscoped evidence before considering full results."""
    if type(manifest) is not dict or type(manifest.get("binding")) is not dict:
        raise ValueError("diagnostic-manifest")
    binding = manifest["binding"]
    if (binding.get("mode") != "source" or binding.get("scope") != "full"
            or binding.get("platforms") != list(FULL) or binding.get("targets") != []
            or binding.get("target_ids") != []):
        raise ValueError("diagnostic-not-admission")
    return binding


def require_full_admission(manifests):
    """A default run admits only when exactly one fully passing manifest exists per machine."""
    bindings = [require_full_manifest(manifest) for manifest in manifests]
    if sorted(binding.get("machine") for binding in bindings) != sorted(FULL):
        raise ValueError("diagnostic-machines")
    identity = {tuple(binding.get(key) for key in (
        "GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "source_sha", "base_sha"))
        for binding in bindings}
    if len(identity) != 1:
        raise ValueError("diagnostic-run-identity")
    for binding in bindings:
        require_machine_stages(binding)
    return bindings


def required_source_stages(machine):
    """The exact stage set a complete full-scope source run records for one machine."""
    if machine in DEFAULTS:
        return pipeline.original_source_stages(machine)
    return execution.required(parse(), machine, True)


def require_machine_stages(binding):
    """Every required stage present and PASS; missing, unknown, failed or skipped refuse."""
    stages = binding.get("stages")
    if (type(stages) is not dict or set(stages) != required_source_stages(binding.get("machine"))
            or set(stages.values()) != {PASS}):
        raise ValueError("diagnostic-stage")


def source_job_names(selection):
    prefix = "DIAGNOSTIC core" if selection["scope"] == "diagnostic" else "core"
    return {prefix + " (" + identity + ")"
            for identity in job_identities(selection["platforms"])}


def synthetic_job_names(selection):
    """Active and skipped job names a synthetic run must list for this selection."""
    platforms = selection["platforms"]
    active = {SYNTHETIC_SELECTION} | {"synthetic (" + identity + ")"
                                      for identity in job_identities(platforms)}
    skipped = {SOURCE_SELECTION, ADMISSION, SKIPPED_CORE_NAME, SKIPPED_CORE_MACOS_NAME}
    skipped |= {skipped_literal_source(machine) for machine in CONTAINERS}
    skipped |= {"synthetic (" + machine + ")" for machine in CONTAINERS
                if machine not in platforms}
    if not has_native(platforms):
        skipped.add(SKIPPED_SYNTHETIC_NAME)
    if not has_macos(platforms):
        skipped.add(SKIPPED_SYNTHETIC_MACOS_NAME)
    return active, skipped


def require_synthetic_job_inventory(jobs, selection=None):
    """Synthetic publication observers must account for every active and skipped job."""
    active, skipped = synthetic_job_names(parse() if selection is None else selection)
    names = [job.get("name") for job in jobs]
    if len(names) != len(set(names)) or set(names) != active | skipped:
        raise ValueError("diagnostic-job-inventory")
    for job in jobs:
        if job["name"] in skipped:
            if (job.get("conclusion") != "skipped" or job.get("runner_id") not in (None, 0)
                    or job.get("steps") != []):
                raise ValueError("diagnostic-source-job-active")
