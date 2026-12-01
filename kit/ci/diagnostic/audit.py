"""Evidence scope checks; these guards alone do not establish source admission."""

from diagnostic.selection import RUNNERS, parse
from machines.catalog import EXTRA

SKIPPED_CORE_NAME = (
    "matrix.runner && format('{0} ({1})',\n"
    "    needs.source-selection.outputs.label, matrix.machine || matrix.runner) || 'core'"
)


def require_full_manifest(manifest):
    """Refuse partial or legacy unscoped evidence before considering full results."""
    if type(manifest) is not dict or type(manifest.get("binding")) is not dict:
        raise ValueError("diagnostic-manifest")
    binding = manifest["binding"]
    if (binding.get("mode") != "source" or binding.get("scope") != "full"
            or binding.get("platforms") != list(RUNNERS) or binding.get("targets") != []
            or binding.get("target_ids") != []):
        raise ValueError("diagnostic-not-admission")
    return binding


def source_job_names(selection):
    prefix = "DIAGNOSTIC core" if selection["scope"] == "diagnostic" else "core"
    return {prefix + " (" + (item if item in EXTRA else RUNNERS[item]) + ")"
            for item in selection["platforms"]}


def require_synthetic_job_inventory(jobs, selection=None):
    """Synthetic publication observers must account for skipped source selection."""
    active = {"qualify (" + runner + ")" for runner in RUNNERS.values()}
    if selection is not None and selection != parse():
        active = {"synthetic (" + (item if item in EXTRA else RUNNERS[item]) + ")"
                  for item in selection["platforms"]} | {"Validate synthetic scope"}
    names = [job.get("name") for job in jobs]
    skipped = set(names) - active
    # Historical runs predate the source-selection job and are still auditable.
    source = source_job_names(parse())
    allowed = ({"core"}, source, {"Validate source scope", "core"},
               {"Validate source scope"} | source,
               {"Validate source scope", SKIPPED_CORE_NAME},
               {"Validate source scope", SKIPPED_CORE_NAME.replace("matrix.machine || ", "")})
    opt = {"Validate synthetic scope", "synthetic (${{ (matrix.machine || matrix.runner) }})"}
    allowed += tuple(group | opt for group in allowed)
    if selection is not None and selection != parse():
        allowed = ({"qualify", "Validate source scope", SKIPPED_CORE_NAME},)
    if (len(names) != len(set(names)) or not active <= set(names)
            or skipped not in allowed):
        raise ValueError("diagnostic-job-inventory")
    for job in jobs:
        if job["name"] in skipped:
            if (job.get("conclusion") != "skipped" or job.get("runner_id") not in (None, 0)
                    or job.get("steps") != []):
                raise ValueError("diagnostic-source-job-active")
