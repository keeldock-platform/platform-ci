"""Read current attempt jobs and download raw provider ZIPs through the maintained gh CLI."""

from pathlib import Path
import subprocess

from . import local, matrix


def jobs(authority):
    identity = authority.identity
    base = (f'repos/{identity["ci_repo"]}/actions/runs/{identity["run_id"]}'
            f'/attempts/{identity["attempt"]}/jobs')
    collected, total = [], None
    for page in range(1, 7):
        value = local._api(base + f"?per_page=100&page={page}")
        if type(value) is not dict or type(value.get("jobs")) is not list:
            raise ValueError("unit-provider-jobs")
        if total is None:
            total = value.get("total_count")
        if type(total) is not int or not 1 <= total <= 500 or value.get("total_count") != total:
            raise ValueError("unit-provider-jobs")
        collected.extend(value["jobs"])
        if len(collected) == total:
            return collected
        if len(value["jobs"]) != 100 or len(collected) > total:
            raise ValueError("unit-provider-jobs")
    raise ValueError("unit-provider-jobs")


def successful_job(job, identity, seen):
    if (job["name"] in seen or job.get("run_id") != int(identity["run_id"])
            or job.get("head_sha") != identity["control_sha"]
            or job.get("status") != "completed" or job.get("conclusion") != "success"):
        raise ValueError("unit-provider-job-binding")


def observed_needs(authority, expected):
    rows = matrix.matrix(expected, authority.batch_size, max_rows=248)["include"]
    if not any(row.get("execution") == "shared" for row in rows):
        raise ValueError("unit-provider-shared")
    wanted = {"preflight", "plan", "rollup"} | {"unit-" + row["slot"] for row in rows}
    seen = set()
    for job in jobs(authority):
        name = job.get("name")
        if type(name) is not str:
            raise ValueError("unit-provider-job-binding")
        if name not in wanted:
            if name.startswith("unit-"):
                raise ValueError("unit-provider-job-binding")
            continue
        successful_job(job, authority.identity, seen)
        seen.add(name)
    if seen != wanted:
        raise ValueError("unit-provider-job-completeness")
    names = {"preflight", "plan", "shared"}
    names.update("executor-" + row["platform"] for row in rows)
    return {name: dict(result="success") for name in names}


def download(authority, directory):
    """Use raw gh api downloads so existing provider ZIP-digest verification remains intact."""
    base = local._run(authority)
    records = local._artifacts(base)
    sizes = [record.get("size_in_bytes") for record in records]
    if (any(type(size) is not int or not 0 < size <= local.MAX_ARCHIVE for size in sizes)
            or sum(sizes) > 1 << 30):
        raise ValueError("unit-provider-artifact-budget")
    output = {}
    for record in records:
        identifier, size = record.get("id"), record.get("size_in_bytes")
        if (type(identifier) is not int or type(size) is not int
                or not 0 < size <= local.MAX_ARCHIVE):
            raise ValueError("unit-provider-artifact-budget")
        target = Path(directory) / f"artifact-{identifier}.zip"
        log_path = Path(directory) / f"artifact-{identifier}.log"
        with target.open("xb") as archive, log_path.open("xb") as log:
            target.chmod(0o600)
            route = f'repos/{authority.identity["ci_repo"]}/actions/artifacts/{identifier}/zip'
            subprocess.run(["gh", "api", "--method", "GET", route], stdout=archive,
                           stderr=log, timeout=120, check=True)
        if target.stat().st_size != size:
            raise ValueError("unit-provider-artifact-budget")
        output[identifier] = target
    return output
