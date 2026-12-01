"""Diagnostic Linux commands retain the existing no-network worker and process ownership."""

import json
from pathlib import Path
import sys
import time

from . import binding
import production_profile


def finish_full(result, selected_gates, failure, refusal_line):
    if result["failed"] or result["gate_count"] != len(selected_gates):
        sys.stdout.write(refusal_line(result["gate_count"], result["failed"], *failure))
        return 1
    sys.stdout.write("linux-project-gates=passed gates=" + str(len(selected_gates))
                     + " failed=0 offline=true\n")
    return 0


def project_environment(worker, cargo_home, rust_root, node_bin):
    return {
        "PATH": str(Path(node_bin)) + ":" + str(Path(rust_root) / "bin") + ":/usr/bin:/bin",
        "LANG": "C", "LC_ALL": "C", "HOME": str(worker / ".home"),
        "TMPDIR": str(worker / ".tmp"), "CARGO_HOME": str(cargo_home),
        "RUSTUP_HOME": str(Path(rust_root) / "rustup"),
        "CARGO_TARGET_DIR": str(worker / "target"), "CARGO_NET_OFFLINE": "true",
        "CARGO_INCREMENTAL": "0", "NPM_CONFIG_OFFLINE": "true",
        "NPM_CONFIG_CACHE": str(worker / ".npm-cache"),
        "NPM_CONFIG_USERCONFIG": str(worker / ".home" / "npm-user.conf"),
        "NPM_CONFIG_GLOBALCONFIG": str(worker / ".home" / "npm-global.conf"),
        "NPM_CONFIG_UPDATE_NOTIFIER": "false", "npm_config_offline": "true",
        "npm_config_cache": str(worker / ".npm-cache"),
        "npm_config_userconfig": str(worker / ".home" / "npm-user.conf"),
        "npm_config_globalconfig": str(worker / ".home" / "npm-global.conf"),
        "npm_config_update_notifier": "false", "PYTHONDONTWRITEBYTECODE": "1", "CI": "true",
    }


def run(environment, controls):
    try:
        chosen = binding.read(environment, ("linux",))
        if chosen["scope"] == "full":
            return None
        return execute(environment, controls, chosen)
    except Exception:
        raise controls["SourceBuildRefusal"]("gate") from None


def validate(environment):
    binding.read(environment, ("linux",))


def title(value, environment):
    chosen = binding.read(environment, ("linux",))
    return ("DIAGNOSTIC " if chosen["scope"] == "diagnostic" else "") + value


def execute(env, controls, chosen):
    bound = binding.record(env, chosen)
    worker, cargo_home = Path(env["WORKER_PATH"]), Path(env["CARGO_HOME"])
    rust_root, node_bin = env["RUST_ROOT"], env["NODE_BIN"]
    if cargo_home != worker / ".kd-cargo-home":
        raise ValueError("diagnostic-worker")
    controls["_validate_cargo_lock_sources"](worker)
    records = Path(env["RUNNER_TEMP"]) / "kd-records"
    records.mkdir(mode=0o700, parents=True, exist_ok=True)
    if chosen["target_ids"]:
        commands = binding.commands(worker, chosen, str(Path(rust_root) / "bin/cargo"))
    else:
        browser_root = env.get(controls["BROWSER_ROOT_ENV"], "")
        if browser_root and not controls["_browser_installed"](browser_root):
            raise ValueError("diagnostic-browser")
        browser = controls["_ui_kit_workspace_present"](worker)
        if browser and not browser_root:
            raise ValueError("diagnostic-browser")
        commands = controls["_gate_commands"](worker, rust_root, node_bin, browser)
    results = run_commands(env, controls, commands, bool(chosen["target_ids"]))
    record = dict(bound, selected_gates=list(results), completed_gates=[
        name for name, value in results.items() if value == "passed"], gates=results)
    (records / "gates.json").write_text(json.dumps(record, sort_keys=True) + "\n")
    print("DIAGNOSTIC linux-project-gates admission=never", flush=True)
    return 0 if results and all(value == "passed" for value in results.values()) else 1


def run_commands(env, controls, commands, selected_tests):
    worker, records = Path(env["WORKER_PATH"]), Path(env["RUNNER_TEMP"]) / "kd-records"
    project_env = project_environment(worker, Path(env["CARGO_HOME"]),
                                      env["RUST_ROOT"], env["NODE_BIN"])
    # Use the existing fixed filenames rather than another npm configuration policy.
    for upper, lower, setting in (("NPM_CONFIG_USERCONFIG", "npm_config_userconfig",
                                   "NPM_USER_CONFIG_NAME"),
                                  ("NPM_CONFIG_GLOBALCONFIG", "npm_config_globalconfig",
                                   "NPM_GLOBAL_CONFIG_NAME")):
        project_env[upper] = project_env[lower] = str(worker / ".home" / controls[setting])
    results = {}
    deadline = (time.monotonic() + controls["PROJECT_GATE_BUDGET_SECONDS"]
                - controls["_job_elapsed_seconds"]())
    for index, (name, argv) in enumerate(commands):
        if time.monotonic() >= deadline:
            results[name] = "not-run"
            continue
        command_env = dict(project_env)
        browser_gate = not selected_tests and name in controls["BROWSER_GATE_NAMES"]
        if browser_gate:
            command_env["PLAYWRIGHT_BROWSERS_PATH"] = env.get(controls["BROWSER_ROOT_ENV"], "")
            command_env["PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD"] = "1"
        controls["_project_gate_directories"](worker)
        launch = ("/usr/bin/python3", "-B", "-c", controls["linux_probes"].LAUNCHER_SOURCE, *argv)
        result = controls["linux_session"].run_host(
            env["RUNNER_TEMP"], controls["os"].urandom(12).hex(), launch, command_env, {},
            limits=controls["PROJECT_GATE_LIMITS"],
            timeout=min(controls["PROJECT_GATE_TIMEOUT_SECONDS"], int(deadline - time.monotonic())),
            cwd=str(worker), **({"loopback": True} if browser_gate else {}))
        (records / ("gate-" + str(index) + ".stdout")).write_bytes(result.stdout)
        (records / ("gate-" + str(index) + ".stderr")).write_bytes(result.stderr)
        results[name] = "passed" if result.exit_code == 0 and not result.timed_out else "failed"
        if selected_tests and results[name] == "passed":
            try:
                production_profile.rust_nonzero(result.stdout)
            except Exception:
                results[name] = "failed"
        print("DIAGNOSTIC test-" + str(index + 1) + " " + results[name], flush=True)
    return results
