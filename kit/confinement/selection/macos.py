"""Selected Cargo tests retain the reviewed Mac worker, census and cleanup owner."""

import os

from . import binding
import production_profile


def validate(environment, refusal):
    try:
        return binding.read(environment, ("macos",))
    except Exception:
        raise refusal("invalid_input", "arguments") from None


def run(context):
    controls = context["controls"]
    chosen = validate(os.environ, controls["Refusal"])
    if chosen["scope"] == "full":
        return None
    if context["capture_failure"]:
        raise controls["Refusal"]("invalid_input", "arguments")
    try:
        return execute(context, chosen)
    except Exception as error:
        if getattr(error, "reason", None) == "cleanup_incomplete":
            raise controls["Refusal"]("cleanup_incomplete", "cleanup") from None
        raise controls["Refusal"]("gate_failed", "source_gates") from None


def execute(context, chosen):
    source, tools, controls = context["source"], context["tools"], context["controls"]
    bound = binding.record(os.environ, chosen)
    commands = (binding.commands(source, chosen, tools["cargo"]) if chosen["target_ids"] else
                controls["_source_commands"](source, tools, include_parser=False,
                                              include_runtime=context["include_runtime"]))
    controls["_prepare_cargo_registry"](source, context["environment"], context["uid"],
                                        context["capability"], tools, context["deadline"])
    outcomes = []
    reviewed = controls["_load_control_sibling"]("macos_reviewed_build")
    for name, argv in commands:
        if chosen["target_ids"]:
            argv = list(argv)
            manifest = argv.index("--manifest-path") + 1
            argv[manifest] = str(source / argv[manifest])
            argv = tuple(argv)
        result = context["rust"]._run_worker_command(
            argv, context["uid"], context["environment"], context["host_toolchain"]["python"],
            context["capability"], stage="workspace_tests", deadline=context["deadline"],
            timeout=controls["MAX_TEST_COMMAND_SECONDS"], allow_nonzero_capture=True)
        reviewed._worker_census(context["uid"], context["host_toolchain"]["python"], "workspace_tests")
        passed = result.returncode == 0
        if passed and chosen["target_ids"]:
            try:
                production_profile.rust_nonzero(result.stdout)
            except Exception:
                passed = False
        outcomes.append("passed" if passed else "failed")
    return dict(bound, outcomes=outcomes)


def check_full_commands(commands, options, controls):
    selected = tuple(name for name, unused in commands)
    expected = controls["GATE_NAMES"]
    if options["include_parser"]:
        expected += controls["PARSER_GATE_NAMES"]
    if options["include_runtime"]:
        expected += controls["RUNTIME_GATE_NAMES"]
    if not options["capture_failure"] and selected != expected:
        raise controls["Refusal"]("gate_failed", "receipt")
    return selected
