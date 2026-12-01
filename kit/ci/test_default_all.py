"""The default run covers all twelve machines with the same stages; only all twelve admit."""

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from diagnostic import admission, audit, selection
from machines import catalog, execution, pipeline, provision
import test_diagnostic as diagnostic_tests
import three_platform as wrapper

CARGO = [["fmt", "--all", "--check"],
         ["check", "--workspace", "--all-targets", "--locked"],
         ["clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"],
         ["test", "--workspace", "--locked", "--no-fail-fast"]]
DESKTOP = [machine for machine in catalog.EXTRA if machine not in ("ios", "android")]


def run_machine(machine, source=True):
    helper = diagnostic_tests.SourceExecutionTests()
    with tempfile.TemporaryDirectory() as temporary, patch.object(provision, "prepare"), \
            patch.object(execution, "desktop_smoke"), \
            patch.object(pipeline, "os", SimpleNamespace(
                name="nt" if machine.startswith("windows") else "posix")):
        status, calls, binding = helper.execute_source(
            Path(temporary), "", "all", dict(environment={"VALIDATION_MACHINE": machine}))
    return status, calls, binding


class DefaultPipelineTests(unittest.TestCase):
    def test_every_desktop_machine_runs_the_default_stage_set_and_is_full_scope(self):
        for machine in DESKTOP:
            with self.subTest(machine=machine):
                status, calls, binding = run_machine(machine)
                self.assertEqual(status, 0)
                self.assertEqual(binding["scope"], "full")
                self.assertEqual(binding["machine"], machine)
                self.assertEqual(binding["platforms"], list(catalog.FULL))
                cargo = [argv[2:] for argv, cwd in calls
                         if argv[:2] == ["cargo", "+1.99.1"] and argv[2] != "--version"]
                self.assertEqual(cargo, CARGO * 2)
                self.assertEqual(sum(argv[0] == "npm" for argv, cwd in calls), 2)
                required = execution.required(binding_selection(binding), machine, True)
                self.assertEqual(required - set(binding["stages"]), set())
                self.assertEqual(set(binding["stages"].values()), {"PASS"})
                for stage in ("node-install", "runtime-node-install", "node-profile", "reports",
                              "desktop-smoke", "kit-typecheck", "host-test", "shell-test"):
                    self.assertIn(stage, binding["stages"])
                self.assertEqual("windows-profile" in binding["stages"],
                                 machine == "windows-arm")

    def test_original_three_machines_keep_the_default_pipeline_in_the_full_run(self):
        for machine in catalog.DEFAULTS:
            helper = diagnostic_tests.SourceExecutionTests()
            with tempfile.TemporaryDirectory() as temporary, \
                    patch.object(wrapper.platform, "system", return_value="Darwin"):
                status, calls, binding = helper.execute_source(
                    Path(temporary), "", "all", dict(environment={"VALIDATION_MACHINE": machine}))
            self.assertEqual((status, binding["scope"], binding["machine"]), (0, "full", machine))
            self.assertIn("node-profile", binding["stages"])
            self.assertNotIn("desktop-smoke", binding["stages"])

    def test_missing_mobile_script_fails_every_mobile_machine_without_skipping(self):
        for machine in ("ios", "android"):
            with self.subTest(machine=machine):
                status, calls, binding = run_machine(machine)
                self.assertEqual(status, 1)
                stage = "mobile-" + machine + "-ci-script-required"
                self.assertEqual(binding["stages"][stage], "FAIL")
                self.assertNotIn("mobile-" + machine + "-build-launch-smoke", binding["stages"])
                self.assertFalse(any(argv[0] == "bash" for argv, cwd in calls))
                self.assertEqual(binding["scope"], "full")

    def test_synthetic_stage_set_matches_the_default_synthetic_stages(self):
        base = {"helpers", "trusted-wrapper", "acquisition", "toolchains"}
        self.assertEqual(base | pipeline.stages(False, "linux-arm"), set(wrapper.STAGES))
        source = pipeline.stages(True, "windows-arm")
        self.assertTrue({"windows-profile", "node-profile", "reports",
                         "runtime-node-install"} <= source)
        self.assertNotIn("windows-profile", pipeline.stages(True, "linux-arm"))

    def test_unknown_or_unselected_machine_refuses(self):
        for machine in ("Linux", "ubuntu-24.04", "t01", "fedora;id"):
            with self.assertRaises(ValueError):
                catalog.selected(selection.parse("linux"), {"VALIDATION_MACHINE": machine})


def binding_selection(binding):
    return {key: binding[key] for key in ("scope", "platforms", "target_ids", "targets")}


def needs(**results):
    outputs = {flag: "true" for flag in admission.FLAGS}
    outputs.update(full="true", targeted="false", label="core")
    value = {"source-selection": {"result": "success", "outputs": outputs}}
    value.update({group: {"result": "success", "outputs": {}} for group in admission.GROUPS})
    for group, result in results.items():
        value[group.replace("_", "-")]["result"] = result
    return value


class AdmissionTests(unittest.TestCase):
    def test_roll_up_requires_full_scope_and_every_machine_group(self):
        admission.verify(needs())
        for group in admission.GROUPS:
            for result in ("failure", "cancelled", "skipped"):
                with self.assertRaises(ValueError):
                    admission.verify(needs(**{group.replace("-", "_"): result}))
        for key, value in (("full", "false"), ("targeted", "true"), ("label", "DIAGNOSTIC core"),
                           ("native", "false"), ("macos", "false"), ("fedora", "")):
            bad = needs()
            bad["source-selection"]["outputs"][key] = value
            with self.assertRaises(ValueError):
                admission.verify(bad)
        missing = needs()
        del missing["core-macos"]
        extra = dict(needs(), surprise={"result": "success"})
        for bad in (missing, extra, {}, [], dict(needs(), **{"source-selection": {}})):
            with self.assertRaises(ValueError):
                admission.verify(bad)

    def test_entry_point_prints_only_a_fixed_verdict(self):
        with patch("builtins.print") as printed:
            admission.main({"NEEDS": json.dumps(needs())})
        printed.assert_called_once_with("ADMISSION PASS all machines", flush=True)
        with self.assertRaises(ValueError):
            admission.main({"NEEDS": json.dumps(needs(core="failure"))})

    def test_workflow_rolls_up_exactly_the_machine_groups(self):
        text = (wrapper.ROOT / ".github/workflows/core-three-platform.yml").read_text()
        block = text.split("\n  admission:\n", 1)[1]
        needed = block.split("needs: [", 1)[1].split("]", 1)[0].split(", ")
        self.assertEqual(needed, ["source-selection", *admission.GROUPS])
        self.assertIn("needs.source-selection.outputs.full == 'true'", block)
        self.assertIn("always()", block)
        self.assertNotIn("secrets.", block)
        self.assertNotIn("environment:", block)


def manifest(machine, **changes):
    chosen = selection.parse()
    stages = dict.fromkeys(audit.required_source_stages(machine), "PASS")
    binding = dict(chosen, mode="source", machine=machine, stages=stages, GITHUB_SHA="a" * 40,
                   GITHUB_RUN_ID="1", GITHUB_RUN_ATTEMPT="1", source_sha="b" * 40,
                   base_sha="c" * 40)
    binding.update(changes)
    return {"binding": binding}


class FullAdmissionAuditTests(unittest.TestCase):
    def test_exactly_one_passing_manifest_per_machine_admits(self):
        full = [manifest(machine) for machine in catalog.FULL]
        self.assertEqual(len(audit.require_full_admission(full)), 12)

    def test_missing_duplicate_failed_or_mixed_machine_manifests_refuse(self):
        full = [manifest(machine) for machine in catalog.FULL]
        failed = manifest("ios", stages=dict.fromkeys(audit.required_source_stages("ios"), "FAIL"))
        three = [manifest(machine) for machine in catalog.DEFAULTS]
        for bad in (full[:-1], full + [full[0]], full[:-1] + [failed], three, [],
                    full[:-1] + [manifest("android", GITHUB_RUN_ID="2")],
                    full[:-1] + [manifest("android", stages={})],
                    full[:-1] + [manifest("nonexistent")],
                    [manifest(machine, platforms=list(catalog.DEFAULTS))
                     for machine in catalog.FULL]):
            with self.assertRaises(ValueError):
                audit.require_full_admission(bad)

    def test_reviewer_reproducer_unrelated_stage_manifests_refuse(self):
        full = [manifest(machine, stages={"arbitrary-unrelated-stage": "PASS"})
                for machine in catalog.FULL]
        with self.assertRaisesRegex(ValueError, "diagnostic-stage"):
            audit.require_full_admission(full)

    def test_removing_any_required_stage_from_any_machine_refuses(self):
        for machine in catalog.FULL:
            required = audit.required_source_stages(machine)
            self.assertIn("acquisition", required)
            self.assertIn("source-close", required)
            for stage in sorted(required):
                with self.subTest(machine=machine, stage=stage):
                    stages = dict.fromkeys(required - {stage}, "PASS")
                    with self.assertRaisesRegex(ValueError, "diagnostic-stage"):
                        audit.require_machine_stages(manifest(machine, stages=stages)["binding"])
                    # The refusal also holds inside an otherwise complete twelve-machine set.
                    full = [manifest(item) for item in catalog.FULL if item != machine]
                    with self.assertRaises(ValueError):
                        audit.require_full_admission(full + [manifest(machine, stages=stages)])

    def test_failed_skipped_unknown_or_extra_stage_values_refuse(self):
        for machine in ("linux", "windows", "macos", "windows-arm", "fedora", "ios", "android"):
            required = audit.required_source_stages(machine)
            good = dict.fromkeys(required, "PASS")
            audit.require_machine_stages(manifest(machine, stages=good)["binding"])
            for stage in sorted(required):
                for value in ("FAIL", "SKIPPED", "", None, True):
                    with self.assertRaises(ValueError):
                        audit.require_machine_stages(
                            manifest(machine, stages=dict(good, **{stage: value}))["binding"])
            for bad in (dict(good, surprise="PASS"), [], None, "PASS"):
                with self.assertRaises(ValueError):
                    audit.require_machine_stages(manifest(machine, stages=bad)["binding"])

    def test_mobile_and_linux_stage_sets_are_machine_specific(self):
        mobile = audit.required_source_stages("ios")
        self.assertEqual(mobile, {"helpers", "trusted-wrapper", "acquisition", "toolchains",
                                  "source-close", "mobile-ios-ci-script-required",
                                  "mobile-ios-build-launch-smoke"})
        self.assertNotIn("mobile-ios-ci-script-required", audit.required_source_stages("android"))
        linux = audit.required_source_stages("linux")
        self.assertTrue({"browser-qualification", "linux-inputs", "cargo-fetch"} <= linux)
        self.assertFalse(linux & audit.required_source_stages("macos")
                         & {"browser-qualification"})
        self.assertTrue({"windows-lease", "windows-hold"} <= audit.required_source_stages("windows"))
        self.assertNotIn("browser-qualification", audit.required_source_stages("linux-arm"))
        # A manifest from another machine's workload cannot stand in.
        with self.assertRaises(ValueError):
            audit.require_machine_stages(manifest(
                "linux-arm", stages=dict.fromkeys(audit.required_source_stages("linux"),
                                                  "PASS"))["binding"])

    def test_required_sets_match_what_real_runs_record(self):
        for machine in DESKTOP + ["macos"]:
            status, calls, binding = run_machine(machine)
            required = audit.required_source_stages(machine)
            self.assertEqual(set(binding["stages"]) - required, set(), machine)
            self.assertEqual(required - set(binding["stages"]), set(), machine)


if __name__ == "__main__":
    unittest.main()
