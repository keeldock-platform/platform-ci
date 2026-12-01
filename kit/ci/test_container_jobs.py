"""Literal distro jobs retain the trusted steps, immutable images and selection boundary."""

import json
from pathlib import Path
import re
import tempfile
import unittest

from diagnostic import selection
from machines import catalog

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/core-three-platform.yml"


def job_blocks():
    text = WORKFLOW.read_text()
    return text, dict(re.findall(r"^  ([a-z-]+):\n(.*?)(?=^  [a-z-]+:|\Z)",
                                 text.split("\njobs:\n", 1)[1], re.MULTILINE | re.DOTALL))


class LiteralContainerTests(unittest.TestCase):
    def test_each_literal_job_uses_the_verified_digest_and_exact_trusted_steps(self):
        text, jobs = job_blocks()
        pins = json.loads((ROOT / "kit/ci/machines/container-pins.json").read_text())
        self.assertEqual(set(pins), set(catalog.CONTAINERS))
        self.assertNotIn("container: ${{", text)
        for machine, image in catalog.CONTAINERS.items():
            record = pins[machine]
            self.assertEqual(record["image"], image)
            self.assertEqual(record["resolved_date"], "2026-12-01")
            self.assertRegex(image, r"^[a-z/]+@sha256:[a-f0-9]{64}$")
            for prefix, owner, anchor in (("core", "source-selection", "core_steps"),
                                           ("synthetic", "opt-in-selection", "synthetic_steps")):
                block = jobs[prefix + "-" + machine]
                self.assertIn("    container:\n      image: " + image + "\n", block)
                self.assertIn("      options: --init\n", block)
                self.assertIn("        HOME: /root\n", block)
                self.assertIn("    runs-on: ubuntu-24.04\n", block)
                self.assertIn("    permissions: {}\n", block)
                self.assertIn("      VALIDATION_MACHINE: " + machine + "\n", block)
                self.assertIn("needs." + owner + ".outputs." + machine + " == 'true'", block)
                self.assertIn("    steps: *" + anchor + "\n", block)
                if prefix == "core":
                    self.assertIn("    environment: source-read-core\n", block)
                    for guard in ("inputs.mode == 'source'", "github.ref == 'refs/heads/main'",
                                  "github.ref_type == 'branch'"):
                        self.assertIn(guard, block)
        for job, anchor in (("core", "core_steps"), ("opt-in-qualify", "synthetic_steps")):
            self.assertNotIn("    container:", jobs[job])
            self.assertIn("    steps: &" + anchor, jobs[job])
            self.assertIn("outputs.native == 'true'", jobs[job])
            self.assertNotIn("matrix.container", jobs[job])
            steps = jobs[job].split("    steps: &" + anchor, 1)[1]
            self.assertNotIn("matrix.machine", steps)

    def test_distributions_leave_the_native_matrix_without_changing_other_identities(self):
        for value in ("all", "arch", "fedora,opensuse", "linux,arch", "ios,debian,windows"):
            chosen = selection.parse(value)
            matrix = catalog.native_matrix(chosen["platforms"])
            self.assertNotIn("arch", {row["machine"] for row in matrix.get("include", [])})
            expected = [item for item in chosen["platforms"] if item not in catalog.CONTAINERS]
            self.assertEqual(catalog.has_native(chosen["platforms"]), bool(expected))
            if expected:
                original = selection.matrix(chosen)
                if "include" in original:
                    self.assertEqual(matrix["include"], [row for row in original["include"]
                        if row["machine"] not in catalog.CONTAINERS])
                else:
                    self.assertEqual(matrix, original)
            else:
                self.assertEqual(matrix, {"runner": ["ubuntu-24.04"]})

    def test_published_routes_are_source_free_fixed_flags_for_every_distribution(self):
        for platforms in ("all", "arch", "linux,arch", "fedora,debian,opensuse,android"):
            for targets in ("", "t01"):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    environment = dict(VALIDATION_MODE="source", VALIDATION_PLATFORMS=platforms,
                        VALIDATION_TESTS=targets, GITHUB_OUTPUT=str(root / "output"),
                        GITHUB_STEP_SUMMARY=str(root / "summary"))
                    selection.publish(environment)
                    output = dict(line.split("=", 1) for line in (root / "output").read_text().splitlines())
                    chosen = selection.parse(platforms, targets)
                    self.assertEqual(json.loads(output["matrix"]),
                                     catalog.native_matrix(chosen["platforms"]))
                    self.assertEqual(output["native"],
                                     "true" if catalog.has_native(chosen["platforms"]) else "false")
                    for machine in catalog.CONTAINERS:
                        self.assertEqual(output[machine],
                                         "true" if machine in chosen["platforms"] else "false")


if __name__ == "__main__":
    unittest.main()
