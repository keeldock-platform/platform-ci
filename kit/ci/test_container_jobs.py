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
    def test_both_apt_bootstraps_have_bounded_file_retry_policy(self):
        unused, jobs = job_blocks()
        for job in ("core", "synthetic-qualify"):
            block = jobs[job].split("else\n", 1)[1].split("fi\n", 1)[0]
            for setting in ('Acquire::Retries "5";', 'Acquire::http::Timeout "20";',
                            'Acquire::https::Timeout "20";'):
                self.assertIn(setting, block)
            self.assertLess(block.index("80-ci-downloads"), block.index("apt-get update"))

    def test_android_kvm_access_survives_provisioning_udev_restarts(self):
        unused_text, jobs = job_blocks()
        for job in ("core", "synthetic-qualify"):
            with self.subTest(job=job):
                block = jobs[job].split("- name: Enable hosted KVM", 1)[1].split("- name:", 1)[0]
                self.assertIn('KERNEL=="kvm", GROUP="kvm", MODE="0666"', block)
                self.assertIn('OPTIONS+="static_node=kvm"', block)
                self.assertIn("sudo -n tee /etc/udev/rules.d/99-ci-kvm.rules", block)
                commands = ("udevadm control --reload-rules", "udevadm trigger --name-match=kvm",
                            "udevadm settle", "chmod a+rw /dev/kvm",
                            "test -r /dev/kvm && test -w /dev/kvm")
                positions = [block.index(command) for command in commands]
                self.assertEqual(positions, sorted(positions))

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
                                           ("synthetic", "synthetic-selection", "synthetic_steps")):
                block = jobs[prefix + "-" + machine]
                self.assertIn("    container:\n      image: " + image + "\n", block)
                self.assertIn("      options: --init\n", block)
                self.assertIn("        HOME: /root\n", block)
                self.assertIn("    runs-on: ubuntu-24.04\n", block)
                self.assertIn("    permissions: {}\n", block)
                self.assertIn("      VALIDATION_MACHINE: " + machine + "\n", block)
                self.assertIn("      KD_RUN_AS: sudo -n -E -H -u ci --\n", block)
                self.assertIn("    timeout-minutes: " + str(
                    catalog.TIMEOUTS[machine][prefix == "synthetic"]) + "\n", block)
                if prefix == "core":  # label follows scope: DIAGNOSTIC only for partial runs
                    self.assertIn("    name: ${{ needs.source-selection.outputs.label }} ("
                                  + machine + ")\n", block)
                self.assertIn("needs." + owner + ".outputs." + machine + " == 'true'", block)
                self.assertIn("    steps: *" + anchor + "\n", block)
                if prefix == "core":
                    self.assertIn("    environment: source-read-core\n", block)
                    for guard in ("inputs.mode == 'source'", "github.ref == 'refs/heads/main'",
                                  "github.ref_type == 'branch'"):
                        self.assertIn(guard, block)
        for job, anchor in (("core", "core_steps"), ("synthetic-qualify", "synthetic_steps")):
            self.assertNotIn("    container:", jobs[job])
            self.assertIn("    steps: &" + anchor, jobs[job])
            self.assertIn("outputs.native == 'true'", jobs[job])
            self.assertNotIn("matrix.container", jobs[job])
            steps = jobs[job].split("    steps: &" + anchor, 1)[1]
            self.assertNotIn("matrix.machine", steps)
        steps = text.split("    steps: &core_steps", 1)[1].split("  core-macos:", 1)[0]
        self.assertEqual(text.count("useradd --create-home --uid 1001"), 2)
        self.assertEqual(text.count('run: $KD_RUN_AS env "PATH=$PATH" python -B '
                                    'kit/ci/three_platform.py'), 2)
        self.assertNotIn("KD_RUN_AS", text.split("  core:\n", 1)[1].split("    steps:", 1)[0])
        self.assertNotIn("--user", text)  # root bootstrap, then unprivileged execution
        self.assertIn("python -B kit/ci/three_platform.py --provision-linux", steps)
        for job, anchor in (("core-macos", "core_steps"), ("synthetic-macos", "synthetic_steps")):
            self.assertIn("    steps: *" + anchor + "\n", jobs[job])
            self.assertIn("      max-parallel: 3\n", jobs[job])
            self.assertIn("outputs.macos == 'true'", jobs[job])
            self.assertNotIn("    container:", jobs[job])
        for job in ("core", "core-macos"):
            self.assertIn("timeout-minutes: ${{ matrix.source_timeout }}", jobs[job])
        for job in ("synthetic-qualify", "synthetic-macos"):
            self.assertIn("timeout-minutes: ${{ matrix.synthetic_timeout }}", jobs[job])

    def test_macos_wave_covers_three_independent_standard_runners(self):
        text, jobs = job_blocks()
        rows = catalog.macos_matrix(selection.parse()["platforms"])["include"]
        self.assertEqual([(row["machine"], row["runner"]) for row in rows],
                         [("macos", "macos-15"), ("macos-intel", "macos-15-intel"),
                          ("ios", "macos-15")])
        for job in ("core-macos", "synthetic-macos"):
            self.assertIn("      max-parallel: " + str(len(rows)) + "\n", jobs[job])
            self.assertIn("    runs-on: ${{ matrix.runner }}\n", jobs[job])
        for prefix in ("core", "synthetic"):
            self.assertIn("name: " + prefix + "-${{ env.VALIDATION_MACHINE || runner.os }}-",
                          text)
        self.assertNotIn("actions/cache", text)

    def test_native_macos_and_container_machines_partition_every_selection(self):
        for value in ("all", "arch", "fedora,opensuse", "linux,arch", "ios,debian,windows",
                      "linux,windows,macos", "macos"):
            chosen = selection.parse(value)
            native = catalog.native_matrix(chosen["platforms"])["include"]
            mac = catalog.macos_matrix(chosen["platforms"])["include"]
            expected = catalog.rows(chosen["platforms"])
            ids = lambda rows: [row.get("machine") or row["runner"] for row in rows]
            if catalog.has_native(chosen["platforms"]):
                self.assertEqual(ids(native), ids([
                    row for row in expected if not catalog.is_macos(row)
                    and row.get("machine") not in catalog.CONTAINERS]))
            if catalog.has_macos(chosen["platforms"]):
                self.assertEqual(ids(mac), ids([row for row in expected if catalog.is_macos(row)]))
            names = ids(native if catalog.has_native(chosen["platforms"]) else []) + ids(
                mac if catalog.has_macos(chosen["platforms"]) else []) + [
                item for item in chosen["platforms"] if item in catalog.CONTAINERS]
            self.assertEqual(sorted(names), sorted(catalog.job_identities(chosen["platforms"])))
            self.assertFalse({"fedora", "arch", "debian", "opensuse"} & set(
                ids(native) + ids(mac)))
            for row in native + mac:
                self.assertFalse(catalog.is_macos(row) and row in native)
            if not catalog.has_native(chosen["platforms"]):
                self.assertEqual(native, [dict(runner="ubuntu-24.04", source_timeout=1,
                                               synthetic_timeout=1)])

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
                    self.assertEqual(json.loads(output["macos_matrix"]),
                                     catalog.macos_matrix(chosen["platforms"]))
                    self.assertEqual(output["macos"],
                                     "true" if catalog.has_macos(chosen["platforms"]) else "false")
                    self.assertEqual(output["full"],
                                     "true" if chosen["scope"] == "full" else "false")
                    self.assertEqual(output["native"],
                                     "true" if catalog.has_native(chosen["platforms"]) else "false")
                    for machine in catalog.CONTAINERS:
                        self.assertEqual(output[machine],
                                         "true" if machine in chosen["platforms"] else "false")


if __name__ == "__main__":
    unittest.main()
