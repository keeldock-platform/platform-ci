"""Static compatibility of the prepared callers and their exact nested transport pins."""

import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIELDS = frozenset(("concern", "source_sha", "base_sha", "mode", "purpose", "platforms",
                    "selector", "request_id", "kit_api", "request_digest"))


class TemplateTests(unittest.TestCase):
    def test_dispatch_title_preserves_transport_request_binding(self):
        text = (ROOT / "templates" / "source-ci.yml").read_text()
        title = next(line.removeprefix("run-name: ") for line in text.splitlines()
                     if line.startswith("run-name: "))
        fields = ("concern", "purpose", "request_id", "request_digest")
        self.assertEqual(title, "kd/" + "/".join("${{ inputs." + key + " }}" for key in fields))
        values = ("sample", "admission", "11111111-1111-4111-8111-111111111111", "a" * 64)
        for key, value in zip(fields, values):
            title = title.replace("${{ inputs." + key + " }}", value)
        self.assertEqual(title, "kd/" + "/".join(values))

    def test_policy_template_uses_the_deployed_bootstrap_supported_path(self):
        path = ROOT / "templates" / "pr-lint.yml"
        self.assertTrue(path.is_file())
        self.assertFalse(path.with_name("public-policy.yml").exists())
        text = path.read_text()
        self.assertIn("/.github/workflows/ci-policy.yml@", text)
        self.assertNotIn("kit/bootstrap@", text)

    def test_source_caller_keeps_the_dispatch_api(self):
        text = (ROOT / "templates" / "source-ci.yml").read_text()
        section = text.split("    inputs:\n", 1)[1].split("permissions:", 1)[0]
        fields = set(re.findall(r"^      ([a-z_]+):$", section, re.M))
        self.assertEqual(fields, FIELDS)
        for field in FIELDS:
            self.assertIn(f"      {field}: ${{{{ inputs.{field} }}}}", text)
        self.assertIn("  cancel-in-progress: false", text)
        self.assertIn("${{ github.run_id }}", text)

    def test_every_remote_use_and_kit_argument_is_pinned(self):
        compatibility = json.loads((ROOT / "compatibility.json").read_text())
        sha = compatibility["transport_sha"]
        for path in (ROOT / "templates").glob("*.yml"):
            text = path.read_text()
            pins = re.findall(r"^\s+uses: ([^\s]+)$", text, re.M)
            self.assertTrue(pins)
            self.assertTrue(all(pin.endswith("@" + sha) for pin in pins))
            self.assertIn(f"      kit_sha: {sha}\n", text)
            self.assertNotIn("  push:", text)
            self.assertNotIn("secrets: inherit", text)
            self.assertNotIn("actions/checkout", text)

    def test_each_secret_is_forwarded_by_name_one_hop(self):
        expected = {"SOURCE_MAP"} | {f"SOURCE_READ_{i:02d}" for i in range(1, 33)}
        for name in ("source-ci.yml", "validate.yml"):
            text = (ROOT / "templates" / name).read_text()
            passed = re.findall(r"^      (SOURCE_\w+): \$\{\{ secrets\.(SOURCE_\w+) }}$",
                                text, re.M)
            self.assertEqual({key for key, _ in passed}, expected)
            self.assertTrue(all(key == value for key, value in passed))

    def test_shared_owner_bindings_and_unqualified_generations_are_explicit(self):
        compatibility = json.loads((ROOT / "compatibility.json").read_text())
        result = json.loads((ROOT.parent / "unit_results" / "protocol-owner.json").read_text())
        owners = json.loads((ROOT.parent / "units" / "owners.json").read_text())
        self.assertEqual(compatibility["unit_result_sha"], result["kit_sha"])
        self.assertEqual(compatibility["transport_repository"], owners["kit_repository"])
        self.assertEqual(owners["descriptor_versions"], [compatibility["descriptor_version"]])
        self.assertEqual(owners["result_versions"], [compatibility["result_version"]])
        self.assertIs(compatibility["qualified_cutover"], False)
        self.assertNotEqual(compatibility["transport_sha"], compatibility["unit_result_sha"])


if __name__ == "__main__":
    unittest.main()
