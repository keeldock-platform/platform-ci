"""Manual fixture workflow cannot accidentally acquire source or bypass shared failure."""

from pathlib import Path
import os
import re
import subprocess
import textwrap
import unittest

TEMPLATE = Path(__file__).resolve().parents[1] / "workflow.yml"


class WorkflowTests(unittest.TestCase):
    def test_only_manual_trigger_and_no_source_capability(self):
        text = TEMPLATE.read_text()
        trigger = text.split("on:\n", 1)[1].split("permissions:", 1)[0]
        self.assertEqual(trigger, "  workflow_dispatch:\n")
        for forbidden in ("secrets.", "environment:", "id-token:", "actions/cache",
                          "upload-artifact", "workflow_call:", "continue-on-error:"):
            self.assertNotIn(forbidden, text)
        self.assertNotIn("${{", "\n".join(line for line in text.splitlines()
                                         if line.strip().startswith("run:")))

    def test_shared_failure_blocks_matrix_and_final_is_always_explicit(self):
        text = TEMPLATE.read_text()
        self.assertIn("needs: [preflight, plan, shared]", text)
        self.assertIn("needs.shared.result == 'success'", text)
        self.assertIn("fail-fast: true", text)
        self.assertIn("max-parallel: 3", text)
        self.assertIn("cancel-in-progress: true", text)
        self.assertIn("needs: [preflight, plan, shared, portable, browser, native]", text)
        self.assertIn("if: ${{ always() }}", text)
        self.assertIn('"$SHARED_RESULT" == success', text)
        self.assertEqual(len(re.findall(r"^      matrix:", text, re.MULTILINE)), 3)
        self.assertIn('unit_execution.tests.composition "$GITHUB_OUTPUT"', text)
        for kind in ("native", "portable", "browser"):
            self.assertIn(f"fromJSON(needs.plan.outputs.{kind}_matrix)", text)
            self.assertIn(f"needs.plan.outputs.has_{kind} == 'true'", text)

    def test_final_shell_refuses_missing_and_selected_skips_but_accepts_absence(self):
        final = TEMPLATE.read_text().split("  final:\n", 1)[1]
        script = textwrap.dedent(final.split("        run: |\n", 1)[1])
        environment = dict(os.environ, PREFLIGHT_RESULT="success", PLAN_RESULT="success",
                           SHARED_RESULT="success", HAS_NATIVE="true", HAS_PORTABLE="true",
                           HAS_BROWSER="true", NATIVE_RESULT="success", PORTABLE_RESULT="success",
                           BROWSER_RESULT="success")
        self.assert_shell(script, environment, True)
        for name in ("PREFLIGHT_RESULT", "PLAN_RESULT", "SHARED_RESULT", "NATIVE_RESULT",
                     "PORTABLE_RESULT", "BROWSER_RESULT"):
            for state in ("failure", "cancelled", "skipped", ""):
                self.assert_shell(script, dict(environment, **{name: state}), False)
        for kind in ("NATIVE", "PORTABLE", "BROWSER"):
            absent = dict(environment, **{f"HAS_{kind}": "false", f"{kind}_RESULT": "skipped"})
            self.assert_shell(script, absent, True)
            self.assert_shell(script, dict(absent, **{f"{kind}_RESULT": "success"}), False)
            self.assert_shell(script, dict(absent, **{f"HAS_{kind}": ""}), False)

    def assert_shell(self, script, environment, expected):
        result = subprocess.run(["bash", "-c", script], env=environment, capture_output=True,
                                timeout=5)
        self.assertEqual(result.returncode == 0, expected)


if __name__ == "__main__":
    unittest.main()
