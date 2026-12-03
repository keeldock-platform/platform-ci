"""Manual fixture workflow cannot accidentally acquire source or bypass shared failure."""

from pathlib import Path
import re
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
        self.assertIn("needs: shared\n", text)
        self.assertIn("needs.shared.result == 'success'", text)
        self.assertIn("fail-fast: true", text)
        self.assertIn("max-parallel: 3", text)
        self.assertIn("cancel-in-progress: true", text)
        self.assertIn("needs: [shared, native]", text)
        self.assertIn("if: ${{ always() }}", text)
        self.assertIn('"$SHARED_RESULT" == success && "$NATIVE_RESULT" == success', text)
        self.assertEqual(len(re.findall(r"^      matrix:", text, re.MULTILINE)), 1)


if __name__ == "__main__":
    unittest.main()
