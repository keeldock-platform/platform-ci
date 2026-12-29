"""Source-free workflow custody checks for every app caller."""
import re
from pathlib import Path
import unittest

class AcquisitionBoundary(unittest.TestCase):
    def test_every_build_job_has_no_source_credential_or_environment(self):
        root=Path(__file__).resolve().parents[2]
        for file in (root/".github/workflows").glob("app-*.yml"):
            self.assertNotIn("secrets.SOURCE_",file.read_text().split("jobs:",1)[0])
            for job in re.split(r"(?m)^  [a-zA-Z_][a-zA-Z0-9_-]*:\n",file.read_text())[1:]:
                if "kit/app/all" in job or "kit/app/run.py fetch" in job:
                    with self.subTest(workflow=file.name):
                        self.assertNotRegex(job,r"secrets\.SOURCE_")
                        self.assertNotRegex(job,r"(?m)^    environment:")
                        self.assertLess(job.index("transfer_guard.py") if "transfer_guard.py" in job else job.index("tools_transfer.py peer"),job.index("kit/app/run.py fetch"))

    def test_all_credential_steps_follow_credential_free_admission(self):
        root=Path(__file__).resolve().parents[2]
        for file in (root/".github/workflows").glob("app-*.yml"):
            self.assertNotIn("secrets.SOURCE_",file.read_text().split("jobs:",1)[0])
            for job in re.split(r"(?m)^  [a-zA-Z_][a-zA-Z0-9_-]*:\n",file.read_text())[1:]:
                if "secrets.SOURCE_" not in job:continue
                self.assertNotIn("secrets.SOURCE_",job.split("steps:",1)[0])
                steps=re.split(r"(?m)^      - ",job)[1:]
                guard=next(i for i,s in enumerate(steps) if "transfer_guard.py" in s)
                self.assertNotIn("secrets.",steps[guard])
                for i,step in enumerate(steps):
                    if "secrets.SOURCE_" in step:
                        with self.subTest(workflow=file.name):
                            self.assertGreater(i,guard)
                            self.assertNotIn("always()",step)
                            self.assertIn("tools_transfer.py producer",step)
