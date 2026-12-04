"""Real temporary age encryption/decryption plus mocked provider identity, never real keys."""

import copy
import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from kit.ci.unit_results import local, matrix
from kit.ci.unit_results.manifest import canonical
from kit.ci.unit_results.tests.factory import manifest, needs, results


class LocalAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.age = shutil.which("age")
        keygen = shutil.which("age-keygen")
        self.assertTrue(self.age and keygen, "existing age and age-keygen are required")
        self.key = self.root / "test-key"
        subprocess.run([keygen, "-o", str(self.key)], check=True, capture_output=True, timeout=5)
        self.key.chmod(0o600)
        self.recipient = subprocess.check_output([keygen, "-y", str(self.key)], timeout=5).strip()
        self.expected = manifest(2)
        self.identity = self.expected.data()["identity"]
        self.authority = local.Authority(self.identity, 123, needs(self.expected))
        self.run = dict(id=int(self.identity["run_id"]), run_attempt=self.identity["attempt"],
                        workflow_id=int(self.identity["workflow_id"]), event="workflow_dispatch",
                        head_sha=self.identity["control_sha"],
                        path=".github/workflows/source-ci.yml",
                        head_branch="main", status="completed", conclusion="success",
                        repository=dict(id=123, full_name=self.identity["ci_repo"], fork=False))
        self.metadata = []
        self.artifacts = {}
        self.package(results(self.expected))

    def package(self, records):
        self.metadata, self.artifacts = [], {}
        rows = matrix.matrix(self.expected)["include"]
        for index, (row, record) in enumerate(zip(rows, records), 1):
            raw = canonical(dict(row=row, results=[record]))
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive, mode="w", format=tarfile.USTAR_FORMAT) as output:
                info = tarfile.TarInfo("unit-results.json")
                info.size = len(raw)
                output.addfile(info, io.BytesIO(raw))
            ciphertext = subprocess.check_output([self.age, "--encrypt", "--recipient",
                                                  self.recipient.decode()],
                                                 input=archive.getvalue(), timeout=5)
            artifact = self.root / f"artifact-{index}.zip"
            with zipfile.ZipFile(artifact, "w") as output:
                output.writestr("diagnostics.age", ciphertext)
            digest = "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
            self.artifacts[index] = artifact
            name = f'unit-{row["slot"]}-{self.identity["attempt"]}'
            self.metadata.append(dict(id=index, name=name,
                                      expired=False, digest=digest, workflow_run=dict(
                                          id=int(self.identity["run_id"]),
                                          head_sha=self.identity["control_sha"],
                                          head_repository_id=123)))

    def api(self, path):
        if "/artifacts?" in path:
            return dict(total_count=len(self.metadata), artifacts=self.metadata)
        return self.run

    def load(self, rebuild=None):
        with patch.object(local, "_api", side_effect=self.api):
            return local.load(self.artifacts, self.authority, rebuild or (lambda _: self.expected),
                              self.key, self.age)

    def test_real_age_results_rebuilt_at_independent_identity_admit(self):
        seen = []
        def rebuild(identity):
            seen.append(identity)
            return self.expected
        self.assertIsNone(self.load(rebuild))
        self.assertEqual(seen, [self.identity])

    def test_wrong_provider_run_attempt_sha_or_fork_refuses_before_decryption(self):
        baseline = copy.deepcopy(self.run)
        for key, value in (("run_attempt", 2), ("head_sha", "b" * 40), ("event", "push"),
                           ("conclusion", "cancelled"), ("head_branch", "untrusted")):
            self.run = dict(baseline, **{key: value})
            with self.assertRaises(ValueError):
                self.load(lambda _: self.fail("rebuild after wrong provider binding"))
        self.run = copy.deepcopy(baseline)
        self.run["repository"]["fork"] = True
        with self.assertRaises(ValueError):
            self.load()

    def test_duplicate_stale_or_missing_private_work_refuses_despite_provider_green(self):
        baseline = results(self.expected)
        for records in ([baseline[0], baseline[0]],
                        [dict(baseline[0], identity=dict(self.identity, attempt=2)), baseline[1]]):
            self.package(records)
            with self.assertRaises(ValueError):
                self.load()
        self.package(baseline)
        self.metadata.pop()
        with self.assertRaises(ValueError):
            self.load()

    def test_artifact_digest_substitution_and_ciphertext_integrity_refuse(self):
        artifact = self.artifacts[1]
        with zipfile.ZipFile(artifact) as source:
            ciphertext = bytearray(source.read("diagnostics.age"))
        ciphertext[-1] ^= 1
        with zipfile.ZipFile(artifact, "w") as output:
            output.writestr("diagnostics.age", ciphertext)
        with self.assertRaises(ValueError):
            self.load()
        self.metadata[0]["digest"] = "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            self.load()


if __name__ == "__main__":
    unittest.main()
