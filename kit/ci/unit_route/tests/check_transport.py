"""Explicit integration check against the compiled canonical owner and installed age CLI."""

import json
from pathlib import Path
import shutil
import sys
import tempfile
from unittest.mock import patch

from kit.ci.unit_execution.canonical import Control
from kit.ci.unit_execution.policy import Request
from kit.ci.unit_results import matrix, verify
from kit.ci.unit_results.tests import factory
from kit.ci.unit_route.bootstrap import owner
from kit.ci.unit_route.lifecycle import Lifecycle, Stages, now


def check(binary):
    age = shutil.which("age")
    if not age or not binary.is_file():
        raise ValueError("existing-owner-tools-required")
    with tempfile.TemporaryDirectory() as temporary:
        state = Path(temporary).resolve()
        project = state / "source"
        project.mkdir()
        capture = owner.Capture(state / "capture")
        control = Control(binary, capture, project)
        expected = factory.manifest()
        row = matrix.matrix(expected)["include"][0]
        request = Request(expected, expected.data()["identity"], expected.sha256,
                          row["slot"], row["platform"], row)
        stages = Stages()
        # Synthetic observations test the production formatter/transport contract only;
        # acquisition/Fence authority has separate owner/refusal tests, not doubles in CI.
        for name in ("preflight", "acquire", "plan", "setup", "cleanup"):
            with stages.observe(name):
                (state / (name + ".fixture")).write_text("synthetic-observation")
        session = Lifecycle(owner, capture, state, project, None, None, None)
        session.attach(stages, control, request)
        session.check_started, session.check_completed = now(), now()
        with patch.object(owner, "install_age", return_value=Path(age)):
            session.seal([dict(slot="s00000", state="passed", records=[])])
        payload = json.loads((capture.directory / "unit-results.json").read_bytes())
        verify.verify(expected, payload["results"], request.identity, expected.sha256)
        assert payload["row"] == row and session.sealed
        ciphertext = (state / "upload/diagnostics.age").read_bytes()
        assert ciphertext.startswith(b"age-encryption.org/v1\n")
        assert b"unit-results.json" not in ciphertext and b"sample-0" not in ciphertext
        assert not (state / "diagnostics.tar").exists()


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve())
    print("canonical owner and age transport PASS")
