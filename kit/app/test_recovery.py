"""Local process-loss proof: completed late parts remain openable after cancel or crash."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import why

HERE = Path(__file__).resolve().parent


@unittest.skipUnless(os.name != "nt" and shutil.which("age") and shutil.which("age-keygen"), "requires installed age for local envelope proof")
class Recovery(unittest.TestCase):
    def test_late_parts_survive_cancel_and_crash(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            key = base / "throwaway.key"
            subprocess.run(["age-keygen", "-o", str(key)], capture_output=True, check=True)
            recipient = subprocess.run(["age-keygen", "-y", str(key)], capture_output=True, check=True, text=True).stdout.strip()
            state, uploads = base / "state", base / "artifacts"
            state.mkdir()
            env = dict(os.environ, KD_STATE=str(state), KD_AGE=shutil.which("age"), KD_TEST_RECIPIENT=recipient)
            env.pop("GITHUB_ACTIONS", None)
            programs = [dict(id="u%04d" % i, alias="core", folder=".", package="", kind="step",
                             target="zzmarker_%d" % i, excluded="", features=[], runner="step", minutes=1,
                             step_kind="test", argv=[sys.executable, "-c", "print('zzmarker')"])
                        for i in range(1, 31)]
            config = dict(source="made-up", system="macos", part=1, of=1, roots=dict(core=str(base)),
                          started=time.time(), budget=60, faults=[])
            for name, data in (("config", config), ("share", programs), ("plan", programs), ("results", {})):
                (state / (name + ".json")).write_text(json.dumps(data))
            log = base / "public.log"
            with log.open("wb") as output:
                for i in range(1, 27):
                    subprocess.run([sys.executable, "-I", "-B", str(HERE / "run.py"), "batch"], env=dict(env, KD_SEQ=str(i)), stdout=output, stderr=output, check=True)
                    shutil.copytree(state / "upload", uploads, dirs_exist_ok=True)
                # Both losses happen after the old 24-batch boundary, in the next active part.
                for number, kill in enumerate((signal.SIGTERM, signal.SIGKILL), 27):
                    pidfile = base / ("child-%d.pid" % number)
                    programs[26]["argv"] = [sys.executable, "-c", "import os,time;from pathlib import Path;Path(%r).write_text(str(os.getpid()));time.sleep(60)" % str(pidfile)]
                    (state / "share.json").write_text(json.dumps(programs))
                    (state / "cursor.json").write_text("26")
                    child = subprocess.Popen([sys.executable, "-I", "-B", str(HERE / "run.py"), "batch"], env=dict(env, KD_SEQ=str(number)), stdout=output, stderr=output)
                    try:
                        deadline = time.monotonic() + 10
                        while time.monotonic() < deadline:
                            if pidfile.is_file():
                                break
                            time.sleep(0.01)
                        self.assertTrue(pidfile.is_file(), "active child did not start")
                        self.assertIsNone(child.poll())
                        child.send_signal(kill)
                        child.wait(timeout=5)
                    finally:
                        if pidfile.is_file():
                            try:
                                os.killpg(int(pidfile.read_text()), signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                        if child.poll() is None:
                            child.kill()
                            child.wait()
                    records, broken = why.open_parts(uploads, base / ("opened-%d" % number), key)
                    self.assertFalse(broken)
                    results = {r["id"]: r for record in records for r in record["results"]}
                    self.assertEqual(len(results), 26)
                    self.assertTrue(all(r["status"] == "passed" for r in results.values()))
                    self.assertIn("u0026", results)
            self.assertNotIn(b"zzmarker", log.read_bytes())
            self.assertNotIn("zzmarker", " ".join(str(p.relative_to(uploads)) for p in uploads.rglob("*")))
