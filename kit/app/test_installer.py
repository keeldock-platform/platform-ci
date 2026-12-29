"""Verify the mirror protocol with real rustup and a tiny unusable archive, no tool download."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import install_rust
import why


class Installer(unittest.TestCase):
    @unittest.skipUnless(shutil.which("rustup"), "requires the runner-provided rustup")
    def test_real_rustup_reaches_v2_component_with_empty_home(self):
        rustup = Path(shutil.which("rustup")).resolve()
        host = {"Darwin": "aarch64-apple-darwin", "Linux": "x86_64-unknown-linux-gnu", "Windows": "x86_64-pc-windows-msvc"}[install_rust.platform.system()]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "bin").mkdir()
            binary = root / "bin" / ("rustup.exe" if os.name == "nt" else "rustup")
            if os.name == "nt":
                shutil.copy2(rustup, binary)
            else:
                binary.symlink_to(rustup)
            (root / "home").mkdir()
            components = [("cargo", host), ("rustc", host), ("rust-std", host), ("rust-std", "wasm32-unknown-unknown")]
            manifest = 'manifest-version = "2"\ndate = "2000-01-01"\n[profiles]\nminimal = ["rustc", "cargo", "rust-std"]\n[pkg.rust]\nversion = "1.99.1"\n[pkg.rust.target."%s"]\navailable = true\n' % host
            for package, target in components:
                field = "extensions" if target != host else "components"
                manifest += '[[pkg.rust.target."%s".%s]]\npkg = "%s"\ntarget = "%s"\n' % (host, field, package, target)
            for package in ("cargo", "rustc", "rust-std"):
                manifest += '[pkg.%s]\nversion = "1.99.1"\n' % package
                for name, target in components:
                    if name != package:
                        continue
                    url = install_rust.DIST + "2000-01-01/" + name + "-" + target + ".tar.xz"
                    manifest += '[pkg.%s.target."%s"]\navailable = true\nurl = "%s"\nhash = "%s"\nxz_url = "%s"\nxz_hash = "%s"\n' % (name, target, url, "0" * 64, url, "0" * 64)
            def checked(url, digest, target):
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(manifest.encode() if url.endswith(".toml") else b"deliberately invalid tiny archive")
            actual_run = subprocess.run
            failures = []
            def run(argv, **kwargs):
                kwargs.pop("check", None)
                result = actual_run(argv, **kwargs, capture_output=True)
                failures.append(result.stderr.decode(errors="replace") + result.stdout.decode(errors="replace") + " exit=" + str(result.returncode))
                result.check_returncode()
                return result
            environment = dict(PATH=str(root / "bin") + os.pathsep + os.defpath, HOME=str(root / "home"),
                               USERPROFILE=str(root / "home"), RUSTUP_HOME=str(root / "rustup"), CARGO_HOME=str(root / "cargo"))
            for key in ("SYSTEMROOT", "SystemRoot", "WINDIR", "TEMP", "TMP"):
                if key in os.environ:
                    environment[key] = os.environ[key]
            with patch.dict(os.environ, environment, clear=True), patch.object(install_rust, "PINS", {"1.99.1": "0" * 64}), patch.object(install_rust, "checked", side_effect=checked), patch.object(install_rust.subprocess, "run", side_effect=run):
                with self.assertRaises(subprocess.CalledProcessError):
                    install_rust.install("linux")
            output = "\n".join(failures)
            self.assertNotIn("nonexistent rust version", output)
            self.assertIn("component", output)
            self.assertTrue("checksum" in output or "extract" in output, output)

    def test_empty_report_never_reads_all_passed(self):
        record = dict(system=None, part=None, of=None, seq=999, stage="report", names=[], results=[], errors=[])
        self.assertNotIn("all passed", why.page([record], []))
