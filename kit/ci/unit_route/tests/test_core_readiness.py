"""Real-Core readiness: unsealed failure sealing, shared tools, KD_CI_* env and pack PATH."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from kit.ci import three_platform as owner
from kit.ci.unit_route import cli, execution, shared_tools


def _tar_bytes(entries, mode="w:gz"):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for name, content in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    return buffer.getvalue()


def _zip_bytes(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return buffer.getvalue()


def _make_shared_archives():
    archives, rust_pins = {}, {}
    for name, (_, _, archive_name, version, mode) in shared_tools.RUST_TOOLS.items():
        if name not in shared_tools.RUST_TOOL_NAMES:
            continue
        write_mode = "w:xz" if mode == "r:xz" else "w:gz"
        blob = _tar_bytes([(f"pkg/{name}", f"bin-{name}".encode())], mode=write_mode)
        url = f"https://example.invalid/{archive_name}"
        archives[url] = blob
        rust_pins[name] = (url, hashlib.sha256(blob).hexdigest(), archive_name, version, mode)
    ast_bin = b"fake-ast-grep-binary"
    ast_zip = _zip_bytes([("ast-grep", ast_bin)])
    ts_js = b"module.exports = { createProgram() {} };"
    ts_tgz = _tar_bytes([(shared_tools.TYPESCRIPT_MEMBER, ts_js)], mode="w:gz")
    archives[shared_tools.AST_GREP_URL] = ast_zip
    archives[shared_tools.TYPESCRIPT_URL] = ts_tgz
    return archives, rust_pins, ast_bin, ast_zip, ts_js


def _setup_shared_fixture(root, rust_pins):
    state, project, ext_bin = root / "state", root / "state/owned-source/core", root / "ext-bin"
    for path in (state / "public-kit", project / "runtime", ext_bin):
        path.mkdir(parents=True)
    for name in ("node", "cargo"):
        exe = ext_bin / name
        exe.write_text("#!/bin/sh\n")
        exe.chmod(0o700)
    (project / "Cargo.toml").write_text("[workspace]\n")
    (project / "runtime/Cargo.toml").write_text("[workspace]\n")
    capture = owner.Capture(state / "capture")
    capture.environment["PATH"] = str(ext_bin)
    commands = []

    def fake_run(argv, cwd, **kwargs):
        commands.append((argv, cwd))
        if len(argv) == 2 and argv[1] == "--version":
            return (rust_pins[Path(argv[0]).name][3] + "\n").encode()
        if argv[:2] == ["git", "clone"]:
            advisory = Path(argv[-1])
            advisory.mkdir(parents=True)
            (advisory / "crates.toml").write_text("ok = true\n")
            return b""
        if argv[:3] == ["git", "-C", str(state / "private/shared-cargo-home/advisory-db")]:
            return b"a" * 40 + b"\n"
        return b""

    control = Mock()
    control.call.side_effect = lambda op, payload: (
        Path(payload["path"]).mkdir(parents=True, mode=0o700) or {"path": payload["path"]}
    )
    expected = Mock()
    expected.data.return_value = {"identity": {"source_sha": "b" * 40}}
    row = {"execution": "shared", "venue": "linux", "platform": "linux-debian"}
    context = execution.Context(capture, state, project, Mock(), control,
                                ({}, {}, expected), row, Mock(), {})
    return context, state, project, capture, commands, fake_run


class UnsealedFailureSealingTests(unittest.TestCase):
    def _run_cli(self, root, execute_fn, seal_fn):
        workspace, runner_temp = root / "workspace", root / "temp"
        workspace.mkdir()
        runner_temp.mkdir()
        env = dict(
            GITHUB_ACTIONS="true", RUNNER_ENVIRONMENT="github-hosted",
            RUNNER_TEMP=str(runner_temp), GITHUB_WORKSPACE=str(workspace),
            UNIT_ROW=json.dumps(dict(venue="linux")),
        )
        stdout = io.StringIO()
        with patch.dict(os.environ, env, clear=True), \
                patch.object(sys, "argv", ["cli.py", "shared"]), \
                patch.object(cli.seed, "take", return_value={}), \
                patch.object(cli.seed, "cleanup"), \
                patch.object(cli.bootstrap, "authority", return_value={}), \
                patch.object(cli, "execute", side_effect=execute_fn), \
                patch.object(cli.owner, "seal", side_effect=seal_fn), \
                contextlib.redirect_stdout(stdout):
            code = cli.main()
        return code, stdout.getvalue().strip(), workspace / "unit-output/diagnostics.age"

    def test_unsealed_setup_failure_still_seals_diagnostics_age(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sealed_calls = []

            def fake_execute(mode, capture, state, authority, stages):
                try:
                    with stages.observe("setup"):
                        raise RuntimeError("setup-boom")
                except RuntimeError:
                    pass
                return None, None, False, False

            def fake_seal(capture, state, recipient, binding):
                marker = (capture.directory / "route-failure.json").read_text()
                sealed_calls.append((binding, marker))
                upload = state / "upload"
                upload.mkdir(mode=0o700)
                (upload / "diagnostics.age").write_bytes(b"age-encryption.org/v1\nfixture")

            code, line, artifact = self._run_cli(root, fake_execute, fake_seal)
            self.assertEqual(code, 1)
            self.assertEqual(line, "UNIT_ROUTE_FAILED stage=setup error=none")
            self.assertTrue(artifact.is_file())
            self.assertEqual(len(sealed_calls), 1)
            self.assertEqual(sealed_calls[0][0], dict(kind="unit-route-failure"))
            self.assertEqual(sealed_calls[0][1], '{"state":"failed"}')

    def test_unsealed_failure_when_seal_raises_reports_seal_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def fake_execute(mode, capture, state, authority, stages):
                try:
                    with stages.observe("setup"):
                        raise RuntimeError("setup-boom")
                except RuntimeError:
                    pass
                return None, None, False, False

            def bad_seal(capture, state, recipient, binding):
                raise RuntimeError("seal-boom")

            code, line, artifact = self._run_cli(root, fake_execute, bad_seal)
            self.assertEqual(code, 1)
            self.assertEqual(line, "UNIT_ROUTE_FAILED stage=setup error=seal:RuntimeError")
            self.assertFalse(artifact.exists())


class SharedToolsTests(unittest.TestCase):
    def _assert_kd_ci_env(self, capture, state, project):
        env = capture.environment
        self.assertEqual(env["KD_CI_SOURCE_SHA"], "b" * 40)
        self.assertEqual(env["KD_CI_TOOL_KIT"], str((state / "public-kit").resolve()))
        self.assertEqual(env["KD_CI_PRIVATE_RUN_DIR"], str(state / "private/graph-audit"))
        report = Path(env["KD_CI_GRAPH_AUDIT_REPORT"])
        self.assertFalse(report.exists())
        self.assertTrue(report.is_relative_to(capture.directory))
        for key in ("KD_CI_NODE", "KD_CI_CARGO", "KD_CI_AST_GREP",
                    "KD_CI_TYPESCRIPT_COMPILER", "KD_CI_TOOL_KIT"):
            self.assertFalse(Path(env[key]).resolve().is_relative_to(project))
        out = capture.run(
            [sys.executable, "-c", "import os; print(os.environ['KD_CI_SOURCE_SHA'])"],
            state,
        )
        self.assertEqual(out.decode().strip(), "b" * 40)

    def test_shared_tools_stages_binaries_advisory_db_and_kd_ci_env(self):
        archives, rust_pins, ast_bin, ast_zip, ts_js = _make_shared_archives()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            context, state, project, capture, commands, fake_run = _setup_shared_fixture(
                root, rust_pins
            )
            dl = lambda url, sha=None: archives[url]
            with patch.object(shared_tools, "RUST_TOOLS", rust_pins), \
                    patch.object(shared_tools, "AST_GREP_ZIP_SHA256",
                                 hashlib.sha256(ast_zip).hexdigest()), \
                    patch.object(shared_tools, "AST_GREP_BIN_SHA256",
                                 hashlib.sha256(ast_bin).hexdigest()), \
                    patch.object(shared_tools, "TYPESCRIPT_SHA256",
                                 hashlib.sha256(ts_js).hexdigest()), \
                    patch.object(shared_tools, "download", side_effect=dl), \
                    patch.object(capture, "run", side_effect=fake_run):
                shared_tools.prepare(context)

            bin_dir = state / "public-tools/bin"
            for name in (*shared_tools.RUST_TOOL_NAMES, "ast-grep"):
                tool = bin_dir / name
                self.assertTrue(tool.is_file())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(tool.stat().st_mode), 0o500)
            self.assertTrue((state / "public-tools/typescript/typescript.js").is_file())
            cargo_home = state / "private/shared-cargo-home"
            self.assertEqual(capture.environment["CARGO_HOME"], str(cargo_home))
            self.assertTrue((cargo_home / "advisory-db/crates.toml").is_file())
            deny_db = cargo_home / "advisory-dbs" / shared_tools.ADVISORY_DB_DIRECTORY
            self.assertTrue((deny_db / "crates.toml").is_file())
            fetch_cmds = [argv for argv, _ in commands if argv[:2] == ["cargo", "fetch"]]
            self.assertEqual(fetch_cmds, [
                ["cargo", "fetch", "--manifest-path", "Cargo.toml", "--locked"],
                ["cargo", "fetch", "--manifest-path", "runtime/Cargo.toml", "--locked"],
            ])
            self._assert_kd_ci_env(capture, state, project)

    def test_shared_tools_refuses_bad_digest_traversal_and_in_source_binary(self):
        with self.assertRaisesRegex(ValueError, "unit-shared-tool-path"):
            shared_tools._safe_tar_member(_tar_bytes([("../escape", b"x")]), "escape", "r:gz")
        with self.assertRaisesRegex(ValueError, "unit-shared-tool-path"):
            shared_tools._safe_zip_member(_zip_bytes([("../ast-grep", b"x")]), "ast-grep")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            project = root / "project"
            (project / "bin").mkdir(parents=True)
            in_source = project / "bin/node"
            in_source.write_text("#!/bin/sh\n")
            in_source.chmod(0o700)
            with self.assertRaisesRegex(ValueError, "unit-shared-tool-inside-source"):
                shared_tools._external_executable("node", str(project / "bin"), project)
            bad_zip = _zip_bytes([("ast-grep", b"bad")])
            with patch.object(shared_tools, "download", return_value=bad_zip):
                with self.assertRaisesRegex(ValueError, "unit-shared-tool-digest"):
                    shared_tools.install_ast_grep(root)


class PackToolsTests(unittest.TestCase):
    def test_attach_pack_tools_prepends_ci_tools_bin_and_scopes_cargo_home(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            project = root / "project"
            (project / ".ci-tools/bin").mkdir(parents=True)
            (project / ".ci-tools/cargo-home").mkdir(parents=True)
            expected_bin = str(project / ".ci-tools/bin")
            expected_cargo = str(project / ".ci-tools/cargo-home")

            capture = owner.Capture(root / "cap1")
            capture.environment["PATH"] = "/usr/bin"
            execution._attach_pack_tools(capture, project, {"execution": "native"})
            self.assertEqual(capture.environment["PATH"], f"{expected_bin}{os.pathsep}/usr/bin")
            self.assertEqual(capture.environment["CARGO_HOME"], expected_cargo)

            seeded = owner.Capture(root / "cap2")
            seeded.environment.update(PATH="/usr/bin", CARGO_HOME=str(root / "seed-cargo"))
            execution._attach_pack_tools(seeded, project, {"execution": "native"})
            self.assertEqual(seeded.environment["CARGO_HOME"], str(root / "seed-cargo"))

            shared_cap = owner.Capture(root / "cap3")
            shared_cap.environment["PATH"] = "/usr/bin"
            execution._attach_pack_tools(shared_cap, project, {"execution": "shared"})
            self.assertTrue(shared_cap.environment["PATH"].startswith(expected_bin))
            self.assertNotIn("CARGO_HOME", shared_cap.environment)


if __name__ == "__main__":
    unittest.main()
