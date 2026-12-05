"""Targeted tests for the once-before-matrix descriptor graph-drift check."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from kit.ci.unit_route import cli, drift
from kit.ci.unit_route.bootstrap import owner


def _unit(uid, root, paths, depends_on=None, check_inputs=None):
    return {
        "id": uid,
        "root": root,
        "paths": paths,
        "test_paths": [],
        "inputs": [],
        "depends_on": list(depends_on or []),
        "optional_contracts": [],
        "checks": {
            "unit": {
                "paths": paths,
                "test_paths": [],
                "inputs": list(check_inputs or []),
                "depends_on": [],
            }
        },
    }


def _write_cargo_workspace(root):
    (root / "Cargo.toml").write_text(
        '[workspace]\nmembers = ["crates/a", "crates/b"]\nresolver = "2"\n',
        encoding="utf-8",
    )
    (root / "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "a"\nversion = "0.1.0"\n'
        'dependencies = [\n "b",\n]\n\n[[package]]\nname = "b"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    for name, deps in (("a", 'b = { path = "../b" }\n'), ("b", "")):
        crate = root / "crates" / name
        (crate / "src").mkdir(parents=True)
        (crate / "src/lib.rs").write_text("pub fn ok() -> bool { true }\n", encoding="utf-8")
        (crate / "Cargo.toml").write_text(
            f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n\n'
            f"[dependencies]\n{deps}",
            encoding="utf-8",
        )


def _write_ts_packages(root):
    ui = root / "packages/ui"
    (ui / "src/scheduling").mkdir(parents=True)
    (ui / "package.json").write_text(
        json.dumps({
            "name": "@demo/ui",
            "exports": {"./scheduling": "./src/scheduling/queue.ts"},
        }),
        encoding="utf-8",
    )
    (ui / "src/scheduling/queue.ts").write_text("export const q = 1;\n", encoding="utf-8")
    app = root / "packages/app"
    (app / "src").mkdir(parents=True)
    (app / "package.json").write_text(
        json.dumps({"name": "@demo/app", "dependencies": {"@demo/ui": "0.0.0"}}),
        encoding="utf-8",
    )
    (app / "src/main.ts").write_text(
        'import { q } from "@demo/ui/scheduling";\nexport const v = q;\n',
        encoding="utf-8",
    )


class DriftCheckTests(unittest.TestCase):
    def test_real_cargo_workspace_passes_when_declared_and_fails_on_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "repo"
            project.mkdir()
            _write_cargo_workspace(project)
            cap_ok = owner.Capture(base / "cap-ok")
            catalogue = [
                _unit("crate-a", "crates/a", ["crates/a/**"], depends_on=["crate-b"]),
                _unit("crate-b", "crates/b", ["crates/b/**"]),
            ]
            report = drift.verify(cap_ok, project, {"catalogue": catalogue})
            self.assertEqual(report["cargo_edges"], 1)
            self.assertEqual(report["findings"], [])
            self.assertTrue((cap_ok.directory / "graph-drift.json").is_file())

            cap_bad = owner.Capture(base / "cap-bad")
            drifted = [
                _unit("crate-a", "crates/a", ["crates/a/**"], depends_on=[]),
                _unit("crate-b", "crates/b", ["crates/b/**"]),
            ]
            with self.assertRaises(drift.GraphDriftError) as ctx:
                drift.verify(cap_bad, project, {"catalogue": drifted})
            self.assertNotIn("crate-a", str(ctx.exception))
            saved = json.loads((cap_bad.directory / "graph-drift.json").read_text())
            self.assertEqual(len(saved["findings"]), 1)
            self.assertEqual(saved["findings"][0]["kind"], "missing-edge")
            self.assertEqual(saved["findings"][0]["reason"], "cargo-local")

    def test_npm_and_ts_subpath_export_coverage_and_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "repo"
            project.mkdir()
            _write_ts_packages(project)
            cap_ok = owner.Capture(base / "cap-ok")
            inputs = ["packages/ui/package.json", "packages/ui/src/scheduling/queue.ts"]
            catalogue = [
                _unit("pkg-app", "packages/app", ["packages/app/**"], check_inputs=inputs),
                _unit("pkg-ui", "packages/ui", ["packages/ui/**"]),
            ]
            report = drift.verify(cap_ok, project, {"catalogue": catalogue})
            self.assertEqual(report["import_edges"], 2)
            self.assertEqual(report["findings"], [])

            cap_bad = owner.Capture(base / "cap-bad")
            drifted = [
                _unit("pkg-app", "packages/app", ["packages/app/**"], check_inputs=[]),
                _unit("pkg-ui", "packages/ui", ["packages/ui/**"]),
            ]
            with self.assertRaises(drift.GraphDriftError):
                drift.verify(cap_bad, project, {"catalogue": drifted})
            saved = json.loads((cap_bad.directory / "graph-drift.json").read_text())
            reasons = {item["reason"] for item in saved["findings"]}
            self.assertEqual(reasons, {"npm-dependency", "ts-package"})

    def test_tsconfig_reference_drift_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "repo"
            (project / "packages/a").mkdir(parents=True)
            (project / "packages/b").mkdir(parents=True)
            (project / "packages/a/tsconfig.json").write_text(
                json.dumps({"references": [{"path": "../b"}]}), encoding="utf-8"
            )
            cap = owner.Capture(base / "cap")
            catalogue = [
                _unit("pkg-a", "packages/a", ["packages/a/**"]),
                _unit("pkg-b", "packages/b", ["packages/b/**"]),
            ]
            with self.assertRaises(drift.GraphDriftError):
                drift.verify(cap, project, {"catalogue": catalogue})
            saved = json.loads((cap.directory / "graph-drift.json").read_text())
            self.assertEqual(saved["findings"][0]["reason"], "tsconfig-reference")

    def test_unresolved_id_and_cycle_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "repo"
            project.mkdir()
            cap = owner.Capture(base / "cap")
            catalogue = [
                _unit("u-a", "a", ["a/**"], depends_on=["u-b", "ghost"]),
                _unit("u-b", "b", ["b/**"], depends_on=["u-a"]),
            ]
            with self.assertRaises(drift.GraphDriftError):
                drift.verify(cap, project, {"catalogue": catalogue})
            saved = json.loads((cap.directory / "graph-drift.json").read_text())
            kinds = {item["kind"] for item in saved["findings"]}
            self.assertEqual(kinds, {"unresolved-id", "cycle"})

    def test_unowned_cargo_and_broken_manifest_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            project = base / "repo"
            project.mkdir()
            _write_cargo_workspace(project)
            cap = owner.Capture(base / "cap")
            catalogue = [_unit("crate-a", "crates/a", ["crates/a/**"])]
            with self.assertRaises(drift.GraphDriftError):
                drift.verify(cap, project, {"catalogue": catalogue})
            saved = json.loads((cap.directory / "graph-drift.json").read_text())
            kinds = {item["kind"] for item in saved["findings"]}
            self.assertIn("unowned-cargo-package", kinds)

            broken = base / "broken"
            broken.mkdir()
            (broken / "Cargo.toml").write_text("not = [valid toml", encoding="utf-8")
            cap2 = owner.Capture(base / "cap2")
            with self.assertRaises(drift.GraphDriftError):
                drift.verify(cap2, broken, {"catalogue": catalogue})
            saved2 = json.loads((cap2.directory / "graph-drift.json").read_text())
            self.assertEqual(saved2["findings"][0]["kind"], "cargo-metadata-unavailable")

    def test_plan_mode_runs_drift_once_and_fails_with_safe_stage_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            state, project = base / "state", base / "repo"
            state.mkdir()
            project.mkdir()
            _write_cargo_workspace(project)
            cap = owner.Capture(base / "cap")
            drifted_snap = {
                "catalogue": [
                    _unit("crate-a", "crates/a", ["crates/a/**"], depends_on=[]),
                    _unit("crate-b", "crates/b", ["crates/b/**"]),
                ]
            }
            lease = mock.MagicMock()
            lease.acquire.return_value = project
            lease.record = {"lease_reaped": False}
            stages = cli.Stages()
            with mock.patch.object(cli.bootstrap, "prepare", return_value=mock.MagicMock()), \
                    mock.patch.object(cli, "inputs", return_value={}), \
                    mock.patch.object(cli.owner, "SourceLease", return_value=lease), \
                    mock.patch.object(cli.planning, "snapshot",
                                      return_value=({}, drifted_snap, mock.MagicMock())):
                with self.assertRaises(drift.GraphDriftError):
                    cli.execute("plan", cap, state, {"SOURCE_MAP": "{}"}, stages)
            line = cli.failed_line(stages, ["GraphDriftError"])
            self.assertEqual(line, "UNIT_ROUTE_FAILED stage=drift error=GraphDriftError")
            self.assertNotIn("crate-a", line)
            lease.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
