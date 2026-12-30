"""Build LF-normalized synthetic Git repositories with two neutral areas (a01, a02) and fault/case scenarios."""
import json
import hashlib
import shutil
import subprocess
from pathlib import Path

import seal

HERE = Path(__file__).resolve().parent / "made-up"
FAULTS = {
    "compile": ("zzmarker_broken", '#[test]\nfn zzmarker_broken() { let zzmarker_v: u32 = "zzmarker"; }\n'),
    "failing-test": ("zzmarker_failing", '#[test]\nfn zzmarker_sum() { assert_eq!(1 + 1, 3, "zzmarker secret"); }\n'),
    "crash": ("zzmarker_crashing", '#[test]\nfn zzmarker_abort() { std::process::abort(); }\n'),
    "endless-test": ("zzmarker_endless", '#[test]\nfn zzmarker_forever() { loop { std::thread::sleep(std::time::Duration::from_secs(1)); } }\n'),
    "missing-package": ("zzmarker_linking", '#[link(name = "zzmarker_absent")] extern "C" { fn zzmarker_go(); }\n#[test]\nfn zzmarker_link() { unsafe { zzmarker_go() } }\n'),
}


def _commit(state, folder, msg, allow_empty=False):
    git_env = seal.env(state, {
        "GIT_AUTHOR_NAME": "made-up",
        "GIT_AUTHOR_EMAIL": "made-up@example.invalid",
        "GIT_COMMITTER_NAME": "made-up",
        "GIT_COMMITTER_EMAIL": "made-up@example.invalid",
        "GIT_AUTHOR_DATE": "2000-01-01T00:00:00+00:00",
        "GIT_COMMITTER_DATE": "2000-01-01T00:00:00+00:00",
    })
    git = ["git", "-c", "core.autocrlf=false", "-c", "core.filemode=false", "-c", "commit.gpgsign=false"]
    if not (folder / ".git").is_dir():
        subprocess.run(git + ["init", "--quiet", "."], cwd=folder, env=git_env, check=True)
    subprocess.run(git + ["add", "--all"], cwd=folder, env=git_env, check=True)
    extra = ["--allow-empty"] if allow_empty else []
    subprocess.run(git + ["commit", "--quiet", "-m", msg] + extra, cwd=folder, env=git_env, check=True)
    return subprocess.check_output(git + ["rev-parse", "HEAD"], cwd=folder, env=git_env, text=True).strip()


def build(state, faults=()):
    sources, shas = {}, {}
    sys_all = ["linux", "windows", "macos"]
    scenarios = [f for f in faults if f.startswith("case-")]
    if len(scenarios) > 1 or (scenarios and scenarios[0] not in ("case-clean", "case-missing", "case-listed-failure", "case-unlisted-failure")):
        raise ValueError("unknown case fixture")
    for alias in ("core", "tools"):
        folder = Path(state) / "made-up" / alias
        shutil.copytree(HERE / alias, folder, dirs_exist_ok=True)
        if alias == "tools":
            _commit(state, folder, "zzmarker made-up tools")
        cases_a = {}
        if alias == "core":
            for fault in faults:
                if fault in FAULTS:
                    name, text = FAULTS[fault]
                    (folder / "alpha/tests" / f"{name}.rs").write_text(text, encoding="utf-8", newline="\n")
            if scenarios:
                sc = scenarios[0]
                sel = "zzmarker_selected_fail" if sc == "case-listed-failure" else "zzmarker_absent" if sc == "case-missing" else "zzmarker_selected_pass"
                text = (
                    '#[test] fn zzmarker_selected_pass() { assert!(true); }\n'
                    f'#[test] fn zzmarker_selected_fail() {{ assert!({str(sc != "case-listed-failure").lower()}, "zzmarker selected failure"); }}\n'
                    f'#[test] fn zzmarker_unlisted_fail() {{ assert!({str(sc != "case-unlisted-failure").lower()}, "zzmarker unlisted failure"); }}\n'
                )
                (folder / "alpha/tests/zzmarker_case_list.rs").write_text(text, encoding="utf-8", newline="\n")
                target = [dict(package="zzmarker-alpha", kind="test", target="zzmarker_case_list", names=[sel])]
                cases_a = {s: target for s in ("linux", "windows")}
            areas = dict(
                a01=dict(label="zzmarker-area-a", packages=["zzmarker-alpha", "zzmarker-pm"], features=["chain"], systems=sys_all, cases=cases_a, failed=target if scenarios else [], exceptions={"zzmarker-alpha:test:zzmarker_needs_feature": "requires optional feature extra"}),
                a02=dict(label="zzmarker-area-b", packages=["zzmarker-beta"], features=[], systems=sys_all, cases={}),
            )
        else:
            areas = dict(a03=dict(label="zzmarker-area-shared", packages=["zzmarker-shared"], features=[], systems=sys_all, cases={}))
        table = dict(schema=1, areas=areas)
        if "workspace-proof" in faults:
            ui = folder / "ui"
            (ui / "sample/src").mkdir(parents=True)
            name = "zzmarker-ui-" + alias
            (ui / "Cargo.toml").write_text('[workspace]\nmembers=["sample"]\nresolver="2"\n', encoding="utf-8", newline="\n")
            (ui / "sample/Cargo.toml").write_text(f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2021"\n[features]\ngpui-fast=[]\njq=[]\n', encoding="utf-8", newline="\n")
            (ui / "sample/src/lib.rs").write_text('#[test] fn zzmarker_ui_runs() { assert!(cfg!(feature="gpui-fast") && cfg!(feature="jq")); }\n', encoding="utf-8", newline="\n")
            (ui / "Cargo.lock").write_text(f'version = 4\n[[package]]\nname="{name}"\nversion="0.1.0"\n', encoding="utf-8", newline="\n")
            (folder / "rust-toolchain.toml").write_text('[toolchain]\nchannel="1.99.1"\n', encoding="utf-8", newline="\n")
            areas["a04" if alias == "core" else "a05"] = dict(packages=[name], workspace="ui", features=["gpui-fast", "jq"], no_default_features=True, systems=sys_all, cases={})
            peer = Path(state) / "made-up/core/.ci-peer-patches.json"
            if alias == "core":
                peer.write_text(json.dumps(dict(schema=1, scopes={".": [], "ui": []})), encoding="utf-8", newline="\n")
            table["peer_patches_sha256"] = hashlib.sha256(peer.read_bytes()).hexdigest()
            for spec in areas.values():
                spec["case_scope"] = {sys: dict(decision="not-selected", reason="Synthetic restricted workspace proof") for sys in sys_all}
            aid = "a04" if alias == "core" else "a05"
            areas[aid]["cases"] = {sys: [dict(package=name, kind="lib", target=name.replace("-", "_"), names=["zzmarker_ui_runs"])] for sys in sys_all}
            if alias == "core" and scenarios:
                areas["a01"]["cases"]["macos"] = target
            table.update(schema=2, workspaces=[".", "ui"], workspace_inventory={})
            for w in (".", "ui"):
                table["workspace_inventory"][w] = dict(decision="include", reason="Synthetic workspace proof", toolchain_path="rust-toolchain.toml", manifest_sha256=hashlib.sha256((folder / w / "Cargo.toml").read_bytes()).hexdigest(), lock_sha256=hashlib.sha256((folder / w / "Cargo.lock").read_bytes()).hexdigest(), toolchain_sha256=hashlib.sha256((folder / "rust-toolchain.toml").read_bytes()).hexdigest())
        (folder / ".ci-areas.json").write_text(json.dumps(table), encoding="utf-8", newline="\n")
        shas[alias] = _commit(state, folder, "zzmarker made-up " + alias)
        if alias == "tools":
            shas[alias] = _commit(state, folder, "zzmarker made-up later", allow_empty=True)
        sources[alias] = dict(url=f"https://github.com/example-org/made-up-{alias}", remote=folder.as_uri())
    return sources, shas
