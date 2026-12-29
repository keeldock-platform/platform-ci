"""Turn the made-up project into local Git repositories, with chosen faults planted in it."""
from pathlib import Path
import json
import shutil

import capture as capture_module

HERE = Path(__file__).resolve().parent / "made-up"
FAULTS = {
    "compile": ("zzmarker_broken", '#[test]\nfn zzmarker_broken() {\n    let zzmarker_value: u32 = "zzmarker text";\n}\n'),
    "failing-test": ("zzmarker_failing", '#[test]\nfn zzmarker_sum() {\n    assert_eq!(1 + 1, 3, "zzmarker secret sum in zzmarker_private_note.txt");\n}\n'),
    "crash": ("zzmarker_crashing", '#[test]\nfn zzmarker_abort() {\n    std::process::abort();\n}\n'),
    "endless-test": ("zzmarker_endless", '#[test]\nfn zzmarker_forever() {\n    loop {\n        '
                     'std::thread::sleep(std::time::Duration::from_secs(1));\n    }\n}\n'),
    "missing-package": ("zzmarker_linking", '#[link(name = "zzmarker_absent")]\nextern "C" {\n    fn zzmarker_go();\n}\n\n'
                        '#[test]\nfn zzmarker_link() {\n    unsafe { zzmarker_go() }\n}\n'),
}


def commit(capture, state, folder, message, allow_empty=False):
    """Fixed author and dates make the revision the same on every machine."""
    env = capture_module.environment(state, {
        "GIT_AUTHOR_NAME": "made-up", "GIT_AUTHOR_EMAIL": "made-up@example.invalid",
        "GIT_COMMITTER_NAME": "made-up", "GIT_COMMITTER_EMAIL": "made-up@example.invalid",
        "GIT_AUTHOR_DATE": "2000-01-01T00:00:00+00:00", "GIT_COMMITTER_DATE": "2000-01-01T00:00:00+00:00"})
    git = ["git", "-c", "core.autocrlf=false", "-c", "core.filemode=false", "-c", "commit.gpgsign=false"]
    steps = [git + ["add", "--all"],
             git + ["commit", "--quiet", "-m", message] + (["--allow-empty"] if allow_empty else [])]
    if not (folder / ".git").is_dir():
        steps.insert(0, git + ["init", "--quiet", "."])
    steps.append(git + ["rev-parse", "HEAD"])
    for argv in steps:
        result = capture.run(argv, folder, env, 120)
        if not result.ok:
            raise OSError("made-up repository could not be built")
    return result.out.read_text(encoding="utf-8").strip()


def build(state, capture, faults):
    sources, shas = {}, {}
    for alias in ("core", "tools", "mobile"):
        folder = Path(state) / "made-up" / alias
        shutil.copytree(HERE / alias, folder)
        if alias == "core":
            for fault in faults:
                if fault in FAULTS:
                    name, text = FAULTS[fault]
                    (folder / "alpha/tests" / (name + ".rs")).write_text(text, encoding="utf-8", newline="\n")
        if alias == "mobile":
            config = json.loads((folder / "ci-app.json").read_text(encoding="utf-8"))
            for fault in faults:
                if fault not in FAULTS:
                    continue
                name, text = FAULTS[fault]
                tests = folder / "core/tests"
                tests.mkdir(exist_ok=True)
                (tests / (name + ".rs")).write_text(text, encoding="utf-8", newline="\n")
                for system in ("ios", "android"):
                    config["steps"][system].append(dict(name=name, cwd="core", kind="build" if fault in
                        ("compile", "missing-package") else "test", minutes=0.03 if fault == "endless-test" else 2,
                        argv=["cargo", "test", "--locked", "--offline", "--test", name]))
            (folder / "ci-app.json").write_text(json.dumps(config), encoding="utf-8", newline="\n")
        scenarios = [f for f in faults if f.startswith("case-")]
        if scenarios:
            if len(scenarios) != 1 or scenarios[0] not in ("case-clean", "case-missing", "case-listed-failure", "case-unlisted-failure"):
                raise ValueError("unknown case fixture")
            if alias == "tools":
                # Core's lockfile pins this original tree. Keep it in the bundle's
                # history before adding the case-selection manifest to the tip.
                commit(capture, state, folder, "zzmarker made-up " + alias)
            scenario = scenarios[0]
            rows = []
            if alias == "core":
                selected = "zzmarker_selected_fail" if scenario == "case-listed-failure" else "zzmarker_absent" if scenario == "case-missing" else "zzmarker_selected_pass"
                text = '#[test] fn zzmarker_selected_pass() { assert!(true); }\n'
                text += '#[test] fn zzmarker_selected_fail() { assert!(%s, "zzmarker selected failure in zzmarker_private_note.txt"); }\n' % ("false" if scenario == "case-listed-failure" else "true")
                text += '#[test] fn zzmarker_unlisted_fail() { assert!(%s, "zzmarker unlisted failure"); }\n' % ("false" if scenario == "case-unlisted-failure" else "true")
                (folder / "alpha/tests/zzmarker_case_list.rs").write_text(text, encoding="utf-8", newline="\n")
                rows = [dict(folder=".", package="zzmarker-alpha", kind="test", target="zzmarker_case_list", cases=[dict(name=selected, reason="new")])]
            (folder / ".ci-app-cases.json").write_text(json.dumps(dict(schema=1, systems=dict(linux=rows, windows=rows))), encoding="utf-8", newline="\n")
        shas[alias] = commit(capture, state, folder, "zzmarker made-up " + alias)
        if alias == "tools":
            shas[alias] = commit(capture, state, folder, "zzmarker made-up later", allow_empty=True)
        sources[alias] = dict(url="https://github.com/example-org/made-up-" + alias, remote=folder.as_uri())
    return sources, shas
