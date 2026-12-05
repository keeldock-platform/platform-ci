"""Source-free Linux provisioning and disposable qualification inputs."""
import json
import os
from pathlib import Path
import re
import shutil
from apt_downloads import client as apt_downloads

RUST = "1.99.1"
BINDGEN = "0.2.130"
PLAYWRIGHT = "1.65.1"
# Hosted regional mirrors can still be transferring packages after ten minutes.
APT_INSTALL_TIMEOUT = 1500
TAURI_APT_PACKAGES = (
    "libwebkit2gtk-4.1-dev", "libgtk-3-dev", "libayatana-appindicator3-dev", "librsvg2-dev",
    "libsoup-3.0-dev", "libjavascriptcoregtk-4.1-dev", "build-essential", "pkg-config",
    "libssl-dev", "libxdo-dev", "file", "curl", "wget")


def node_package():
    return {"name": "qualification", "version": "0.0.0", "private": True,
            "devDependencies": {"typescript": "5.9.3", "@playwright/test": PLAYWRIGHT}}


def receipt(environment):
    assert environment.get("GITHUB_REPOSITORY") == "keeldock-platform/platform-ci"
    assert environment.get("RUNNER_OS") == "Linux"
    assert re.fullmatch(r"[a-f0-9]{40}", environment.get("GITHUB_SHA", ""))
    for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        assert re.fullmatch(r"[1-9][0-9]{0,19}", environment.get(key, ""))
    binding = {key: environment[key] for key in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS")}
    binding.update(schema=1, rust=RUST, bindgen=BINDGEN, playwright=PLAYWRIGHT, tauri_apt_packages=TAURI_APT_PACKAGES)
    return json.dumps(binding, sort_keys=True).encode() + b"\n"


def tool_paths(state):
    tools = state / "public-tools"
    return {"root": tools, "cargo": tools / "cargo", "bindgen": tools / ("wasm-bindgen-" + BINDGEN),
            "node": tools / "node", "browsers": tools / ("playwright-" + PLAYWRIGHT)}


def install_browsers(capture, state, control_root, paths):
    """Locked Playwright CLI and its three browsers, installed before any source exists."""
    before = dict(capture.environment)
    (paths["node"] / "package.json").write_text(json.dumps(node_package()), encoding="utf-8")
    shutil.copyfile(control_root / "ci/three-platform-node-lock.json", paths["node"] / "package-lock.json")
    capture.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], paths["node"], timeout=300)
    try:
        capture.environment.update(PLAYWRIGHT_BROWSERS_PATH=str(paths["browsers"]))
        apt_downloads.browsers(capture, state,
                              paths["node"] / "node_modules/@playwright/test/cli.js",
                              paths["browsers"])
    finally:
        capture.environment = dict(before)


def provision(capture, state, control_root, environment):
    assert environment.get("RUNNER_OS") == "Linux"
    assert not any(environment.get(key) for key in ("SOURCE_READ_01", "SOURCE_MAP", "SOURCE_READER_TOKEN"))
    expected = receipt(environment)
    paths = tool_paths(state)
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    assert capture.run(["node", "--version"], state).strip() == b"v24.22.1"
    apt_downloads.install(capture, state, TAURI_APT_PACKAGES, timeout=APT_INSTALL_TIMEOUT)
    capture.run(["pkg-config", "--exists", "glib-2.0", "gtk+-3.0", "webkit2gtk-4.1",
                 "javascriptcoregtk-4.1", "libsoup-3.0"], state)
    capture.run(["rustup", "toolchain", "install", RUST, "--profile", "minimal", "--component", "rustfmt,clippy"], state, timeout=600)
    capture.run(["rustup", "target", "add", "wasm32-unknown-unknown", "--toolchain", RUST], state, timeout=300)
    before = dict(capture.environment)
    try:
        capture.environment.update(CARGO_HOME=str(paths["cargo"]))
        capture.run(["cargo", "+" + RUST, "install", "wasm-bindgen-cli", "--version", BINDGEN,
                     "--locked", "--root", str(paths["bindgen"])], state, timeout=1500)
    finally:
        capture.environment = dict(before)
    assert capture.run([str(paths["bindgen"] / "bin/wasm-bindgen"), "--version"], state).strip() == ("wasm-bindgen " + BINDGEN).encode()
    install_browsers(capture, state, control_root, paths)
    with (state / "linux-provision.receipt").open("xb") as output:
        output.write(expected)


def require_provision(state, environment):
    marker = state / "linux-provision.receipt"
    assert marker.is_file() and not marker.is_symlink()
    assert marker.read_bytes() == receipt(environment)
    paths = tool_paths(state)
    for path in paths.values():
        assert path.is_dir() and not path.is_symlink()
    return paths


def configure_source(capture, state, environment):
    paths = require_provision(state, environment)
    private_cargo = state / "private-cargo"
    private_cargo.mkdir(mode=0o700)
    capture.environment.update(PATH=str(paths["bindgen"] / "bin") + os.pathsep + os.environ["PATH"],
                               CARGO_HOME=str(private_cargo), PLAYWRIGHT_BROWSERS_PATH=str(paths["browsers"]))


def fetch_source(capture, project):
    for manifest, target in (("Cargo.toml", None), ("runtime/Cargo.toml", None),
                             ("runtime/Cargo.toml", "wasm32-unknown-unknown")):
        command = ["cargo", "+" + RUST, "fetch", "--manifest-path", manifest, "--locked"]
        if target:
            command += ["--target", target]
        capture.run(command, project, timeout=600)
    capture.environment["CARGO_NET_OFFLINE"] = "true"


def reset_output(project):
    # Nothing under a source-owned target directory is restored or persisted.
    for parent in (project, project / "runtime", project / "runtime/target"):
        assert not parent.is_symlink()
    output = project / "runtime/target/encrypted-workspace-qualification"
    assert not output.is_symlink()
    if output.exists():
        assert output.is_dir()
        shutil.rmtree(output)
    assert not output.exists()
