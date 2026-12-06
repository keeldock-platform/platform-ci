"""Playwright browsers and wasm-bindgen for web-linux rows, installed before any command."""

import os

from .bootstrap import ROOT
from . import shared_tools
import linux_qualification  # importable once the bootstrap composition root set kit/ci on sys.path

PLATFORM = "web-linux"
WASM_BINDGEN_VERSION = linux_qualification.BINDGEN
WASM_BINDGEN_URL = (
    f"https://github.com/wasm-bindgen/wasm-bindgen/releases/download/{WASM_BINDGEN_VERSION}/"
    f"wasm-bindgen-{WASM_BINDGEN_VERSION}-x86_64-unknown-linux-musl.tar.gz"
)
WASM_BINDGEN_SHA256 = "9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f"


def install(capture, state, row):
    """Same pinned installer as the legacy Linux provision; the path is exported to commands."""
    if row["platform"] != PLATFORM:
        return
    paths = linux_qualification.tool_paths(state)
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    linux_qualification.install_browsers(capture, state, ROOT, paths)
    capture.environment["PLAYWRIGHT_BROWSERS_PATH"] = str(paths["browsers"])


def install_wasm_bindgen(capture, state, row):
    """Install verified pinned wasm-bindgen CLI on web-linux and prepend it to PATH."""
    if row["platform"] != PLATFORM:
        return
    bin_dir = linux_qualification.tool_paths(state)["bindgen"] / "bin"
    bin_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = bin_dir / "wasm-bindgen"
    if not target.is_file():
        archive = shared_tools.download(WASM_BINDGEN_URL, WASM_BINDGEN_SHA256)
        binary = shared_tools._safe_tar_member(archive, "wasm-bindgen", "r:gz")
        with target.open("xb") as output:
            output.write(binary)
        target.chmod(0o500)
    observed = capture.run([str(target), "--version"], state).decode("ascii", "strict").strip()
    if observed != f"wasm-bindgen {WASM_BINDGEN_VERSION}":
        raise ValueError("unit-web-wasm-bindgen-version")
    current = capture.environment.get("PATH", os.environ.get("PATH", ""))
    capture.environment["PATH"] = f"{bin_dir}{os.pathsep}{current}" if current else str(bin_dir)
