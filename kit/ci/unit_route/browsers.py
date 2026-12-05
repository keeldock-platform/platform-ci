"""Playwright browsers for web-linux rows, installed from the locked CLI before any command."""

from .bootstrap import ROOT
import linux_qualification  # importable once the bootstrap composition root set kit/ci on sys.path

PLATFORM = "web-linux"


def install(capture, state, row):
    """Same pinned installer as the legacy Linux provision; the path is exported to commands."""
    if row["platform"] != PLATFORM:
        return
    paths = linux_qualification.tool_paths(state)
    for path in paths.values():
        path.mkdir(parents=True, exist_ok=True)
    linux_qualification.install_browsers(capture, state, ROOT, paths)
    capture.environment["PLAYWRIGHT_BROWSERS_PATH"] = str(paths["browsers"])
