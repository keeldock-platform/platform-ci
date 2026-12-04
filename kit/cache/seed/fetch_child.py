"""Cargo is the registry/checksum engine, with no seed credentials and a fresh home."""

import os
from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    home, cargo = (str(Path(value).resolve(strict=True)) for value in sys.argv[1:])
    rustup = os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup"))
    environment = dict(os.environ, HOME=home, USERPROFILE=home, CARGO_HOME=cargo,
                       RUSTUP_HOME=rustup)
    forbidden = ("TOKEN", "SECRET", "PASSWORD", "PRIVATE_KEY", "ACTIONS_", "GITHUB_")
    if any(any(word in name.upper() for word in forbidden) for name in environment):
        raise SystemExit(2)
    raise SystemExit(subprocess.run(["cargo", "+1.99.1", "fetch", "--locked"],
                                   env=environment, check=False).returncode)
