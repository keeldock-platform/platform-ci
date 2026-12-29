"""Install from a local mirror derived only from checked-in manifest hashes.

Uses rustup's documented distribution mirror route and its normal archive installer.
No source or source credentials are present during setup.
"""
import hashlib
import http.server
import os
from pathlib import Path
import platform
import subprocess
import tempfile
import threading
import tomllib
import urllib.parse
import urllib.request

PINS = {"1.99.1": "fb152be80975c194aa5fc684b2aec3a6e14e2b855efe2faa4e5f8ae6e590f463",
        "1.100.1": "5b7037aed7436905b9c8ebc5af92554df9e045408a294a8f08f216ff7687d273"}
DIST = "https://static.rust-lang.org/dist/"


def checked(url, digest, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    hashed = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=120) as response, target.open("wb") as output:
        while chunk := response.read(1024 * 1024):
            hashed.update(chunk)
            output.write(chunk)
    if hashed.hexdigest() != digest:
        target.unlink()
        raise ValueError("download digest mismatch")


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def install(system):
    host = {"Linux": "x86_64-unknown-linux-gnu", "Windows": "x86_64-pc-windows-msvc",
            "Darwin": "aarch64-apple-darwin"}[platform.system()]
    targets = {"ios": ["aarch64-apple-ios-sim"], "android": ["aarch64-linux-android"]}.get(system, ["wasm32-unknown-unknown"])
    with tempfile.TemporaryDirectory(prefix="app-rust-") as temp:
        root = Path(temp)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), lambda *args, **kwargs: Quiet(*args, directory=str(root), **kwargs))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        local = "http://127.0.0.1:%d/" % server.server_port
        distribution = root / "dist"
        distribution.mkdir()
        try:
            for version, digest in PINS.items():
                name = "channel-rust-" + version + ".toml"
                manifest = distribution / name
                checked(DIST + name, digest, manifest)
                raw = manifest.read_text()
                data = tomllib.loads(raw)
                wanted = [("cargo", host), ("rustc", host)] + [("rust-std", t) for t in [host] + targets]
                for package, target in wanted:
                    item = data["pkg"][package]["target"][target]
                    url = item["xz_url"]
                    if not url.startswith(DIST) or not item["available"]:
                        raise ValueError("unavailable reviewed component")
                    relative = url[len(DIST):]
                    if ".." in Path(relative).parts or urllib.parse.urlsplit(url).query:
                        raise ValueError("invalid component URL")
                    checked(url, item["xz_hash"], distribution / relative)
                # Only verified bytes determine the rewritten local manifest and its checksum.
                payload = raw.replace(DIST, local + "dist/").encode()
                manifest.write_bytes(payload)
                (distribution / (name + ".sha256")).write_text(hashlib.sha256(payload).hexdigest() + "  " + name)
                env = dict(os.environ, RUSTUP_DIST_SERVER=local.rstrip("/"), RUSTUP_AUTO_INSTALL="0")
                subprocess.run(["rustup", "toolchain", "install", version, "--profile", "minimal", "--no-self-update",
                                "--target", ",".join(targets)], env=env, check=True)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    import sys
    install(sys.argv[1])
