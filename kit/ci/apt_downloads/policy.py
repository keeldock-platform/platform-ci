"""Keep archive signatures/pockets intact; replace only Ubuntu regional archive URIs."""
from pathlib import Path
import re

CONFIG = ('Acquire::Retries "5";\nAcquire::http::Timeout "20";\n'
          'Acquire::https::Timeout "20";\nAPT::Update::Error-Mode "any";\n')
ARCHIVES = ("https://archive.ubuntu.com/ubuntu", "https://us.archive.ubuntu.com/ubuntu")


def sources(text, fallback=False):
    # Never rewrite Debian, security, ports, PPAs, signing keys or distribution pockets.
    return re.sub(r"https?://(?:[a-z0-9-]+\.)*archive\.ubuntu\.com/ubuntu(?=[/\s]|$)",
                  ARCHIVES[int(fallback)], text)


def configure(root=Path("/etc/apt"), fallback=False):
    (root / "apt.conf.d").mkdir(parents=True, exist_ok=True)
    (root / "apt.conf.d/80-ci-downloads").write_text(CONFIG)
    paths = [root / "sources.list", *sorted((root / "sources.list.d").glob("*.list")),
             *sorted((root / "sources.list.d").glob("*.sources"))]
    for path in paths:
        if path.is_file():
            text = path.read_text()
            updated = sources(text, fallback)
            if text != updated:
                path.write_text(updated)
