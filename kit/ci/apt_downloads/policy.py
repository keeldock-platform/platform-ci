"""Keep archive signatures/pockets intact; replace only Ubuntu regional archive URIs."""
from pathlib import Path
import re

CONFIG = ('Acquire::Retries "5";\nAcquire::http::Timeout "20";\n'
          'Acquire::https::Timeout "20";\nAPT::Update::Error-Mode "any";\n')
ARCHIVES = ("https://azure.archive.ubuntu.com/ubuntu", "https://archive.ubuntu.com/ubuntu")
UBUNTU_MIRROR_LIST = r"(?<!\S)mirror\+file:(?:/|///)etc/apt/apt-mirrors\.txt(?=\s|$)"
UBUNTU_ARCHIVE = r"https?://(?:[a-z0-9-]+\.)*archive\.ubuntu\.com/ubuntu"


def sources(text, fallback=False, delegated_archive=False):
    # Keep explicit Debian/security/ports URIs, signing keys and distribution pockets.
    archive = ARCHIVES[int(fallback)]
    if delegated_archive:
        text = re.sub(UBUNTU_MIRROR_LIST, archive, text)
    return re.sub(UBUNTU_ARCHIVE + r"(?=[/\s]|$)",
                  archive, text)


def archive_mirror_list(root):
    path = root / "apt-mirrors.txt"
    if path.is_symlink() or not path.is_file():
        raise ValueError("mirror-list-file")
    with path.open("rb") as source:
        data = source.read(65537)
    if len(data) > 65536:
        raise ValueError("mirror-list-size")
    lines = data.decode("utf-8").splitlines()
    if len(lines) > 256:
        raise ValueError("mirror-list-size")
    urls = [line.split()[0] for line in lines
            if line.strip() and not line.lstrip().startswith("#")]
    return archive_origins(urls)


def archive_origins(urls):
    if not urls:
        raise ValueError("mirror-list-empty")
    archives = [bool(re.fullmatch(UBUNTU_ARCHIVE + r"/?", url)) for url in urls]
    if any(archives) and all(archive or re.fullmatch(
            r"https?://security\.ubuntu\.com/ubuntu/?", url)
            for archive, url in zip(archives, urls)):
        return True
    preserved = (r"https?://ports\.ubuntu\.com/ubuntu-ports/?",
                 r"https?://security\.ubuntu\.com/ubuntu/?",
                 r"https?://deb\.debian\.org/debian(?:-security)?/?")
    if any(all(re.fullmatch(pattern, url) for url in urls) for pattern in preserved):
        return False
    raise ValueError("mirror-list-origin")


def configure(root=Path("/etc/apt"), fallback=False):
    (root / "apt.conf.d").mkdir(parents=True, exist_ok=True)
    (root / "apt.conf.d/80-ci-downloads").write_text(CONFIG)
    paths = [root / "sources.list", *sorted((root / "sources.list.d").glob("*.list")),
             *sorted((root / "sources.list.d").glob("*.sources"))]
    for path in paths:
        if path.is_file():
            text = path.read_text()
            delegated = bool(re.search(UBUNTU_MIRROR_LIST, text)) and archive_mirror_list(root)
            updated = sources(text, fallback, delegated)
            if text != updated:
                path.write_text(updated)
