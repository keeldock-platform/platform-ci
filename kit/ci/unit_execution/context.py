"""Same-job acquisition and environment readback for the hosted VM unit route only."""

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import platform
import re
import shutil

from kit.ci.unit_results.manifest import canonical, validate
from .session import Fence

SOURCE_NAMES = re.compile(r"^(?:SOURCE_READ_[0-9]{2}|SOURCE_MAP|SOURCE_READER_.*|"
                          r"SYNTHETIC_SOURCE_TOKEN|CI_SYNTHETIC_SOURCE_MAP)$", re.I)
CHILD_NAMES = re.compile(r"^(?:ACTIONS_|GITHUB_|RUNNER_)|TOKEN|SECRET|PASSWORD|PRIVATE_KEY", re.I)


def hosted(owner, lease):
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or not isinstance(lease, owner.SourceLease)
            or lease.process is None or lease.process.poll() is not None):
        raise ValueError("unit-hosted-source-lease")


def credentials(environment, child):
    """Inspect names only, including empty variables; no value is formatted or returned."""
    if any(SOURCE_NAMES.match(name) for name in environment):
        raise ValueError("unit-source-credential-environment")
    if any(CHILD_NAMES.search(name) for name in child):
        raise ValueError("unit-child-credential-environment")


def venue_current(venue):
    system, architecture = platform.system(), platform.machine().lower()
    if venue in ("windows", "windows-arm"):
        allowed = ("arm64", "aarch64") if venue == "windows-arm" else ("amd64", "x86_64")
        if system != "Windows" or architecture not in allowed:
            raise ValueError("unit-venue-readback")
    elif venue in ("macos", "macos-intel", "ios"):
        allowed = ("x86_64", "amd64") if venue == "macos-intel" else ("arm64", "aarch64")
        if system != "Darwin" or architecture not in allowed:
            raise ValueError("unit-venue-readback")
    else:
        allowed = ("aarch64", "arm64") if venue == "linux-arm" else ("x86_64", "amd64")
        distributions = {"linux": "ubuntu", "linux-arm": "ubuntu", "android": "ubuntu",
                         "fedora": "fedora", "arch": "arch", "debian": "debian",
                         "opensuse": "opensuse-tumbleweed"}
        if system != "Linux" or architecture not in allowed or venue not in distributions:
            raise ValueError("unit-venue-readback")
        release = Path("/etc/os-release").read_text().splitlines()
        values = dict(line.split("=", 1) for line in release
                      if "=" in line)
        if values.get("ID", "").strip('"') != distributions[venue]:
            raise ValueError("unit-venue-readback")


@dataclass(repr=False)
class JobFence:
    """Construct only after SourceLease.acquire; no source-authored receipt supplies this proof."""

    owner: object
    capture: object
    project: Path
    request: object
    lease: object

    def record(self):
        """Seal the same-job observed boundary, including plan-only source jobs."""
        observed = dict(asdict(self()), venue=self.request.row["venue"],
                        system=platform.system(), architecture=platform.machine(),
                        image=os.environ.get("ImageOS", ""),
                        image_version=os.environ.get("ImageVersion", ""))
        self.owner.write(self.capture.directory / "unit-fence.json", canonical(observed).decode())

    def __call__(self):
        request = self.request
        validate(request.manifest, request.identity, request.digest)
        hosted(self.owner, self.lease)
        child = dict(self.owner.clean_environment(), **self.capture.environment)
        credentials(os.environ, child)
        project = self.project.absolute()
        marker = self.lease.directory / "acquired.json"
        if (project != project.resolve() or marker.is_symlink()
                or not marker.is_file() or marker.stat().st_size > 65536):
            raise ValueError("unit-acquired-root")
        acquired = json.loads(marker.read_bytes())
        if acquired != {"root": str(project), "sha": request.identity["source_sha"]}:
            raise ValueError("unit-acquired-root")
        git = Path(shutil.which("git") or "")
        if not git.is_absolute() or git.resolve().is_relative_to(project):
            raise ValueError("unit-source-tool")
        actual = self.capture.run([str(git), "--no-replace-objects", "-c", "core.fsmonitor=false",
                                   "-c", "core.hooksPath=" + os.devnull, "rev-parse", "HEAD"],
                                  project, timeout=30)
        if actual.strip() != request.identity["source_sha"].encode("ascii"):
            raise ValueError("unit-acquired-sha")
        venue_current(request.row.get("venue"))
        attached = getattr(self.capture, "seed_attached", False)
        cache_mode = "encrypted-seed-v1" if attached else "none"
        return Fence(request.identity, request.digest, request.platform,
                     "hosted-ephemeral-vm", True, cache_mode)
