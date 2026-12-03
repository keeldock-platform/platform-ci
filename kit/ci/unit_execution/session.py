"""Composition adapter to the existing acquisition, capture, sealing and cleanup owners."""

from dataclasses import dataclass, field

from kit.ci.unit_results.manifest import canonical, validate


@dataclass(frozen=True, repr=False)
class Fence:
    """Trusted supervisor snapshot; never reconstructed from a descriptor or job output."""

    identity: dict
    manifest_sha256: str
    platform: str
    boundary: str
    credentials_disposed: bool
    cache_mode: str = "none"
    active: bool = True


@dataclass(repr=False)
class Session:
    """Prepared source-job owners; callers acquire their own source and authenticate the plan.

    owner is the existing three_platform module. fence reads the coordinator's current dispatch
    authority; provision is trusted control policy accepting only the closed profile set.
    This adapter does not grant a runner, credential, network or release capability.
    """

    owner: object
    capture: object
    directory: object
    project: object
    lease: object
    fence: object
    provision: object
    source_mode: bool = True
    request: object = field(default=None, init=False)
    sealed: bool = field(default=False, init=False)
    closed: bool = field(default=False, init=False)

    def authorize(self, request):
        if self.request is not None or self.source_mode and self.lease is None:
            raise ValueError("unit-session-reuse")
        data = validate(request.manifest, request.identity, request.digest)
        self.request = (data["identity"], request.digest, request.platform)
        self.current()

    def current(self):
        snapshot = self.fence()
        if type(snapshot) is not Fence or self.request is None:
            raise ValueError("unit-dispatch-fence")
        identity, digest, platform = self.request
        baseline = "hardened-reviewed-build" if platform.startswith("macos-") else "accepted"
        if (snapshot.identity != identity or snapshot.manifest_sha256 != digest
                or snapshot.platform != platform or snapshot.active is not True
                or snapshot.credentials_disposed is not True or snapshot.cache_mode != "none"
                or snapshot.boundary != baseline):
            raise ValueError("unit-dispatch-fence")

    def prepare(self, profiles):
        self.current()
        self.provision(profiles)
        self.current()

    def close_authority(self):
        if self.lease is not None:
            self.lease.close()
        elif self.source_mode:
            raise ValueError("unit-source-lease")
        self.closed = True

    def seal(self, outcomes):
        if not self.closed or self.request is None:
            raise ValueError("unit-finalizer")
        identity, digest, _ = self.request
        binding = dict(identity=identity, manifest_sha256=digest, outcomes=outcomes)
        raw = canonical(binding)
        self.owner.write(self.capture.directory / "unit-execution.json", raw.decode("ascii"))
        self.owner.seal(self.capture, self.directory, self.owner.RECIPIENT,
                        dict(identity=identity, manifest_sha256=digest))
        self.sealed = True

    def cleanup(self):
        self.owner.cleanup_run(self.capture, self.project, self.source_mode, self.sealed)
