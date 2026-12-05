# Dependency seed composition

This pilot is disabled. `policy.json` is the reviewed qualification gate, never cache data.
An empty policy cannot be activated by a workflow input or environment flag. Service-role,
publication and native qualification must pass before an owner reviews a policy enabling it.
Windows x64 precedes Intel Mac; other venues require both qualified pilots. Verifiers stay cold.

The one manual main-only producer fetches public registry dependencies through Cargo in a fresh
home. A private reviewed recipe has exactly `identity`, `lock` (the source-free Cargo.lock) and
`packages`. Each package has `package`, `version`, `checksum`, and sorted `features`. Every package
must be a reviewed crates.io tuple. Only checksum-verified `.crate` files enter the tar; Cargo home,
index, configuration, git dependencies, private source and compiled outputs never enter it.

OpenSSH signs age ciphertext. The official cache action transports only `seed.tar.age` and
`seed.sig` in its own empty directory. Consumers request one exact opaque key, never save, and
verify the externally pinned ciphertext size/digest and producer signature before decryption.
Standard tar preflight verifies the complete authenticated inventory before extraction. Partial
or malformed restores stop. A genuine empty miss can remain cold; ambiguous service failure stops.

`identity` remains private. Its required readbacks are `venue`, `system`, `architecture`,
`runner_image`, exact verbose `cargo` and `rustc` outputs, and `locks` (source-relative paths to
SHA-256 digests). The owner also binds reviewed host/target, SDK/CRT/libraries, profile, flags and
trust-class details and `builder_control_sha` in that identity. The restore checks source lock digests before promotion.
Cargo's pinned crates.io cache layout receives archives in a newly created Cargo home. Native
custody, layout and actual tool execution need qualification; local mock tests do not provide it.

Protected environment variable `CORE_SEED_CURRENT_POLICY` contains exact producer/consumer
repository IDs, actor IDs, triggering actor and
workflow refs, pinned allowed-signers, and per-venue current entries. An entry has epoch,
generation, opaque key, identity/recipe commitments, issue/expiry times, and exact ciphertext
digest/size. Producer entries have null digest/size until generation creation. Its proposed
pointer artifact is informational: the owner must review and pin the resulting digest outside
cache before consumers can admit it. Signature validity cannot admit an old generation.

Protected environment variables pin the reviewed control SHA and authorized run ID before secret
release. Producer also checks an opaque recipe ID. This avoids a self-referential commit hash.
The current record is independently pinned outside Git/cache to avoid a builder-SHA key cycle.
The owner provisions private recipe/identity and keys; `setup-seed-keys.sh` is owner-run only.
No real keys or environment configuration are handled by build-lane tests.

Default source-read environments remain cold. Enabling restore selects the dedicated restore
environment, which must have the existing exact source-acquisition tuple configured by the owner.
The worker does not copy credentials or alter environments. Keys are removed from parent env
before any subprocess; packaging keys never enter child env or captured argv. Detailed inventory,
commands and failures remain in existing encrypted Capture. Only fixed codes, opaque keys and
proposed public pointer fields may leave it.

The public pilot remains disabled if official service-token roles, missing-versus-denied behavior,
Windows ACLs, native extraction, bucket padding, success/failure publication or performance fail
qualification. Action token permissions alone do not prove read-only/write-only/none authority.
