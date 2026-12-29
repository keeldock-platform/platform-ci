# App builds and tests

The `app-*` manual workflows use standard public runners and default to the made-up source.
Ordinary captured output is sealed for the coordinator and retained for one day. Public output
contains fixed codes, counts, ordinal program ids, whole batch seconds and ciphertext sizes.
That metadata reveals workload shape and approximate performance; it is part of the review.
`kit/app/why.py RUN` opens results locally; `kit/app/dry_run.py FOLDER` checks the made-up driver.

## Owner gates before real source

Private runs require both original and triggering actors to have the fixed numeric owner id,
including reruns. A separate trusted Core acquisition job reuses the existing main-only `source-read-core`
environment and its registered Core map and root token; build jobs receive only encrypted source. A separate trusted Linux acquisition job reuses
`source-read` and its App key to mint a short-lived, contents-read token for one registered
repository only; it confirms revocation before uploading an age-encrypted Git bundle. Neither source credential enters a build job. Missing repository coverage stops with a fixed public-safe line. Existing
credentials and environment settings are reused in place; no new secret entry is required.
Each build job publishes only an ephemeral age recipient bound to the current run, attempt,
control SHA, system and part before executing source. The immutable same-run source artifact is
encrypted to those recipients. Its manifest and source names remain encrypted. This composition
uses the existing Git-bundle/age acquisition primitives, not the separate attested Windows protocol.
Mobile private source remains refused until a later reviewed change. A workflow cannot verify
owner-only environment management from inside its own job.
The environment variable `APP_SOURCE_RISK_ACCEPTED` must remain unset until the owner sets it to
`accepted-v1` after accepting the risk below. It is not a dispatch input. The owner also sets
`APP_PUBLIC_PROOF` to `reviewed-v1` only after independently inspecting a source-free hosted round
on the selected desktop systems, including logs, annotations, rendered summaries, upload failures, artifact and
cache metadata. No hosted round has been qualified by the local dry run.
The owner-reviewed variable `APP_SOURCE_CENSUS` must contain each system's exact full program count and
SHA256 census digest from a source-local metadata inspection; execution refuses absent or different
censuses. An unresolved workspace aborts ordinal assignment so it cannot shift program identities.

## A risk that remains

There is no confinement inside the job. A hostile dependency, build script, macro or test has
network and administrator access, can send source out, recover tokens from runner memory/files,
modify trusted scripts or encryption recipients, find original Actions command files, and publish
plaintext through logs, summaries, annotations, artifacts or other network destinations.
An environment allowlist and fresh runner do not stop this. Dependency review is not implemented
by this driver. The owner must explicitly accept all these channels before real-source execution;
this repository does not resolve that decision or claim confidentiality against hostile code.

## Tools and recovery

No apt or floating Java installer runs here. Rust toolchains and targets are installed by
`install_rust.py` through a temporary local mirror: checked-in exact-version manifest hashes anchor
every component archive hash, and each archive is verified before rustup can read it. Native packages,
Java, Android NDK and Gradle must already exist on the hosted image; missing prerequisites fail.
Age archives use checked-in SHA256 digests; nextest uses a commit-pinned installer with its reviewed
hash manifest and no fallback. Cargo registry downloads are checked against the committed lockfile.
Phone source settings supply their actual native build/test commands; no emulator qualification is
claimed. Installed runner tools are part of the hosted image trust, not newly downloaded by the job.

Every batch has its own seal/upload boundary, including batches after 24. More than 32 batches per
part is refused before execution; increase job parts. Completed uploaded parts survive later
cancel/crash; the active incomplete batch can be unavailable. Total machine loss before upload,
GitHub upload outage, or a filesystem that cannot write even after releasing the reserve can lose
the current part: `SEAL-FAILED` says so and cannot promise otherwise. Capture overflow and I/O errors
fail closed as `CAPTURE-INCOMPLETE`, preserving a bounded tail rather than claiming full diagnostics.
The source-free regression job replaces trust-boundary assertions tied to retired workflow names;
legacy bootstrap tests remain available for their original entry points.

Desktop defaults select the official fast profile and its query feature where declared, and the
root and UI workspaces when present. An absent required query feature refuses private execution;
older revisions are not silently treated as current feature coverage. Standalone fuzz/probe
workspaces require an explicit source-local workspace selection.

Report stages keep the exact ASCII summary payload, its SHA256 and write/readback status in the
sealed diagnostic part. The local reader verifies the bytes and closed vocabulary; a missing,
altered or unfinished receipt refuses that part. Older parts without receipts stay explicitly
older evidence. This checks trusted writer output without a browser, not GitHub's rendered page
or a hostile administrator's later edits; unavailable rendered summaries remain missing public
proof rather than silently passing.

Private Linux/Windows case selection comes only from .ci-app-cases.json read with git show at
each fetched source SHA, before project execution. Schema 1 contains systems.linux/windows arrays
of folder/package/kind/target and cases arrays of name/reason (new, changed, earlier-failed).
Both source files are mandatory, even for a source with an explicitly empty list; the combined
selection must be nonempty. Names remain in source and sealed diagnostics, never public inputs,
variables or names. Full partitions are mandatory; ordinal narrowing is refused. Nextest programs
use native -- --exact filters, include explicitly selected ignored cases, and reconcile JUnit
names/counts with the list; missing, extra, duplicate or skipped cases fail. Long lists are split
into bounded native-filter calls and a later pass cannot erase an earlier failure. Unselected
programs are explicitly excluded; the full census stays intact and separate case counts are
reported. Selected doctest/custom-harness programs are refused before any build until an exact
case/receipt contract for that runner is reviewed. macOS keeps the full set.

Before dispatching a made-up trial, run `python3 -B kit/app/check_pins.py --made-up`
locally. This Git-only preflight checks every input set without compiling or contacting a
network. Fixture overlays preserve the original dependency commit in source history.
Before a private dispatch, the closure/census preparation must call `check_pins.verify`
on clean closed source checkouts, their registered URLs and exact tips, in both directions.
Every registered cross-source lockfile pin must exist and be an ancestor of its supplied
tip, so the prerequisite-free bundle actually contains it. A local loose object is not enough.
This is separate from confirming that the closed tips are published and the stored readers
can access them; local object checks cannot establish either remote fact. Receiving jobs
also check all registered lockfile pins before any project preparation or build.

Live artifact listings can change while other jobs upload. The handoff retries an incomplete
whole listing at most five times and never consumes partial results; a persistent mismatch
or missing expected artifact still fails. Private diagnostic logs keep count observations.
Exact artifact run binding and single-entry ZIP checks continue to reject unexpected files.
