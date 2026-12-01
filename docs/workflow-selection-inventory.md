# Workflow selection inventory

Reviewed against origin/main 59fd4d0ce6b53c0b4b5d1ff4263341a7538a2785.
The table covers every workflow in this repository, including reusable jobs.
Five workflows support the shared split: `core-three-platform`,
`linux-source-admission`, `core-linux-quick-return`, `macos-core-contract` and
`core-build-diagnostic-return`. Seven legacy workflows remain explicit protocol
boundaries accepted for this PR; follow-up work covers the Windows capsule and
development-bundle revisions. The other 27 workflows have no selectable private
product-test execution. The core `all` matrix and full pipeline remain unchanged;
opt-in machines and target IDs are diagnostic.

## Integration decision

### Linux execution readiness remains blocked

The Linux admission and quick-return split implementations are **unqualified**
until the caller-versus-kit policy contract is repaired in a separate reviewed
change. Both workflows still require `kit/bootstrap/test_policy_linux.py` and
`check_candidate.py`; neither check is disabled or allowed to fail. The former
runs 37 tests with one `PublicTreeError('tree-shape')`; the latter prints
`candidate-policy=refused`. The reviewer reproduced the same policy-test failure
in the exact origin/main archive. The closed scanner's kit-style inventory expects
absent `ci/policy.json` and `.github/workflows/public-policy.yml` and excludes
existing caller files plus this PR's selection modules and tests.

Resolving this requires a reviewed caller inventory/validation contract, including
all new selection files, rather than removing exact-tree checks or broadly allowing
unknown files. That policy redesign is deferred from this machine/selection lane.
The split code and source-free regression tests do not prove a functioning hosted
Linux workflow or successful defaults while these mandatory checks refuse it.
The new selection tests run as source-free local suites. Adding their direct
workflow invocations is also deferred with the caller-inventory revision: those
new paths are not currently permitted by its exact script inventory. The existing
mandatory unit commands and their failure behavior remain unchanged.

### Linux quick-return migration

`core-linux-quick-return` supports the same validated selection through its
existing no-network worker. For any nondefault selection, the owner creates a
new one-use v2 request: its canonical preimage includes `selection_sha256`, and
preflight recomputes that digest from the public event before comparing the
request ID with the protected authorised ID. Changing the IDs cannot reuse an
authorised request. The worker's schema-2 record binds the concrete selection to
the run/source/control identities; the encrypted fixed-size return carries both
the selection and its digest. The v2 authenticated encryption context binds the
same digest. Collection derives its expected context from the saved one-use
request. The existing key retirement, expiry, source verification, worker limits,
canary audit, ciphertext sizes and `admission=never` policy remain in force.
Default requests and AAD retain their exact v1 bytes. No new variable or secret
was set, and no source-mode run was dispatched. The narrow `core-ci` dependency
exception is only for the shared confined selection adapter; unrelated kit
modules and upward dependencies remain refused by the separation tests.

### Linux admission migration details

`linux-source-admission` now accepts `platforms` (`all` retains its existing Linux
arm; explicit `linux` marks diagnostic) and anonymous `tests`. Both independent
source jobs read the provider event through the shared parser after verified
source preparation. Selected Cargo commands use the existing Linux session,
offline dependency home, limits and bounded output capture. Missing/invalid maps
refuse before any selected project command. Nonempty IDs must execute nonzero
passing Rust tests; private names appear only in worker argv/captured files.

Diagnostic `gates.json` uses schema 2, binds the canonical selection to the source,
control, workflow, run and attempt, and includes a digest of that binding. The
existing exact schema-1 full gate verifier refuses it. The full verdict therefore
refuses admission even if the selected tests pass; a diagnostic run can finish
with a failing overall admission/audit conclusion, while its fixed per-test
labels report feedback. The public run title is prefixed `DIAGNOSTIC`, including
the expected-title auditor binding. Source-free selection does not acquire or
resolve private data. Default commands, gate records, verdicts and title retain
their previous values. No source dispatch has exercised this migration.

The remaining deferred source-executing workflows have distinct authenticated request,
confinement and admission contracts. They cannot safely gain a local input-only
adapter: each producer, verifier, sealed request and admission consumer must bind
the same validated selection. This lane leaves those workflows byte-identical
rather than expose an input that is ignored or can produce full-scope evidence.
Their split is **blocked, not implemented**. The concrete schema-extension experiments and remaining protocol changes are
listed in [selection-contract-boundaries.md](selection-contract-boundaries.md).
They need review before claiming universal selection.
All migrations must import `diagnostic.selection`, resolve through
`diagnostic.target_map` after verified acquisition, retain capture-only private
names, bind diagnostic scope before project execution, and refuse admission.

`desktop-tauri-smoke`, `development-feedback-smoke`, Linux/Windows confinement
proofs and `macos-reviewed-build` are source-free at this base: their names do
not imply a private core run. Appium/future-stage probes are source-inert and
explicitly non-passing, not device coverage. Reader/bootstrap jobs either do not
read content or explicitly never execute it. Their fixed safety checks cannot
be replaced with arbitrary Cargo tests.

`machines/workflows.json` is the executable inventory. `test_workflow_inventory.py`
requires complete workflow coverage and hashes every unchanged workflow's bytes.
Adding a workflow or changing a deferred workflow requires a fresh classification
and review; the hash is default-preservation evidence, not security admission.

### Encrypted build-diagnostic migration

`core-build-diagnostic-return` supports the shared split on its existing Mac
worker. A nondefault selection requires a new v2 one-use request whose canonical
preimage binds the shared selection digest. Settings, the producer and publisher
recompute it from the provider event. The same digest is authenticated in return
AAD v2, producer/auditor receipts and local collection context. Changed IDs cannot
reuse the request or decrypt under the original context. Defaults retain v1 bytes.

Selected tests retain offline execution, UID isolation, command limits, descendant
census and cleanup. The encrypted schema-2 payload records only the bound
selection and outcomes, marked `admission=never`; it cannot be interpreted as the
fixed full-build gate receipt. The run title is `DIAGNOSTIC` and both live and
post-run history validators require the same title. No source dispatch tested it.

### Mac contract migration

`macos-core-contract` validates the same inputs and retains its reviewed UID
worker, offline dependency preparation, command timeout, descendant census,
network observation, credential revocation and cleanup. Only the fixed inert
`ci/diagnostic-targets.json` file is additionally permitted in the verified
snapshot. Anonymous targets resolve after signature and source validation;
commands use absolute verified manifest paths. Invalid maps stop before execution.

Diagnostic receipts bind source/control/run/attempt/workflow, canonical selection,
runner image, repository identity and reviewed diff. Their distinct
`KD-CORE-DIAGNOSTIC` publication prefix carries only anonymous IDs and counts.
The bounded publisher validates this receipt against the provider event and
protected metadata in an isolated trusted child. The full-contract auditor refuses
this identity, so selected runs cannot supply admission evidence. Default full
commands and v1 receipts retain their previous values. This migration has only
source-free tests, not a source-mode dispatch.

## Workflow-by-workflow assessment

| Workflow | Decision | Implementation / identity allowlist | Integration needed / risk |
| --- | --- | --- | --- |
| appium-ci.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| attestation-probe.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| baselines-prepare.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| capsule-vectors.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| ci-future-stages.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| core-build-diagnostic-return.yml | supported | selection/feedback.py + reviewed Mac worker and one-use feedback request; PROFILE_BY_KIND binds exact workflow, producer, auditor and one-use request | Request v2, selection digest, encrypted AAD v2 and receipt collection implemented; Selection changes require a new one-use request; diagnostic-only payload never admits source |
| core-dependency-checks.yml | not-applicable | linux_source_build.py dependency-preflight and fixed scanners; Core reusable caller identity or public main/untrusted; protected read environments | No selectable product test suite: scans committed dependency inputs only; Unit-test IDs cannot substitute for dependency security checks |
| core-linux-quick-return.yml | implemented; UNQUALIFIED | selection/quick.py + existing one-use request and quick envelope; Untrusted workflow; protected request ID binds v2 selection digest and source/control | Shared parser, no-network worker, request v2 and encrypted AAD v2 implemented; Default v1 bytes remain unchanged; selected runs require a newly authorised v2 request |
| core-rust-format-return.yml | blocked | macos_feedback_producer.py + feedback_request.py; PROFILE_BY_KIND binds exact workflow, producer, auditor and one-use request | Keep the reviewed whitespace-patch profile; selected Cargo tests use the separate migrated build-diagnostic return; A test result cannot satisfy the format collector guarantee that only a reviewed-path whitespace patch is released |
| core-three-platform.yml | supported | kit/ci/three_platform.py + trusted_acquisition.go; Exact core-three-platform workflow on main; source-read-core bindings | Shared selection and private map; default run selects all twelve machines (native, serial macOS and digest-pinned distribution jobs sharing trusted steps) and admits only through the all-machines roll-up; Source execution and mobile product smoke require separate authorised evidence |
| desktop-tauri-smoke.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| development-feedback-smoke.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| devlane-encrypted.yml | blocked | kit/devlane bundle.py + fetch.py + profiles.py + public_audit.py; devlane-encrypted main; authenticated bundle binds platform/profile/control | Producer-created AAD/inner-schema revision and reviewed source projection containing the private target map; Public selection cannot override the authenticated platform/profile or fixed candidate/baseline source projection |
| devlane-synthetic.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| lane-h-capsule-attester.yml | blocked | LPAC receiver + source handoff + role_signer.py; windows-source-admission ref, role identities and capsule bindings | Version signed role subject and Python/C# capsule CBOR manifest, then add a distinct LPAC diagnostic plan and admission refusal; Python-only schema extension fails native decoding; accepting unknown fields or lowering full 15/18-gate count weakens authenticated full-workload identity |
| lane-h-linux-fetch-encrypt.yml | blocked | LPAC receiver + source handoff + role_signer.py; windows-source-admission ref, role identities and capsule bindings | Version signed role subject and Python/C# capsule CBOR manifest, then add a distinct LPAC diagnostic plan and admission refusal; Python-only schema extension fails native decoding; accepting unknown fields or lowering full 15/18-gate count weakens authenticated full-workload identity |
| lane-h-windows-receiver.yml | blocked | LPAC receiver + source handoff + role_signer.py; windows-source-admission ref, role identities and capsule bindings | Version signed role subject and Python/C# capsule CBOR manifest, then add a distinct LPAC diagnostic plan and admission refusal; Python-only schema extension fails native decoding; accepting unknown fields or lowering full 15/18-gate count weakens authenticated full-workload identity |
| linux-confinement-diagnostic.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| linux-confinement.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| linux-source-admission.yml | implemented; UNQUALIFIED | selection/linux.py + existing Linux no-network worker; Existing admission main/untrusted identities; provider event bound in schema 2 | Anonymous IDs resolve after verified preparation; fixed worker/capture remain; Diagnostic record is deliberately refused by full verdict and admission audit |
| macos-cache-proof.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| macos-capability.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| macos-core-bootstrap.yml | not-applicable | macos_core_bootstrap.py / macos_source_reader.py + public audit; macos_public_audit source-reader configuration, fixed workflow/ref/settings | Token/lease/signature probe only; source-execution=not-run, no product test suite; Adding Cargo execution would cross an explicitly non-executing credential boundary |
| macos-core-contract.yml | supported | selection/macos.py + existing reviewed Mac child and publication validator; CORE_CONTRACT_WORKFLOW_PATH, main-only reviewed candidate/base | Shared selection, verified inert map, worker census and schema-2 diagnostic receipts implemented; Diagnostic publication identity is refused by the full-contract auditor; default receipts remain v1 |
| macos-reviewed-build.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| macos-rules-bootstrap.yml | not-applicable | Rules-source bootstrap and credential scope probes; rules-source-read; source-reader configuration binds separate rules concern | Not a core-source execution workflow and no selectable product tests; Core target-map resolver must not be applied to the rules source concern |
| macos-rules-reader-preflight.yml | not-applicable | Rules-source bootstrap and credential scope probes; rules-source-read; source-reader configuration binds separate rules concern | Not a core-source execution workflow and no selectable product tests; Core target-map resolver must not be applied to the rules source concern |
| macos-rust-toolchain-smoke.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| macos-source-reader-preflight.yml | not-applicable | macos_core_bootstrap.py / macos_source_reader.py + public audit; macos_public_audit source-reader configuration, fixed workflow/ref/settings | Token/lease/signature probe only; source-execution=not-run, no product test suite; Adding Cargo execution would cross an explicitly non-executing credential boundary |
| node-lock-smoke.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| performance-shadow.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| pr-lint.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| source-ci.yml | blocked | ci-kit validate.yml pinned at fbb9cebaa6eb0b8605fd6a08fb8b8d86d3134303; External pinned request API validates request_digest, selector and platforms | Review upstream ci-kit workflow_call/request API and admission schema before changing the immutable reusable-workflow pin; Pinned upstream has no tests/scope input; local forwarding is rejected or ignored and cannot bind selection inside verified acquisition |
| windows-attestation-permission-probe.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| windows-confinement-diagnostic.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| windows-confinement.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| windows-handoff-synthetic.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| windows-native-preflight.yml | not-applicable | Public control, synthetic fixture or source-inert inventory probe; Existing fixed workflow/caller guards; no private source acquisition | No private product tests to select; existing public fixture proof remains unchanged; Synthetic green never establishes private-source coverage |
| windows-source-admission.yml | blocked | LPAC receiver + source handoff + role_signer.py; windows-source-admission ref, role identities and capsule bindings | Version signed role subject and Python/C# capsule CBOR manifest, then add a distinct LPAC diagnostic plan and admission refusal; Python-only schema extension fails native decoding; accepting unknown fields or lowering full 15/18-gate count weakens authenticated full-workload identity |
