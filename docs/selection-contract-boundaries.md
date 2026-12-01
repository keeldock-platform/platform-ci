# Remaining selection protocol boundaries

These workflows remain unchanged. Their current protocols reject the proposed
selection-bearing records; they do not silently run a selected subset. The
source-free experiments are executable in `kit/ci/test_selection_boundaries.py`.
They are refusal evidence, not an implemented protocol migration or admission.

## Windows source admission and its three reusable roles

The caller is `windows-source-admission.yml`; the reusable roles are
`lane-h-linux-fetch-encrypt.yml`, `lane-h-windows-receiver.yml` and
`lane-h-capsule-attester.yml`. `role_signer.PINNED_WORKFLOW_SHA256` binds each
workflow's exact reviewed bytes. Role certificates additionally bind the caller,
control commit, workflow ref, run/attempt, role and receiver key record. Both
independent Windows receivers must agree on the full candidate source capsule.

Attempted extension: add diagnostic scope and a selection digest to a schema-2
Linux subject, then carry the same digest in the encrypted manifest. The existing
signed-subject decoder rejects both the extra-field v1 and proposed v2 subjects.
The capsule manifest is an exact eight-key canonical CBOR map in Python and C#;
adding key 9 for the selection is refused by both decoder designs. The PowerShell
worker further accepts only the trusted 15/18-gate plans, including its required
stepped Node gate. Partial Cargo commands cannot be substituted into this plan
without changing its full-workload identity.

A safe migration needs a separately versioned capsule-manifest domain and
cross-language vectors, Python/C# encoders and decoders, role-signed selection
bindings, both receiver comparisons, a private-map resolver after capsule/tree
verification, a distinct LPAC diagnostic gate-plan/receipt type, and an admission
consumer that rejects that type. Accepting unknown signed fields or reducing the
existing full gate count would weaken the current guarantees; this branch does
neither. A Python-only request-schema extension is insufficient because the
native receiver would still reject or fail to authenticate that selection. No
new native crypto protocol or full-admission identity is claimed here.

## Encrypted development lane

`devlane-encrypted.yml` authenticates an existing producer-supplied bundle. The
outer AES-GCM AAD binds one platform, profile, control commit and fetch digest;
its exact field set rejects a new selection digest or scope. Inner schemas 1/2
are also closed. The core Rust profile fixes a reviewed candidate/baseline source
projection, file counts and manifest/lock/map hashes. It is not a current full
source lease that can fetch an extra private diagnostic map on demand.

Attempted extension: add the selection digest to the outer authenticated binding
and introduce an inner diagnostic schema 3. Both are refused by the current
producer/consumer contracts. Passing selection only outside that envelope would
let public inputs override the authenticated profile. A safe migration requires
a new producer-created bundle/AAD revision, a reviewed source projection that
includes the private diagnostic map, updated worker profiles and accepted receipt
schemas. Existing ciphertext, approved source projection and profile evidence
remain unchanged; there is no unbound public override.

## Rust format return

`core-rust-format-return.yml` returns only a bounded patch over reviewed Rust
paths. The collector independently verifies that it is the permitted formatting
change before release. The v2 request attempt explicitly refuses `rust_patch`
with a selection digest. Running arbitrary Cargo tests under this patch profile
would not yield the promised reviewed patch evidence. Selected tests are offered
by `core-build-diagnostic-return.yml` instead, with its own one-use request and
AAD v2. The format workflow's operation and defaults remain unchanged.

## External source workflow

`source-ci.yml` delegates acquisition, execution and admission to the pinned
ci-kit reusable workflow at `fbb9cebaa6eb0b8605fd6a08fb8b8d86d3134303`.
The reviewed public upstream `workflow_call` API accepts `platforms`, `selector`
and `request_digest`, but no `tests` or diagnostic scope. Adding `tests` to the
caller cannot bind or resolve it inside that upstream acquisition boundary;
forwarding it as an undeclared input is rejected by GitHub. Reusing `selector`
would change the existing canonical request digest and its downstream admission
meaning. This needs an independently reviewed upstream request API and pin
update, rather than a local input that is ignored or bypasses the trusted caller.
The separately authorised ci-kit helper-test pin in `core-three-platform` does
not alter this older reusable workflow's public API.
