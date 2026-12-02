# Three-platform validation

`core-three-platform.yml` has separate credential-free synthetic and main-only
source jobs. Pushes run only synthetic fixtures. Manual source dispatch requires
`mode=source`, full source/base SHAs, an exact main branch ref and the
`source-read-core` environment. No source dispatch is authorized by synthetic green.

Manual `mode=source` dispatch also accepts two optional inputs on every platform:

- `platforms`: `all` (default), or comma-separated `linux`, `windows`, `macos` in any
  order, with no duplicates or spaces. Only selected runners enter the source matrix.
- `tests`: empty (default), or up to ten distinct comma-separated anonymous IDs
  matching `t[0-9]{2}`, for example `t01,t07`. No whitespace or descriptive IDs.
  Dispatch values and API metadata are public: never enter
  crate names, test names or other private text into this input, including invalid input.

The private source commit must contain `ci/diagnostic-targets.json`. This file is never
copied into the public control repository. After verified acquisition succeeds, the
trusted wrapper reads it as bounded data inside fixed-label stage handling, before any
selected project command runs. Missing/invalid maps and unknown IDs fail closed, retain
source cleanup and encrypted sealing, and publish no private error detail.

Private map schema (UTF-8 JSON, at most 65,536 bytes):

| Field | Exact requirement |
| --- | --- |
| Root | Exactly `schema_version` and `targets`; duplicate JSON keys at any depth refuse. |
| `schema_version` | Integer `1` (booleans refuse). |
| `targets` | Object with 1–100 distinct keys matching `t[0-9]{2}`. |
| Every entry | Exactly `workspace`, `crate`, `kind`, plus `name` only when kind is `test`. |
| `workspace` | Exactly `root` or `runtime`. |
| `crate` | String matching `[a-z0-9][a-z0-9_-]{0,63}`. |
| `kind` | Exactly `package`, `lib` or `test`. |
| `name` | Required only for `test`; string matching `[a-z0-9_]{1,64}`. |

All entries are validated, including unselected entries. No command strings, argv,
paths, additional options or unknown fields are allowed. `package` selects the Cargo
package default, `lib` adds `--lib`, and `test` adds only `--test name`. Unknown-ID
exceptions identify only the anonymous ID; other map errors are fixed refusal codes.
The fixed file and its `ci` parent must be ordinary non-linked, non-reparse paths in
the verified checkout; the opened regular file is checked against its original identity.
No mapping is read on a default full run or before successful acquisition.

The credential-free `source-selection` job reads the bounded provider event file,
so even rejected input is never copied into a step env preamble. It validates both
inputs before publishing
the runner matrix. The trusted Python wrapper validates them again before acquiring
source. It constructs argument lists and never evaluates shell text. Invalid inputs
fail closed with fixed public refusal labels. Parser, workflow inventory and execution
regressions live in `kit/ci/test_diagnostic.py`.

With `tests` set, the source path acquires and verifies source as usual, installs the
fixed native Rust toolchain, then runs only the selected tests as
`cargo +1.99.1 test --locked --no-fail-fast -p crate [--lib | --test name]` in the
selected workspace. Node setup and npm installs, fmt/check/clippy, browser provisioning
and all UI/browser stages are skipped. Linux retains the fixed native desktop link
prerequisites; it does not install wasm-bindgen, wasm32 std or Playwright. Captured test
output must report nonzero passing tests, and any failing target fails the job.
Targets after an ordinary test failure still run; failed acquisition or trusted-helper
preparation blocks target execution. Source authority and lease cleanup are unchanged.

Any selected tests or fewer than all twelve machines make the run **DIAGNOSTIC**. Source
job names and job summaries say so; the encrypted manifest binding records
`scope: diagnostic`, canonical `platforms`, anonymous `target_ids` and resolved
structured `targets` (workspace, crate,
argument list). The default is `scope: full`, all twelve machines (see "Default run:
all twelve machines") and an empty target list. A platform-only subset, including the
explicit `linux,windows,macos` value, still runs each selected machine's full pipeline
but is DIAGNOSTIC and never admits. The binding also records the anonymous `machine`
identifier of the job that produced it.

Diagnostic success is partial feedback and must never qualify or promote a candidate;
the official full run remains required. The branch promotion and encrypted devlane
auditors consume their own distinct workflows and evidence, not these sealed manifests.
There is currently no automated consumer of the three-platform encrypted manifest.
`diagnostic.audit.require_full_manifest` provides a fail-closed scope guard for a
decrypted manifest; it refuses diagnostic, missing-scope and inconsistent scope
fields and is necessary, but insufficient, for admission. The guard checks scope and stages only; it does not authenticate the manifest, so a consumer
must also verify the provider, workflow, control, source, base, kit, map and run identities.
Any future admission
consumer must use that guard (and `require_full_admission`, which requires exactly one
fully passing manifest per machine: every stage that machine's complete source run records
must be present and PASS; a missing, skipped, failed or unknown stage refuses) and require `scope == full`, all twelve machines,
empty target IDs/targets and every existing full-stage result; missing scope or diagnostic scope
must refuse admission. No secret, environment, permission or approval binding changes.
Synthetic publication observers use `diagnostic.audit.require_synthetic_job_inventory`
to validate exactly the active synthetic jobs for the selection and every skipped job
(source selection, the source machine jobs, the admission roll-up and unselected
synthetic jobs). GitHub returns a skipped matrix job's unevaluated name expression;
only the exact reviewed expressions are accepted, and only with a skipped conclusion,
no runner and no steps. Historical pre-twelve-machine inventories are no longer accepted.

The dispatch-input trust boundary is public anonymous IDs → trusted Python parser →
verified private map → captured Cargo argv. Source credentials still reach only the
acquisition bridge.
The scope and inventory guards have positive and refusal cases in `test_diagnostic.py`.

| Threat | Control retained or added |
| --- | --- |
| Spoofing | Main, actor, SHA, source-map and signer checks stay mandatory. |
| Tampering | Fixed runner list, bounded target grammar, argv lists and explicit scope guard. |
| Repudiation | Encrypted run identities and canonical selection. |
| Disclosure | Anonymous IDs in dispatch; no raw input env; names stay in encrypted capture. |
| Denial of service | Ten targets maximum, bounded input lengths and existing deadlines. |
| Elevation | No new credentials, permission or environment; failed trusted setup blocks targets. |

Independent security review and owner approval precede merge. The owner must set
these environment variables after merge, using the reviewed final identities:

- `CORE_THREE_PLATFORM_CONTROL_SHA`: merged public control commit.
- `CORE_THREE_PLATFORM_SOURCE_SHA`: approved private candidate commit.
- `CORE_THREE_PLATFORM_BASE_SHA`: current admitted branch commit.
- `CORE_THREE_PLATFORM_SOURCE_MAP_SHA256`: SHA-256 of the exact secret map bytes.
- `CORE_THREE_PLATFORM_ACTOR`: approved actor and triggering actor.

Existing environment secrets `SOURCE_MAP` and `SOURCE_READ_01` are received only
by the source execution step. Keep the environment's exact-main branch policy.
The credential selects one repository with Contents read and Metadata read only;
the security design calls for 30-day expiry. Never copy token values into source,
arguments, public logs or reports.

The source-free bridge compiles inside the immutable CI kit module, directly
using its maintained acquisition API, source-map parser, credential protocol,
repository identity verifier and current signer/revocation verifier. It refuses
compositions: this run is exactly one source. The bridge retains ownership of the
checkout until stdin closes, then calls the maintained checkout cleanup. All
Git/process output remains captured. Source credentials are removed from the
parent environment before any helper/project child is started and are passed
only to the acquisition bridge. This is output hygiene, not hostile-code isolation.

Bridge stderr contains fixed refusal codes only inside redirected, sealed capture.
Admission codes distinguish repository/event/ref/workflow identity, the three SHA
bindings, map digest/parse/source count and state/kit paths. Later codes identify
capture/tool setup, repository client/identity, signature policy, composition,
acquisition, ready-file publication and lease cleanup. Raw dynamic errors and
environment values are never interpolated into the bridge's stderr message.
Callback codes survive the maintained acquisition API's generic refusal return;
its original failure remains wrapped, and admission decisions are unchanged.
`SIGNATURE_POLICY` identifies the maintained verifier callback as a whole; its
internal policy errors remain generic. Inspect retained Git attempts in the sealed
`trusted-acquisition` directory to narrow a failure within that verifier.

The bridge's credential-free exit-1 invocation during helper preparation is an
intentional negative control, labeled `bridge-negative-control` in the manifest.
It is separate from the actual `trusted-acquisition-lease` record, which names its
`lease.stdout`/`lease.stderr` streams and records exit and elapsed time. A short
negative-control duration cannot establish the duration or phase of the lease.
Only fixed stage PASS/FAIL labels remain public; reason codes are not printed there.

The pinned acquisition test uses three POSIX-only absolute fixture paths. A
digest-checked test-only portability correction replaces those paths with
`filepath.Join` before running the complete acquisition/process tests. Every
assertion remains enabled. The original test bytes are restored and checked
before building the bridge; no maintained acquisition implementation is patched.
Retire this correction when a reviewed kit revision fixes its fixtures upstream.

Helper preparation also runs the maintained verifier package tests. On Windows,
a throwaway signed two-commit fixture exercises the exact pinned signature policy,
approved Git/SSH paths and ACL checks with both default and dedicated temporary
roots. A fresh bounded report must bind the expected kit commit and pass every
fixed check; details and retained Git attempts stay in sealed capture. The signing
key, fixture source and test-only probe are removed before helper completion.
The kit's regression covers inherited Windows servicing-authority ACEs alongside
negative cases for unrelated service and user mutation grants.

Windows capture children receive the approved fixed `C:\Windows` SystemRoot/windir
and `C:\ProgramData` ProgramData values. The pinned kit also supplies the fixed
ProgramData value through its own environment filter; Win32-OpenSSH needs it
before normal argument handling. Credentials, agent sockets and Git debug/auth
hooks remain excluded. The native System32 signature tool and signer policy stay
in use.

Root/runtime Rust use the fixed toolchain, locked workspaces and native tests.
Node installs are locked with lifecycle scripts disabled. The private package
manifests select the requested three UI scopes without publishing their paths.
Full unit suites run with two workers and must report nonzero executed tests.
Windows additionally discovers and runs the required lease and snapshot-hold
native cases with nonzero result checks. Linux runs the browser qualification
profile with fresh bounded JSON-reporter output. Every configured project,
including Chromium, Firefox and WebKit, must execute a nonzero passing result;
any failed attempt, skipped-only project, malformed/missing report or absent
profile refuses completion. An incomplete profile or missing genuine assets/approved
origin fails; no origin, Wasm loader or substitute evidence is fabricated.

Linux provisions Rust 1.99.1 plus wasm32 std, locked wasm-bindgen-cli 0.2.130,
and Playwright 1.65.1 with Chromium/Firefox/WebKit system dependencies in a
separate step without source credentials. The step captures both streams before
starting any command and seals provisioning failures through the same uploader.
Ubuntu also installs the fixed apt package names in the
[Tauri v2 prerequisites](https://v2.tauri.app/start/prerequisites/), with explicit
GTK3, Soup3, JavaScriptCore and pkg-config development dependencies for desktop
workspace checks. A pkg-config check verifies GLib/GTK/WebKit/Soup/JSC discovery
before provisioning is admitted. Apt output stays captured and sealed.

Default matrix apt jobs use five file retries and 20-second HTTP/HTTPS connection
and idle timeouts, including Debian bootstrap. Ubuntu regional archive URIs are
replaced with the official archive; one bounded fallback uses the official US
archive. Debian, Ubuntu ports/security sources, signed-by keys and release pockets
remain intact. Both apt attempts must finish within the shared bounded budget;
an exhausted attempt never writes a provisioning receipt. Playwright's fixed,
lock-installed CLI uses the same policy and at most one fully cleaned-up timeout
fallback. Private-source execution has no new privileged wrapper.

Fixed public apt/Playwright installers run under a Linux root subreaper. On timeout
it kills and reaps its children, including adopted double-fork/session-changing
descendants, using pidfds to avoid signalling reused PIDs. The outer capture retains
the stream readers until EOF and requires confirmed cleanup. An unsuccessful
cleanup stops provisioning rather than retrying or issuing a success receipt.
The native hosted helper proof times out a root session-changing, TERM-ignoring
child and requires its exit, cleanup_complete=true and joined readers.
A receipt binds completion to this control SHA, OS, run and attempt. Tools and
browser binaries use job-local public cache roots; no cache is restored or saved.

After acquisition authority has been removed, root and runtime npm installs run,
then locked Cargo inputs for both native workspaces and runtime wasm32 are fetched
into a separate disposable Cargo home. Cargo execution is offline thereafter.
Only the bindgen bin directory is added to PATH. Linux resets the generated
qualification directory on every run, captures the genuine build module separately,
then invokes the runtime-owned Playwright CLI with the qualification config and
JSON reporter. This preserves the run entry point build/test sequence without
mixing build stdout into reporter JSON. The reviewed profile owns the server at
127.0.0.1:4198 with reuse disabled; no URL override reaches project children.
Private dependencies, compiled targets and generated output stay on the disposable
runner and are never restored, saved to shared caches or uploaded as artifacts.

Every command retains both streams locally; fixed stages publish PASS/FAIL.
Children receive stdout/stderr pipes rather than capture-file handles. Bounded
reader threads drain into parent-owned files, and completion waits for EOF on both
streams, including inherited descendant streams. Files are flushed and closed
before return or failure; Windows cleanup uses no ignored errors or retry loop.
Captured commands own a POSIX session/process group or a Windows kill-on-close
Job Object. Windows children start suspended and are assigned before their primary
thread resumes. Cleanup targets the group/job even after the direct parent exits,
confirms absence (POSIX signal-zero ESRCH or zero active Windows job processes),
then joins the readers within a bound. TERM-ignoring POSIX descendants receive KILL
independently of parent state. Unconfirmed termination or reader shutdown is a
`capture_cleanup` failure, with the original timeout/output cause retained in the
sealed manifest. Neither a reaped parent nor an EPERM signal probe proves absence.
Windows also retains SYNCHRONIZE handles from the job PID list before requesting
termination and polls that list while it drains. A zero active count alone cannot
complete cleanup: every retained process handle must become signalled under the
same five-second deadline, and the direct Popen is explicitly waited/reaped. All
retained handles are closed. Orphan regression fixtures use native spawning with
explicit Windows handle release rather than discarding live Popen objects; no
ResourceWarning filter hides an unwaited process.
Age seals the bounded capture inventory to `ci/diag-age-recipient.txt` with
run/attempt/control/source/base/kit binding. Source diagnostics upload only on
failure, through the successful-seal output and exact fixed ciphertext path,
with one-day retention. Successful source runs seal locally and dispose their
captures with the runner. Synthetic artifacts include an intentional captured
failure and are ciphertext-only on both successful and failed qualification runs.

The workflow's real-source path has not been dispatched before merge. Synthetic
fixtures establish native helper/build/capture behavior; they do not admit any
private candidate or prove product coverage, production token scope or provider
debug/cancellation confidentiality.

## Default run: all twelve machines

`platforms=all` (and the no-input default, including automatic synthetic push runs)
selects **all twelve machines**, in this canonical order: `linux` (ubuntu-24.04),
`windows` (windows-2025), `macos` (macos-15), then the nine machines below. A full
default source run counts for admission **only when all twelve pass**: every machine
job must succeed and the `admission (all machines)` roll-up job (which runs only for a
validated full scope and fails unless every machine group succeeded) must be green.
The explicit value `linux,windows,macos` still works as a three-machine DIAGNOSTIC run
(it no longer admits), as does every other subset or any run with `tests` set. The
input accepts comma-separated distinct names; no whitespace, runner labels, image names
or shell syntax is accepted.

Every machine runs the real acquired source through the same verified acquisition and
the same stages as the original three: capture probe, locked Rust format/check/clippy/
test for the root and runtime workspaces, locked Node installs, Node typecheck and tests
for the three UI scopes, test-report collection and (Windows machines) the lease and
snapshot-hold native cases. The original Linux machine alone additionally runs the
Playwright browser qualification profile with its offline Cargo and provisioning
receipt; Linux ARM and the four distributions do not claim that profile. The desktop
machines also build the desktop smoke app. The two mobile machines run the acquired
`scripts/mobile-ci.sh ios|android` instead of the desktop stages.

`BASE_SHA` must equal core main's tip at dispatch time, and `SOURCE_SHA` must descend
from it: the trusted acquisition refuses any other pair on every machine with the
generic `FAIL ACQUIRE`. Update `CORE_THREE_PLATFORM_BASE_SHA` and the other reviewed
variables after every core main advance and before dispatching.

A missing `scripts/mobile-ci.sh` in the acquired source is a typed failure of the
`mobile-<platform>-ci-script-required` stage (never a skip), so the full default run
cannot admit until the source contains the script (it arrives with the next core PR).

macOS capacity is limited: the three macOS-hosted machines (macos, macos-intel, ios)
run in a dedicated matrix job with `max-parallel: 1`, so they queue behind each other
instead of competing for the five concurrent macOS slots the Free plan allows.
GitHub's provider capacity can still cancel a job before it acquires a runner;
execution timeouts cannot extend that acquisition window. Each job's timeout (in
`machines/catalog.py`, with its derivation) is at least 2.5x the longest measured run
for that machine class and applies to execution only, not queue time. Runs never cancel
each other: the concurrency group is unique per run attempt with
`cancel-in-progress: false` (GitHub's default `queue: single` would cancel a pending run
in a shared group). If GitHub reports that a macOS job was not acquired by a runner,
it is a refusal, never a waiver: re-run failed synthetic jobs, but source evidence requires
`GITHUB_RUN_ATTEMPT=1`, so use a fresh authorized dispatch, never an attempt-2 rerun or a
mixture of attempts.

| Value | Standard hosted runner | Container provenance tag |
| --- | --- | --- |
| windows-arm | windows-11-arm | — |
| linux-arm | ubuntu-24.04-arm | — |
| macos-intel | macos-15-intel | — |
| fedora | ubuntu-24.04 | fedora:latest (latest stable) |
| arch | ubuntu-24.04 | archlinux:latest |
| debian | ubuntu-24.04 | debian:stable |
| opensuse | ubuntu-24.04 | opensuse/tumbleweed:latest |
| ios | macos-15 | — |
| android | ubuntu-24.04 | — |

GitHub's [standard hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
was checked on 2026-12-01: its public-repository table lists every label used here
(ubuntu-24.04, ubuntu-24.04-arm, windows-2025, windows-11-arm, macos-15, macos-15-intel)
and the [limits page](https://docs.github.com/en/actions/reference/limits) states that use of
the standard runners is free and unlimited on public repositories (Free plan: 20 concurrent
jobs, 5 concurrent macOS jobs). No larger runner or paid machine is used.
Distribution tags are provenance for the pinned OCI index digests, resolved on
2026-12-01; execution uses literal immutable image references. Periodic reviewed
refreshes must resolve the same upstream release channels again. GTK3, WebKitGTK 4.1, Soup3, OpenSSL,
link/build tools and pkg-config discovery are required on every Linux arm.
All arms require Rust 1.99.1 and Node 24.22.1. Desktop machines run the full default pipeline described above plus a desktop build
smoke; they do not claim the Linux browser qualification profile on other distributions.

`tests` remains empty or up to ten distinct anonymous `tNN` IDs. Every source
machine supports the same private-map resolution after verified acquisition.
Selected Cargo tests run natively on that machine's host; mobile selections also
run the mobile build/launch smoke. IDs are public; never enter private names in
the dispatch UI. Source-free runs refuse any nonempty `tests` selection.

Mobile source runs require the acquired source's fixed
`runtime/apps/test-shell-mobile/scripts/mobile-ci.sh` regular file. The trusted
wrapper invokes it as `bash <script> ios` or `bash <script> android` inside
encrypted command capture. A missing script fails the fixed
`mobile-<platform>-ci-script-required` stage. The script owns pinned Tauri CLI
installation through the source lock, project generation, unsigned simulator or
x86_64 emulator build, boot, install, launch and liveness smoke. No generated
project is required in Git. Android requires readable/writable hosted `/dev/kvm`;
the job installs a static-node udev access rule before provisioning. After SDK setup,
the captured driver reloads and triggers that rule, settles devices and reapplies
read/write access immediately before `emulator -accel-check`. Numeric device mode,
owner and group diagnostics remain inside encrypted capture. The probe must pass
before either synthetic or source execution. The driver supplies the
hosted SDK/NDK and Java 17 paths only to the captured child. No Apple account or signing secret is used.
Device UI journeys remain separate work.
Before invoking the script the wrapper installs locked Node dependencies with
lifecycle scripts disabled in both the repository root and `runtime/`. The script
adds its Rust targets under the inherited Rust 1.99.1 toolchain. iOS always uses
the arm64 `macos-15` runner; the Intel macOS arm is a separate desktop concern.

Synthetic opt-in runs use public fixtures, no source credentials, and the same
capture/age uploader. They qualify the native tool installs and public desktop
or simulator/emulator smoke; they never establish private-source admission.
All source outputs remain fixed stage labels and ciphertext-only diagnostics.


Machine inventory auditors derive names from the same matrix rows used by the
workflow (`matrix.machine || matrix.runner`). The complete twelve-machine list in
any ordering is canonical `all`; it is full scope only with empty target IDs. Any
subset or nonempty target-ID list is diagnostic. A single synthetic selection job
routes push, default and subset runs through one set of jobs, so there is no
separate default path to drift from the strict parser.


The four distribution containers run as explicit jobs with literal digest-pinned
images, `--init` and the same root environment. Source and synthetic jobs reuse
respectively the original trusted step sequences through YAML anchors; acquisition,
credential removal, capture and age encryption have one implementation. Validated
selection outputs enable only the selected fixed jobs, while the native matrix
excludes those distributions. An empty native selection skips that job entirely.
The original three machines' `full_pipeline` keeps its stage inventory. Formatting
routes through the same bounded Windows driver as the additional desktop machines;
the reviewed function's SHA-256 is pinned in test_machines.py.

Captured commands receive an absolute `KEELDOCK_POLICY_TEST_ROOT` made exclusively
by their capture owner beneath the private job directory. Ambient values cannot
override it. This sibling of the capture directory is excluded from the sealed
diagnostic archive and public upload; trusted cleanup removes it with the job's
owned data. Sandbox fixtures retain their explicit-root placement checks.

Windows formatting enumerates locked offline Cargo metadata, including recursive
local path dependencies, and deduplicates source targets. Bounded direct rustfmt
commands preserve target editions and `--check`; a failed group fails the format
stage after remaining groups run within the same overall budget. Commands and
format differences stay inside the encrypted capture. Both desktop pipelines use
the same driver. Non-Windows formatting keeps its original invocation.

Source-close keeps its original 30-second wait and records timeout cause, elapsed
close wait and lease reaping before sealing. The bridge writes fixed phase
codes and elapsed milliseconds only to the redirected lease stderr: wait start,
EOF observed (or input/context failure), close start, close completion/failure.
Missing close completion remains failure; these diagnostics identify the slow
phase without claiming an unobserved cleanup cause is repaired.

Direct shell Vitest uses the threads pool. Windows Node argv puts the absolute
acquired-source network-use guard preload before the Vitest entry. Mobile source
scripts own their locked CLI invocation context; the synthetic launcher already
uses npm-script context so generated native commands can re-enter after cwd changes.

Resolved from the official Docker Hub namespaces via registry-1.docker.io on
2026-12-01; OCI index bodies were checked against Docker-Content-Digest. Each index
contains linux/amd64, matching the ubuntu-24.04 container host. The tag is recorded
only as refresh provenance, not used as an execution ref:

| Input | Resolved tag | Immutable execution image |
| --- | --- | --- |
| fedora | fedora:latest | `fedora@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c` |
| arch | archlinux:latest | `archlinux@sha256:2c5ac1ad1892a11f26b77c0de62d15556ab4b11e97c166db9706f13e35ab77a7` |
| debian | debian:stable | `debian@sha256:a32b8984739287d78c4783b0825bdaaad187d157b16a98e0c0c5e5f2675d81fa` |
| opensuse | opensuse/tumbleweed:latest | `opensuse/tumbleweed@sha256:670eaf470b0e85b7bd7f9d45689b11b024c669a20f131be69aa14b8c5bbccd0f` |

`kit/ci/machines/container-pins.json` records the registry URLs, resolution date,
tag and digest. Refresh these pins periodically through a reviewed PR, updating
the catalog, both literal job images and provenance together. Run the container
selection/inventory tests and the pinned native workflow-lock/policy checks;
retain full-SHA action execution refs. The existing action lock already covers
all action dependencies, which did not change in this container refactor.
