# Three-platform validation

`core-three-platform.yml` has separate credential-free synthetic and main-only
source jobs. Pushes run only synthetic fixtures. Manual source dispatch requires
`mode=source`, full source/base SHAs, an exact main branch ref and the
`source-read-core` environment. No source dispatch is authorized by synthetic green.

Manual `mode=source` dispatch also accepts two optional inputs on every platform:

- `platforms`: `all` (default), or comma-separated `linux`, `windows`, `macos` in any
  order, with no duplicates or spaces. Only selected runners enter the source matrix.
- `tests`: empty (default), or up to ten comma-separated `workspace:crate` targets.
  Workspace is `root` or `runtime`; a target may end with ` --lib` or
  ` --test name`. For example: `runtime:keeldock-service-store`,
  `runtime:keeldock-host-core --test root_lease_windows`, or `root:keeldock-host-api`.
  Crates use 1–64 lowercase ASCII letters, digits, underscores or hyphens, beginning
  with a letter or digit. Test names use 1–64 lowercase ASCII letters, digits or
  underscores. Separators and option spaces must match these examples exactly.

The credential-free `source-selection` job validates both inputs before publishing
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

Any selected tests or fewer than three platforms make the run **DIAGNOSTIC**. Source
job names and job summaries say so; the encrypted manifest binding records
`scope: diagnostic`, canonical `platforms` and structured `targets` (workspace, crate,
argument list). The default is `scope: full`, all three platforms and an empty target
list, with the existing full pipeline and Cargo arguments unchanged. A platform-only
subset still runs that full pipeline on its selected runners.

Diagnostic success is partial feedback and must never qualify or promote a candidate;
the official full run remains required. The branch promotion and encrypted devlane
auditors consume their own distinct workflows and evidence, not these sealed manifests.
There is currently no automated consumer of the three-platform encrypted manifest.
`diagnostic.audit.require_full_manifest` provides a fail-closed scope guard for a
decrypted manifest; it refuses diagnostic, missing-scope and inconsistent scope
fields and is necessary, but insufficient, for admission. Any future admission
consumer must use that guard and require `scope == full`, all three platforms,
empty targets and every existing full-stage result; missing scope or diagnostic scope
must refuse admission. No secret, environment, permission or approval binding changes.
Synthetic publication observers use `diagnostic.audit.require_synthetic_job_inventory`
to validate the three synthetic jobs and the skipped source jobs, including the new
`Validate source scope` job. The guard also accepts the previous skipped-job inventory
when checking historical evidence. GitHub returns the source job's unevaluated name
expression when its dependency is skipped; only that exact reviewed expression is
accepted, and only with a skipped conclusion, no runner and no steps.

The dispatch-input trust boundary is the public workflow → trusted Python parser →
captured Cargo argv. Source credentials still reach only the acquisition bridge.
The scope and inventory guards have positive and refusal cases in `test_diagnostic.py`.

| Threat | Control retained or added |
| --- | --- |
| Spoofing | Main, actor, SHA, source-map and signer checks stay mandatory. |
| Tampering | Fixed runner list, bounded target grammar, argv lists and explicit scope guard. |
| Repudiation | The encrypted manifest retains run identities and records the canonical selection. |
| Disclosure | Existing capture/sealing stays; public scope summaries contain no target names. |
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
