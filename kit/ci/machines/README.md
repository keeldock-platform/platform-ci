# Opt-in machines

Owns runner selection metadata, native provisioning and mobile build/launch probes.
Acquisition, command capture, source authority and encryption stay in three_platform.py.
No private target map or source-reader credential belongs here.

Container image provenance is in container-pins.json. The catalog and literal
workflow jobs must match its immutable digests. Android emulator image provenance
is in android-image-pins.json: the x86_64 KVM emulator uses pinned API 30+
`google_apis;x86_64` images that ship Google's `libndk_translation` layer, so the
single `android` venue covers both `x86_64-linux-android` (native KVM) and
`aarch64-linux-android` (translated `arm64-v8a` user-space execution, not physical
ARM hardware). Distribution flags come only from
the shared validated selection; native_matrix filters the literal jobs out while
preserving matrix identities. The default run selects all twelve machines (FULL in
catalog.py); the original three alone are a diagnostic subset. pipeline.py owns the
full-pipeline stages for the machines outside the original three. Container
pins need periodic reviewed refreshes from the recorded upstream tag channels.
