# Opt-in machines

Owns runner selection metadata, native provisioning and mobile build/launch probes.
Acquisition, command capture, source authority and encryption stay in three_platform.py.
No private target map or source-reader credential belongs here.

Container image provenance is in container-pins.json. The catalog and literal
workflow jobs must match its immutable digests. Distribution flags come only from
the shared validated selection; native_matrix filters the literal jobs out while
preserving matrix identities and the original three-machine default. Container
pins need periodic reviewed refreshes from the recorded upstream tag channels.
