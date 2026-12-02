# Workspace formatting

The CI runner owns this driver. It mirrors cargo-fmt's `--all` discovery:
workspace targets plus recursive local path dependencies, deduplicated by source
path, grouped by target edition. It must not select private packages by name.

Windows uses bounded direct rustfmt argv rather than a single expanded cargo-fmt
command. All commands and differences stay in the existing encrypted capture.
The original stage fails if any group fails, including a real formatting diff.
Metadata and all groups share one 1800-second budget and the capture deadline.
Other platforms keep the existing cargo-fmt command.
