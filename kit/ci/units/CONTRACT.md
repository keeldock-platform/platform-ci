# Compatibility contract

The authority for descriptor version 1 is ci-kit's `internal/catalog.Decode` followed by
`internal/catalog.Validate`; JSON Schema alone cannot reject catalogue-wide duplicates or
all path/command hazards. `checks` is required. The older illustrative flat command shape is
refused by the current owner. Versions 0 and 2 are refused until a reviewed kit adds support.
No conversion, guessed default or second descriptor list is introduced here.

The graph projection owner is ci-kit's `internal/planner/nx.go`, with the embedded
`internal/planner/adapter.cjs` mirrored from `planner/adapter.cjs`. Nx owns graph closure;
the planner owns conservative full fallback and exact check/platform expansion. The projection
fixture is private-shaped synthetic input, never a public matrix or executable project plugin.
`plan.json` uses the existing `internal/planner.Result` representation and binds its single
selected entry to the descriptor expansion; it does not define a new plan wire format.

The single public result protocol is `internal/protocol/result.go` plus `schemas/result-v1.json`.
Schema validation and `ValidateSemantics` must both pass. The result fixture is a non-admitting
hosted feedback envelope, not evidence of work execution. L3 must bind the exact private expected
unit/platform/variant/shard manifest and upstream outcomes through the existing admission owner.
Existing platform-ci admission is unchanged until qualified cutover.

Public output must contain only approved opaque slots, fixed status vocabulary and platform
aliases. Runtime-generated canaries prove that private fixture content is detected by the existing
publication scanners, including encoded forms. These are synthetic boundary checks, not a claim
that a future matrix/result publisher exists or is qualified.

Changing the kit generation requires repeating compatibility/refusal fixtures and qualifying
affected selection. No caller pin or workflow setting is changed by this baseline contract.
