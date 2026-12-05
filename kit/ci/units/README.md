# Unit contract integration

Owner: CI maintainers. This folder binds the execution adapters to the existing ci-kit
descriptor, graph and result owners. It contains generic synthetic contract fixtures only.
Private descriptors, commands, graphs and result bodies must stay in the authorised source job.

`owners.json` records the reviewed compatibility baseline, not a replacement caller pin.
There is no local descriptor schema, graph traversal or result protocol implementation.
The public and embedded schemas in ci-kit are checked for equality by its own catalogue tests.

Run the local publication checks without dependencies:

```sh
python3 -B -m unittest discover -s kit/ci/units/tests -p 'test_*.py' -v
```

Exercise the real schema and semantic owners against these fixtures using an existing
checkout of the exact kit revision and an already installed compatible Go toolchain.
The owner tree must have no untracked or ignored files; provision dependencies separately.

```sh
python3 -B kit/ci/units/check_owners.py --kit-root /path/to/ci-kit --output-dir /private/run
```

This writes a Go test overlay and bounded local outputs into the chosen directory. It never
edits the kit checkout, installs tools, downloads modules or dispatches CI. Missing prerequisites
fail; they are not skipped passes. Node/Nx graph execution remains an explicit qualification gap.
The tests do not execute any command from a descriptor.
