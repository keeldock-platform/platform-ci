"""Linux lane workflow validation data.

This module holds the exact reviewed workflow templates and digests that belong
to the Linux lane. It is imported statically by the shared policy module, which
dispatches to it through a fixed registry. It must not import the shared policy
module, so that the registry stays free of import cycles.

Lane interface, identical in every lane module:

WORKFLOW_TEMPLATES maps a workflow kind to its exact expected text.
WORKFLOW_SHA256 maps a workflow kind to the expected SHA-256 of its text.
CANDIDATE_WORKFLOWS lists, in order, the path, workflow kind and size-failure
code that the candidate checker validates when the pool is platform.
"""

LINUX_CONFINEMENT_WORKFLOW_TEMPLATE = 'name: linux-confinement\non:\n  workflow_call:\npermissions: {}\njobs:\n  linux-policy:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 10\n    defaults:\n      run:\n        shell: bash\n    env:\n      CI_REPOSITORY: ${{ github.repository }}\n      CI_REF: ${{ github.ref }}\n      CI_SHA: ${{ github.sha }}\n      CI_SERVER_URL: ${{ github.server_url }}\n      CI_EVENT_NAME: ${{ github.event_name }}\n      CI_WORKSPACE: ${{ github.workspace }}\n    steps:\n      - name: Fetch public candidate\n        run: |\n          set -euo pipefail\n          [[ "$CI_EVENT_NAME" == "workflow_dispatch" ]]\n          [[ "$CI_REPOSITORY" == "keeldock-platform/platform-ci" ]]\n          [[ "$CI_SERVER_URL" == "https://github.com" ]]\n          [[ "$CI_REF" =~ ^refs/heads/[A-Za-z0-9._/-]{1,200}$ ]]\n          [[ "$CI_SHA" =~ ^[a-f0-9]{40}$ ]]\n          git init -q . 2>/dev/null\n          git config core.autocrlf false 2>/dev/null\n          git remote add origin "${CI_SERVER_URL%/}/${CI_REPOSITORY}.git" 2>/dev/null\n          git fetch --quiet --no-tags --depth=1 origin "$CI_SHA" 2>/dev/null\n          git checkout --quiet --detach FETCH_HEAD 2>/dev/null\n          actual_sha="$(git rev-parse --verify HEAD 2>/dev/null)"\n          if [[ "$actual_sha" != "$CI_SHA" ]]; then\n            exit 1\n          fi\n      - name: Run unprivileged source-free checks\n        run: |\n          set -euo pipefail\n          python3 -B kit/bootstrap/test_policy.py\n          python3 -B kit/bootstrap/test_public_tree.py\n          python3 -B kit/bootstrap/check_candidate.py --root "$CI_WORKSPACE" --pool platform --sha "$CI_SHA"\n  linux-harness:\n    name: linux-harness\n    runs-on: ubuntu-24.04\n    timeout-minutes: 10\n    defaults:\n      run:\n        shell: bash\n    env:\n      CI_REPOSITORY: ${{ github.repository }}\n      CI_REF: ${{ github.ref }}\n      CI_SHA: ${{ github.sha }}\n      CI_SERVER_URL: ${{ github.server_url }}\n      CI_EVENT_NAME: ${{ github.event_name }}\n    steps:\n      - name: Fetch public candidate\n        run: |\n          set -euo pipefail\n          [[ "$CI_EVENT_NAME" == "workflow_dispatch" ]]\n          [[ "$CI_REPOSITORY" == "keeldock-platform/platform-ci" ]]\n          [[ "$CI_SERVER_URL" == "https://github.com" ]]\n          [[ "$CI_REF" =~ ^refs/heads/[A-Za-z0-9._/-]{1,200}$ ]]\n          [[ "$CI_SHA" =~ ^[a-f0-9]{40}$ ]]\n          git init -q . 2>/dev/null\n          git config core.autocrlf false 2>/dev/null\n          git remote add origin "${CI_SERVER_URL%/}/${CI_REPOSITORY}.git" 2>/dev/null\n          git fetch --quiet --no-tags --depth=1 origin "$CI_SHA" 2>/dev/null\n          git checkout --quiet --detach FETCH_HEAD 2>/dev/null\n          actual_sha="$(git rev-parse --verify HEAD 2>/dev/null)"\n          [[ "$actual_sha" == "$CI_SHA" ]]\n      - name: Run Linux namespace harness fixtures\n        run: python3 -B kit/confinement/test_linux_harness.py\n'

LINUX_CONFINEMENT_DIAGNOSTIC_WORKFLOW_TEMPLATE = r"""name: linux-confinement-diagnostic
on:
  workflow_dispatch:
permissions: {}
jobs:
  linux-confinement:
    if: ${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    defaults:
      run:
        shell: bash
    env:
      CI_REPOSITORY: ${{ github.repository }}
      CI_REF: ${{ github.ref }}
      CI_SHA: ${{ github.sha }}
      CI_SERVER_URL: ${{ github.server_url }}
      CI_EVENT_NAME: ${{ github.event_name }}
      CI_WORKSPACE: ${{ github.workspace }}
    steps:
      - name: Fetch reviewed main control
        run: |
          set -euo pipefail
          if [[ "$CI_EVENT_NAME" != "workflow_dispatch" || "$CI_REF" != "refs/heads/main" ]]; then
            exit 1
          fi
          if [[ "$CI_REPOSITORY" != "keeldock-platform/platform-ci" || "$CI_SERVER_URL" != "https://github.com" ]]; then
            exit 1
          fi
          if [[ ! "$CI_SHA" =~ ^[a-f0-9]{40}$ ]]; then
            exit 1
          fi
          git init -q . 2>/dev/null
          git config core.autocrlf false 2>/dev/null
          git remote add origin "${CI_SERVER_URL%/}/${CI_REPOSITORY}.git" 2>/dev/null
          git fetch --quiet --no-tags --depth=1 origin "$CI_REF" 2>/dev/null
          git checkout --quiet --detach FETCH_HEAD 2>/dev/null
          actual_sha="$(git rev-parse --verify HEAD 2>/dev/null)"
          if [[ "$actual_sha" != "$CI_SHA" ]]; then
            exit 1
          fi
      - name: Check reviewed control tree
        run: |
          set -euo pipefail
          python3 -B kit/bootstrap/test_policy.py
          python3 -B kit/bootstrap/test_public_tree.py
          python3 -B kit/confinement/test_linux_harness.py
          python3 -B kit/bootstrap/check_candidate.py --root "$CI_WORKSPACE" --pool platform --sha "$CI_SHA"
      - name: Run Linux synthetic confinement proof
        run: |
          set -euo pipefail
          sudo -n -- env PYTHONDONTWRITEBYTECODE=1 python3 -B kit/confinement/linux_harness.py --control-sha "$CI_SHA"
"""

LINUX_SOURCE_ADMISSION_WORKFLOW_TEMPLATE = r"""name: linux-source-admission
run-name: ${{ (inputs.tests != '' || (inputs.platforms && inputs.platforms != 'all')) && 'DIAGNOSTIC ' || '' }}Linux admission ${{ inputs.mode }} ${{ inputs.mode == 'source' && inputs.source_sha || 'synthetic' }}
on:
  workflow_dispatch:
    inputs:
      mode:
        description: Run the synthetic proof or the bound source candidate
        required: true
        type: choice
        options:
          - synthetic
          - source
        default: synthetic
      platforms:
        type: string
        default: all
        description: all preserves this workflow's Linux arm; linux is diagnostic
      tests:
        type: string
        default: ''
        description: Anonymous private target IDs only, up to ten distinct tNN IDs
      source_sha:
        description: Bound private source commit
        required: false
        type: string
      base_sha:
        description: Admitted source base commit
        required: false
        type: string
      base_branch:
        description: Admitted permanent source branch
        required: false
        type: choice
        options:
          - main
          - develop
          - uat
      fingerprint:
        description: Reviewed source diff fingerprint
        required: false
        type: string
      environment_name:
        description: Protected source-read environment
        required: false
        type: string
        default: linux-source-read
permissions: {}
concurrency:
  group: ${{ github.repository == 'keeldock-platform/platform-ci' && 'platform-rust-cache-inventory' || format('platform-ci-run-{0}-{1}-{2}', github.workflow, github.run_id, github.run_attempt) }}
  cancel-in-progress: false
jobs:
  linux-source-admission-settings:
    if: ${{ github.event_name == 'workflow_dispatch' && (github.ref == 'refs/heads/main' || github.ref == 'refs/heads/untrusted') && (inputs.mode == 'source' || (inputs.mode == 'synthetic' && github.ref == 'refs/heads/main')) }}
    runs-on: ubuntu-24.04
    environment: ${{ inputs.mode == 'source' && 'linux-source-read' || '' }}
    timeout-minutes: 15
    permissions:
      actions: read
      contents: read
    outputs:
      mode: ${{ inputs.mode }}
      expected: ${{ steps.snapshot.outputs.expected || steps.identity.outputs.expected }}
      cache_digest: ${{ steps.snapshot.outputs.cache_digest }}
    defaults:
      run:
        shell: bash
    env:
      CI_REPOSITORY: ${{ github.repository }}
      CI_REF: ${{ github.ref }}
      CI_SHA: ${{ github.sha }}
      CI_SERVER_URL: ${{ github.server_url }}
      CI_EVENT_NAME: ${{ github.event_name }}
      CI_MODE: ${{ inputs.mode }}
      CACHE_MODE: none
      REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
      REQUESTED_BASE_SHA: ${{ inputs.base_sha }}
      REQUESTED_BASE_BRANCH: ${{ inputs.base_branch }}
      REQUESTED_FINGERPRINT: ${{ inputs.fingerprint }}
      REQUESTED_ENVIRONMENT_NAME: ${{ inputs.environment_name }}
      SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
      SOURCE_REPOSITORY_OWNER: ${{ secrets.SOURCE_REPOSITORY_OWNER }}
      SOURCE_REPOSITORY_NAME: ${{ secrets.SOURCE_REPOSITORY_NAME }}
      SOURCE_READER_INSTALLATION_ID: ${{ vars.SOURCE_READER_INSTALLATION_ID }}
      SOURCE_READER_CLIENT_ID: ${{ vars.SOURCE_READER_CLIENT_ID }}
      LINUX_SOURCE_ALLOWED_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_SHA }}
      LINUX_SOURCE_ALLOWED_BASE_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_BASE_SHA }}
      LINUX_SOURCE_ALLOWED_BASE_BRANCH: ${{ vars.LINUX_SOURCE_ALLOWED_BASE_BRANCH }}
      LINUX_SOURCE_ALLOWED_FINGERPRINT: ${{ vars.LINUX_SOURCE_ALLOWED_FINGERPRINT }}
      LINUX_SOURCE_ALLOWED_CONTROL_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_CONTROL_SHA }}
      LINUX_SOURCE_ENVIRONMENT_NAME: ${{ vars.LINUX_SOURCE_ENVIRONMENT_NAME }}
      LINUX_SOURCE_ENVIRONMENT_ID: ${{ vars.LINUX_SOURCE_ENVIRONMENT_ID }}
      LINUX_SOURCE_MAIN_BRANCH_POLICY_ID: ${{ vars.LINUX_SOURCE_MAIN_BRANCH_POLICY_ID }}
      LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID: ${{ vars.LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID }}
      LINUX_API_FEATURE_GATE_NAMES: api_feature_clippy,api_feature_tests
    steps:
      - name: Fetch exact public control
        run: |
          set -euo pipefail
          [[ "$CI_REPOSITORY" == "keeldock-platform/platform-ci" && "$CI_SERVER_URL" == "https://github.com" ]]
          [[ "$CI_REF" == "refs/heads/main" || "$CI_REF" == "refs/heads/untrusted" ]]
          [[ "$CI_SHA" =~ ^[a-f0-9]{40}$ ]]
          git init -q . 2>/dev/null
          git config core.autocrlf false 2>/dev/null
          git remote add origin "${CI_SERVER_URL%/}/${CI_REPOSITORY}.git" 2>/dev/null
          git fetch --quiet --no-tags --depth=1 origin "$CI_REF" 2>/dev/null
          git checkout --quiet --detach FETCH_HEAD 2>/dev/null
          [[ "$(git rev-parse --verify HEAD 2>/dev/null)" == "$CI_SHA" ]]
      - name: Prepare audit identity
        id: identity
        run: python3 -B kit/confinement/linux_source_build.py audit-expected
      - name: Snapshot cache inventory and validate preflight
        id: snapshot
        env:
          GITHUB_TOKEN: ${{ github.token }}
        run: python3 -B kit/confinement/linux_source_build.py snapshot
  linux-source-admission-unit:
    needs: linux-source-admission-settings
    if: ${{ github.event_name == 'workflow_dispatch' && needs.linux-source-admission-settings.result == 'success' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    permissions: {}
    defaults:
      run:
        shell: bash
    env:
      CI_REPOSITORY: ${{ github.repository }}
      CI_REF: ${{ github.ref }}
      CI_SHA: ${{ github.sha }}
      CI_SERVER_URL: ${{ github.server_url }}
      CI_EVENT_NAME: ${{ github.event_name }}
      CI_WORKSPACE: ${{ github.workspace }}
    steps:
      - name: Fetch exact public control
        run: |
          set -euo pipefail
          [[ "$CI_REPOSITORY" == "keeldock-platform/platform-ci" && "$CI_SERVER_URL" == "https://github.com" ]]
          [[ "$CI_REF" == "refs/heads/main" || "$CI_REF" == "refs/heads/untrusted" ]]
          [[ "$CI_SHA" =~ ^[a-f0-9]{40}$ ]]
          git init -q . 2>/dev/null
          git config core.autocrlf false 2>/dev/null
          git remote add origin "${CI_SERVER_URL%/}/${CI_REPOSITORY}.git" 2>/dev/null
          git fetch --quiet --no-tags --depth=1 origin "$CI_REF" 2>/dev/null
          git checkout --quiet --detach FETCH_HEAD 2>/dev/null
          [[ "$(git rev-parse --verify HEAD 2>/dev/null)" == "$CI_SHA" ]]
      - name: Run unprivileged source-free checks
        env:
          CI_WORKSPACE: ${{ github.workspace }}
        run: |
          set -euo pipefail
          python3 -B kit/bootstrap/test_policy.py
          python3 -B kit/bootstrap/test_policy_linux.py
          python3 -B kit/bootstrap/test_public_tree.py
          python3 -B kit/confinement/test_linux_harness.py
          python3 -B kit/confinement/test_linux_boundary.py
          python3 -B kit/confinement/test_linux_session.py
          python3 -B kit/confinement/test_linux_canaries.py
          python3 -B kit/confinement/test_linux_channels.py
          python3 -B kit/confinement/test_linux_source_build.py
          python3 -B kit/bootstrap/check_candidate.py --root "$CI_WORKSPACE" --pool platform --sha "$CI_SHA"
  linux-source-admission-source-read:
    needs:
      - linux-source-admission-settings
      - linux-source-admission-unit
    if: ${{ github.event_name == 'workflow_dispatch' && needs.linux-source-admission-settings.result == 'success' && needs.linux-source-admission-unit.result == 'success' && (inputs.mode == 'source' || (inputs.mode == 'synthetic' && github.ref == 'refs/heads/main')) && (github.ref == 'refs/heads/main' || github.ref == 'refs/heads/untrusted') }}
    outputs:
      cache_key: ${{ steps.rust-cache-key.outputs.cache_key }}
    runs-on: ubuntu-24.04
    environment: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && 'linux-source-read-main' || inputs.mode == 'source' && 'linux-source-read' || '' }}
    timeout-minutes: 350
    permissions:
      actions: read
      contents: read
    defaults:
      run:
        shell: bash
    env:
      CI_REPOSITORY: ${{ github.repository }}
      CI_REF: ${{ github.ref }}
      CI_SHA: ${{ github.sha }}
      CI_SERVER_URL: ${{ github.server_url }}
      CI_EVENT_NAME: ${{ github.event_name }}
      CI_MODE: ${{ inputs.mode }}
      CI_WORKSPACE: ${{ github.workspace }}
      CACHE_MODE: none
      REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
      REQUESTED_BASE_SHA: ${{ inputs.base_sha }}
      REQUESTED_BASE_BRANCH: ${{ inputs.base_branch }}
      REQUESTED_FINGERPRINT: ${{ inputs.fingerprint }}
      REQUESTED_ENVIRONMENT_NAME: ${{ inputs.environment_name }}
      SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
      SOURCE_REPOSITORY_OWNER: ${{ secrets.SOURCE_REPOSITORY_OWNER }}
      SOURCE_REPOSITORY_NAME: ${{ secrets.SOURCE_REPOSITORY_NAME }}
      SOURCE_READER_INSTALLATION_ID: ${{ vars.SOURCE_READER_INSTALLATION_ID }}
      SOURCE_READER_CLIENT_ID: ${{ vars.SOURCE_READER_CLIENT_ID }}
      LINUX_SOURCE_ALLOWED_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_SHA }}
      LINUX_SOURCE_ALLOWED_BASE_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_BASE_SHA }}
      LINUX_SOURCE_ALLOWED_BASE_BRANCH: ${{ vars.LINUX_SOURCE_ALLOWED_BASE_BRANCH }}
      LINUX_SOURCE_ALLOWED_FINGERPRINT: ${{ vars.LINUX_SOURCE_ALLOWED_FINGERPRINT }}
      LINUX_SOURCE_ALLOWED_CONTROL_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_CONTROL_SHA }}
      LINUX_SOURCE_ENVIRONMENT_NAME: ${{ vars.LINUX_SOURCE_ENVIRONMENT_NAME }}
      LINUX_SOURCE_ENVIRONMENT_ID: ${{ vars.LINUX_SOURCE_ENVIRONMENT_ID }}
      LINUX_SOURCE_MAIN_BRANCH_POLICY_ID: ${{ vars.LINUX_SOURCE_MAIN_BRANCH_POLICY_ID }}
      LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID: ${{ vars.LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID }}
      LINUX_API_FEATURE_GATE_NAMES: api_feature_clippy,api_feature_tests
    steps:
      - name: Fetch exact public control
        run: |
          set -euo pipefail
          [[ "$CI_REPOSITORY" == "keeldock-platform/platform-ci" && "$CI_SERVER_URL" == "https://github.com" ]]
          [[ "$CI_REF" == "refs/heads/main" || "$CI_REF" == "refs/heads/untrusted" ]]
          [[ "$CI_SHA" =~ ^[a-f0-9]{40}$ ]]
          git init -q . 2>/dev/null
          git config core.autocrlf false 2>/dev/null
          git remote add origin "${CI_SERVER_URL%/}/${CI_REPOSITORY}.git" 2>/dev/null
          git fetch --quiet --no-tags --depth=1 origin "$CI_REF" 2>/dev/null
          git checkout --quiet --detach FETCH_HEAD 2>/dev/null
          [[ "$(git rev-parse --verify HEAD 2>/dev/null)" == "$CI_SHA" ]]
      - name: Repeat preflight in source-read
        env:
          GITHUB_TOKEN: ${{ github.token }}
        run: python3 -B kit/confinement/linux_source_build.py preflight
      - name: Record image and fetch pinned Rust and Node toolchains
        id: toolchains
        env:
          KD_BROWSER_TIER: "1"
        run: |
          set -euo pipefail
          if [[ "$CI_MODE" == "source" ]]; then
            python3 -B kit/confinement/linux_source_build.py toolchains
          else
            [[ "${ImageOS:-}" =~ ^[A-Za-z0-9._-]{1,64}$ && "${ImageVersion:-}" =~ ^[A-Za-z0-9._-]{1,64}$ ]]
            sysroot="$(rustc --print sysroot)"
            node_path="$(command -v node)"
            [[ "$sysroot" =~ ^/[A-Za-z0-9._/@+=-]{1,300}$ && -x "$sysroot/bin/rustc" ]]
            [[ "$node_path" == /usr/* ]]
            mkdir -p "$RUNNER_TEMP/kd-records"
            printf '%s\n' "rust_sysroot=$sysroot" >> "$GITHUB_OUTPUT"
            printf '%s\n' "linux-source-image schema=1 image-os=$ImageOS image-version=$ImageVersion mode=synthetic"
          fi
      - name: Harden runner paths before the proof
        run: |
          set -euo pipefail
          sudo -n python3 -B kit/confinement/linux_boundary.py harden --runner-uid "$(id -u)" --runner-home "$HOME" --runner-temp "$RUNNER_TEMP"
      - name: Boundary self-test before source-reader mint
        id: selftest
        env:
          KD_CANARY_SECRET: ${{ inputs.mode == 'synthetic' && 'kd-synthetic-standin-NOT-A-SECRET-0123456789abcdef0123456789abcd' || secrets.KD_LINUX_LOG_CANARY }}
          KD_RUST_SYSROOT: ${{ steps.toolchains.outputs.rust_sysroot }}
          KD_NODE_BIN: ${{ steps.toolchains.outputs.node_bin }}
        run: |
          set -euo pipefail
          arguments=(--control-sha "$CI_SHA" --runner-uid "$(id -u)" --runner-home "$HOME" --runner-temp "$RUNNER_TEMP" --rust-sysroot "$KD_RUST_SYSROOT" --node-bin "$KD_NODE_BIN")
          if [[ "$CI_MODE" == "synthetic" ]]; then
            arguments+=(--synthetic-standin)
          fi
          sudo -n --preserve-env=KD_CANARY_SECRET python3 -B kit/confinement/linux_boundary.py selftest "${arguments[@]}" --record "$RUNNER_TEMP/kd-records/selftest.json"
      - name: Mint scoped source-reader token
        id: source-reader-token
        if: ${{ inputs.mode == 'source' }}
        uses: actions/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510
        env:
          SOURCE_READER_PRIVATE_KEY: ${{ secrets.SOURCE_READER_PRIVATE_KEY }}
        with:
          client-id: ${{ vars.SOURCE_READER_CLIENT_ID }}
          private-key: ${{ env.SOURCE_READER_PRIVATE_KEY }}
          owner: ${{ secrets.SOURCE_REPOSITORY_OWNER }}
          repositories: ${{ secrets.SOURCE_REPOSITORY_NAME }}
          permission-contents: read
          skip-token-revoke: true # zizmor: ignore[github-app] -- Always-run explicit early revocation is followed by a 401 rejection check.
      - name: Verify selected installation identity
        if: ${{ inputs.mode == 'source' }}
        env:
          EXPECTED_INSTALLATION_ID: ${{ vars.SOURCE_READER_INSTALLATION_ID }}
          ACTUAL_INSTALLATION_ID: ${{ steps.source-reader-token.outputs.installation-id }}
        run: |
          set -euo pipefail
          [[ "$EXPECTED_INSTALLATION_ID" =~ ^[1-9][0-9]{0,18}$ ]]
          [[ "$ACTUAL_INSTALLATION_ID" =~ ^[1-9][0-9]{0,18}$ && "$ACTUAL_INSTALLATION_ID" == "$EXPECTED_INSTALLATION_ID" ]]
          printf '%s\n' "linux-source-installation=verified id=$ACTUAL_INSTALLATION_ID"
      - name: Fetch exact source and verify binding, tree, signatures and committed locks
        id: checkout
        if: ${{ inputs.mode == 'source' }}
        env:
          SOURCE_READER_TOKEN: ${{ steps.source-reader-token.outputs.token }}
        run: python3 -B kit/confinement/linux_source_build.py checkout
      - name: Revoke source-reader token and verify rejection
        if: ${{ always() && steps.source-reader-token.outputs.token != '' }}
        env:
          SOURCE_READER_TOKEN: ${{ steps.source-reader-token.outputs.token }}
        run: python3 -B kit/confinement/linux_source_build.py revoke
      - name: Derive Rust cache key
        continue-on-error: true
        id: rust-cache-key
        if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' }}
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}
          RUST_CACHE_SCOPE: linux-source-admission
          RUST_CACHE_TRUST_CLASS: primary
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
        run: timeout 1m python3 -B kit/confinement/linux_source_build.py rust-cache-key
      - name: Prepare runner-local Rust cache staging
        continue-on-error: true
        if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' }}
        run: timeout 1m install -d -m 755 "$RUNNER_TEMP/kd-rust-cache/target" "$RUNNER_TEMP/kd-rust-cache/cargo-home/registry" "$RUNNER_TEMP/kd-rust-cache/cargo-home/git"
      - name: Restore exact Rust build cache
        continue-on-error: true
        id: rust-cache
        if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' }}
        timeout-minutes: 5
        uses: actions/cache/restore@3edfce9056124e459a23f683a21433670d47daca
        with:
          path: ${{ runner.temp }}/kd-rust-cache/rust-cache.tar
          key: ${{ steps.rust-cache-key.outputs.cache_key }}
      - name: Import validated Rust build cache
        id: rust-cache-import
        if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && steps.rust-cache.outputs.cache-hit == 'true' }}
        continue-on-error: true
        timeout-minutes: 45
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
          RUNNER_TEMP: ${{ runner.temp }}
          KD_RUST_CACHE_MODE: read
          KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-cache
          KD_RUST_CACHE_KEY: ${{ steps.rust-cache-key.outputs.cache_key }}
          KD_RUST_CACHE_HIT: true
          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}
          RUST_CACHE_SCOPE: linux-source-admission
          RUST_CACHE_TRUST_CLASS: primary
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
          KD_RUST_CACHE_ENCRYPTION_KEY_B64: ${{ secrets.RUST_CACHE_ENCRYPTION_KEY }}
        run: timeout 45m python3 -B kit/confinement/linux_source_build.py rust-cache-import
      - name: Fetch Rust dependencies from the committed lockfiles
        id: cargo-fetch
        if: ${{ inputs.mode == 'source' }}
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          RUST_ROOT: ${{ steps.toolchains.outputs.rust_root }}
          KD_CARGO_FETCH_HOME: ${{ runner.temp }}/kd-cargo-fetch-home
          KD_RUST_CACHE_MODE: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && 'read' || 'none' }}
          KD_RUST_CACHE_DIR: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && format('{0}/kd-rust-cache', runner.temp) || '' }}
          KD_RUST_CACHE_KEY: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && steps.rust-cache-key.outputs.cache_key || '' }}
          KD_RUST_CACHE_HIT: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && (steps.rust-cache.outputs.cache-hit == 'true' && steps.rust-cache-import.outcome == 'success' && 'true' || 'false') || '' }}
          RUST_CACHE_OS: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && format('{0}-{1}', runner.os, runner.arch) || '' }}
          RUST_CACHE_SCOPE: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && 'linux-source-admission' || '' }}
          RUST_CACHE_TRUST_CLASS: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && 'primary' || '' }}
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
        run: python3 -B kit/confinement/linux_source_build.py rust-lock-fetch
      - name: Fetch npm tarballs by committed lock integrity
        id: npm-tarballs
        if: ${{ inputs.mode == 'source' }}
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
        run: python3 -B kit/confinement/linux_source_build.py npm-tarballs
      - name: Prepare offline project inputs
        id: project-deps
        if: ${{ inputs.mode == 'source' }}
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
          NPM_TARBALL_INDEX: ${{ steps.npm-tarballs.outputs.tarball_index }}
          RUST_ROOT: ${{ steps.toolchains.outputs.rust_root }}
          KD_CARGO_FETCH_HOME: ${{ runner.temp }}/kd-cargo-fetch-home
          EXPECTED_NODE_LOCK_SHA256: ${{ steps.checkout.outputs.lock_sha256 }}
          EXPECTED_MANIFEST_SHA256: ${{ steps.checkout.outputs.manifest_sha256 }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          KD_RUST_CACHE_MODE: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && 'read' || 'none' }}
          KD_RUST_CACHE_DIR: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && format('{0}/kd-rust-cache', runner.temp) || '' }}
          KD_RUST_CACHE_KEY: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && steps.rust-cache-key.outputs.cache_key || '' }}
          KD_RUST_CACHE_HIT: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && (steps.rust-cache.outputs.cache-hit == 'true' && steps.rust-cache-import.outcome == 'success' && 'true' || 'false') || '' }}
          RUST_CACHE_OS: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && format('{0}-{1}', runner.os, runner.arch) || '' }}
          RUST_CACHE_SCOPE: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && 'linux-source-admission' || '' }}
          RUST_CACHE_TRUST_CLASS: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && 'primary' || '' }}
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
        run: sudo -n --preserve-env=SOURCE_PATH,NPM_TARBALL_INDEX,RUST_ROOT,KD_CARGO_FETCH_HOME,EXPECTED_NODE_LOCK_SHA256,EXPECTED_MANIFEST_SHA256,REQUESTED_SOURCE_SHA,RUNNER_TEMP,GITHUB_OUTPUT,KD_RUST_CACHE_MODE,KD_RUST_CACHE_DIR,KD_RUST_CACHE_KEY,KD_RUST_CACHE_HIT,RUST_CACHE_OS,RUST_CACHE_SCOPE,RUST_CACHE_TRUST_CLASS,CI_REPOSITORY,SOURCE_REPOSITORY_ID,CONTROL_SHA,CI_SHA,CI_REF,CI_EVENT_NAME python3 -B kit/confinement/linux_source_build.py prepare-project
      - name: Re-run positive controls immediately before the first project command
        id: recheck
        env:
          KD_CANARY_SECRET: ${{ inputs.mode == 'synthetic' && 'kd-synthetic-standin-NOT-A-SECRET-0123456789abcdef0123456789abcd' || secrets.KD_LINUX_LOG_CANARY }}
          KD_RUST_SYSROOT: ${{ steps.toolchains.outputs.rust_sysroot }}
          KD_NODE_BIN: ${{ steps.toolchains.outputs.node_bin }}
        run: |
          set -euo pipefail
          arguments=(--control-sha "$CI_SHA" --runner-uid "$(id -u)" --runner-home "$HOME" --runner-temp "$RUNNER_TEMP" --rust-sysroot "$KD_RUST_SYSROOT" --node-bin "$KD_NODE_BIN")
          if [[ "$CI_MODE" == "synthetic" ]]; then
            arguments+=(--synthetic-standin)
          fi
          sudo -n --preserve-env=KD_CANARY_SECRET python3 -B kit/confinement/linux_boundary.py recheck "${arguments[@]}" --record "$RUNNER_TEMP/kd-records/recheck.json"
      - name: Run all offline project gates
        id: gates
        if: ${{ inputs.mode == 'source' }}
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
          NPM_TARBALL_INDEX: ${{ steps.npm-tarballs.outputs.tarball_index }}
          RUST_ROOT: ${{ steps.toolchains.outputs.rust_root }}
          NODE_BIN: ${{ steps.toolchains.outputs.node_bin }}
          WORKER_PATH: ${{ steps.project-deps.outputs.worker_path }}
          CARGO_HOME: ${{ steps.project-deps.outputs.cargo_home }}
          BROWSER_ROOT: ${{ steps.toolchains.outputs.browser_root }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
        run: sudo -n --preserve-env=WORKER_PATH,CARGO_HOME,RUST_ROOT,NODE_BIN,RUNNER_TEMP,REQUESTED_SOURCE_SHA,BROWSER_ROOT,CI_SHA,GITHUB_EVENT_PATH,GITHUB_RUN_ID,GITHUB_RUN_ATTEMPT,GITHUB_WORKFLOW_REF python3 -B kit/confinement/linux_source_build.py gates
      - name: Merge confinement phase records
        if: ${{ always() && steps.selftest.outcome != 'skipped' && steps.recheck.outcome != 'skipped' }}
        run: |
          set -euo pipefail
          sudo -n python3 -B kit/confinement/linux_boundary.py merge --selftest "$RUNNER_TEMP/kd-records/selftest.json" --recheck "$RUNNER_TEMP/kd-records/recheck.json" --out "$RUNNER_TEMP/kd-records/merged.json"
      - name: Export validated Rust build cache after confined work
        id: rust-cache-export
        if: ${{ success() && steps.gates.outcome == 'success' && (steps.rust-cache.outputs.cache-hit != 'true' || steps.rust-cache-import.outcome != 'success') && steps.rust-cache-key.outcome == 'success' && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}
        continue-on-error: true
        timeout-minutes: 15
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
          WORKER_PATH: ${{ steps.project-deps.outputs.worker_path }}
          CARGO_HOME: ${{ steps.project-deps.outputs.cargo_home }}
          KD_RUST_CACHE_MODE: read
          KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-cache
          KD_RUST_CACHE_KEY: ${{ steps.rust-cache-key.outputs.cache_key }}
          KD_RUST_CACHE_HIT: false
          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}
          RUST_CACHE_SCOPE: linux-source-admission
          RUST_CACHE_TRUST_CLASS: ${{ github.ref == 'refs/heads/main' && 'primary' || 'untrusted' }}
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
        run: timeout 10m sudo -n --preserve-env=SOURCE_PATH,WORKER_PATH,CARGO_HOME,RUNNER_TEMP,KD_RUST_CACHE_MODE,KD_RUST_CACHE_DIR,KD_RUST_CACHE_KEY,KD_RUST_CACHE_HIT,RUST_CACHE_OS,RUST_CACHE_SCOPE,RUST_CACHE_TRUST_CLASS,CI_REPOSITORY,SOURCE_REPOSITORY_ID,REQUESTED_SOURCE_SHA,CONTROL_SHA,CI_SHA,CI_REF,CI_EVENT_NAME python3 -B kit/confinement/linux_source_build.py rust-cache-export
      - name: Package the Rust build cache
        id: rust-cache-package
        if: ${{ success() && steps.gates.outcome == 'success' && (steps.rust-cache.outputs.cache-hit != 'true' || steps.rust-cache-import.outcome != 'success') && steps.rust-cache-export.outcome == 'success' && steps.rust-cache-key.outcome == 'success' && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}
        continue-on-error: true
        timeout-minutes: 50
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
          KD_RUST_CACHE_MODE: read
          KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-cache
          KD_RUST_CACHE_KEY: ${{ steps.rust-cache-key.outputs.cache_key }}
          KD_RUST_CACHE_HIT: false
          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}
          RUST_CACHE_SCOPE: linux-source-admission
          RUST_CACHE_TRUST_CLASS: ${{ github.ref == 'refs/heads/main' && 'primary' || 'untrusted' }}
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
          KD_RUST_CACHE_ENCRYPTION_KEY_B64: ${{ secrets.RUST_CACHE_ENCRYPTION_KEY }}
        run: timeout 45m python3 -B kit/confinement/linux_source_build.py rust-cache-package
      - name: Save the exact Rust build cache
        continue-on-error: true
        if: ${{ success() && steps.gates.outcome == 'success' && steps.rust-cache-package.outcome == 'success' && (steps.rust-cache.outputs.cache-hit != 'true' || steps.rust-cache-import.outcome != 'success') && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}
        uses: actions/cache/save@3edfce9056124e459a23f683a21433670d47daca
        with:
          path: ${{ runner.temp }}/kd-rust-cache/rust-cache.tar
          key: ${{ steps.rust-cache-key.outputs.cache_key }}
      - name: Forced faults must fail closed
        if: ${{ inputs.mode == 'synthetic' }}
        env:
          KD_CANARY_SECRET: kd-synthetic-standin-NOT-A-SECRET-0123456789abcdef0123456789abcd
          KD_RUST_SYSROOT: ${{ steps.toolchains.outputs.rust_sysroot }}
        run: |
          set -euo pipefail
          arguments=(--control-sha "$CI_SHA" --runner-uid "$(id -u)" --runner-home "$HOME" --runner-temp "$RUNNER_TEMP" --rust-sysroot "$KD_RUST_SYSROOT" --synthetic-standin)
          sudo -n --preserve-env=KD_CANARY_SECRET python3 -B kit/confinement/linux_boundary.py faults "${arguments[@]}"
  linux-source-admission-verdict:
    needs:
      - linux-source-admission-settings
      - linux-source-admission-unit
      - linux-source-admission-source-read
    outputs:
      cache_key: ${{ steps.verifier-rust-cache-key.outputs.cache_key }}
    if: ${{ always() && github.event_name == 'workflow_dispatch' && (github.ref == 'refs/heads/main' || github.ref == 'refs/heads/untrusted') }}
    runs-on: ubuntu-24.04
    environment: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && 'linux-source-read-main' || inputs.mode == 'source' && 'linux-source-read' || '' }}
    timeout-minutes: 350
    permissions:
      actions: read
      contents: read
    defaults:
      run:
        shell: bash
    env:
      CI_REPOSITORY: ${{ github.repository }}
      CI_REF: ${{ github.ref }}
      CI_SHA: ${{ github.sha }}
      CI_SERVER_URL: ${{ github.server_url }}
      CI_EVENT_NAME: ${{ github.event_name }}
      CI_MODE: ${{ inputs.mode }}
      CI_WORKSPACE: ${{ github.workspace }}
      CACHE_MODE: none
      PRODUCER_RESULT: ${{ needs.linux-source-admission-source-read.result }}
      REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
      REQUESTED_BASE_SHA: ${{ inputs.base_sha }}
      REQUESTED_BASE_BRANCH: ${{ inputs.base_branch }}
      REQUESTED_FINGERPRINT: ${{ inputs.fingerprint }}
      REQUESTED_ENVIRONMENT_NAME: ${{ inputs.environment_name }}
      SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
      SOURCE_REPOSITORY_OWNER: ${{ secrets.SOURCE_REPOSITORY_OWNER }}
      SOURCE_REPOSITORY_NAME: ${{ secrets.SOURCE_REPOSITORY_NAME }}
      SOURCE_READER_INSTALLATION_ID: ${{ vars.SOURCE_READER_INSTALLATION_ID }}
      SOURCE_READER_CLIENT_ID: ${{ vars.SOURCE_READER_CLIENT_ID }}
      LINUX_SOURCE_ALLOWED_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_SHA }}
      LINUX_SOURCE_ALLOWED_BASE_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_BASE_SHA }}
      LINUX_SOURCE_ALLOWED_BASE_BRANCH: ${{ vars.LINUX_SOURCE_ALLOWED_BASE_BRANCH }}
      LINUX_SOURCE_ALLOWED_FINGERPRINT: ${{ vars.LINUX_SOURCE_ALLOWED_FINGERPRINT }}
      LINUX_SOURCE_ALLOWED_CONTROL_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_CONTROL_SHA }}
      LINUX_SOURCE_ENVIRONMENT_NAME: ${{ vars.LINUX_SOURCE_ENVIRONMENT_NAME }}
      LINUX_SOURCE_ENVIRONMENT_ID: ${{ vars.LINUX_SOURCE_ENVIRONMENT_ID }}
      LINUX_SOURCE_MAIN_BRANCH_POLICY_ID: ${{ vars.LINUX_SOURCE_MAIN_BRANCH_POLICY_ID }}
      LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID: ${{ vars.LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID }}
      LINUX_API_FEATURE_GATE_NAMES: api_feature_clippy,api_feature_tests
    steps:
      - name: Fetch exact public control
        run: |
          set -euo pipefail
          git init -q . 2>/dev/null
          git config core.autocrlf false 2>/dev/null
          git remote add origin "${GITHUB_SERVER_URL%/}/${GITHUB_REPOSITORY}.git" 2>/dev/null
          git fetch --quiet --no-tags --depth=1 origin "$GITHUB_REF" 2>/dev/null
          git checkout --quiet --detach FETCH_HEAD 2>/dev/null
          [[ "$(git rev-parse --verify HEAD 2>/dev/null)" == "$GITHUB_SHA" ]]
      - name: Repeat independent preflight
        env:
          GITHUB_TOKEN: ${{ github.token }}
        run: python3 -B kit/confinement/linux_source_build.py preflight
      - name: Record verifier image and fetch pinned toolchains
        id: verifier-toolchain
        env:
          KD_BROWSER_TIER: "1"
        run: |
          set -euo pipefail
          if [[ "$CI_MODE" == "source" ]]; then
            python3 -B kit/confinement/linux_source_build.py toolchains
          else
            [[ "${ImageOS:-}" =~ ^[A-Za-z0-9._-]{1,64}$ && "${ImageVersion:-}" =~ ^[A-Za-z0-9._-]{1,64}$ ]]
            sysroot="$(rustc --print sysroot)"
            [[ "$sysroot" =~ ^/[A-Za-z0-9._/@+=-]{1,300}$ && -x "$sysroot/bin/rustc" ]]
            mkdir -p "$RUNNER_TEMP/kd-records"
            printf '%s\n' "rust_sysroot=$sysroot" >> "$GITHUB_OUTPUT"
            printf '%s\n' "linux-verifier-image schema=1 image-os=$ImageOS image-version=$ImageVersion mode=synthetic"
          fi
      - name: Harden verifier runner paths
        run: |
          set -euo pipefail
          sudo -n python3 -B kit/confinement/linux_boundary.py harden --runner-uid "$(id -u)" --runner-home "$HOME" --runner-temp "$RUNNER_TEMP"
      - name: Run independent boundary self-test
        id: verifier-selftest
        env:
          KD_CANARY_SECRET: ${{ inputs.mode == 'synthetic' && 'kd-synthetic-standin-NOT-A-SECRET-0123456789abcdef0123456789abcd' || secrets.KD_LINUX_LOG_CANARY }}
          KD_RUST_SYSROOT: ${{ steps.verifier-toolchain.outputs.rust_sysroot }}
          KD_NODE_BIN: ${{ steps.verifier-toolchain.outputs.node_bin }}
        run: |
          set -euo pipefail
          arguments=(--control-sha "$CI_SHA" --runner-uid "$(id -u)" --runner-home "$HOME" --runner-temp "$RUNNER_TEMP" --rust-sysroot "$KD_RUST_SYSROOT" --node-bin "$KD_NODE_BIN")
          if [[ "$CI_MODE" == "synthetic" ]]; then
            arguments+=(--synthetic-standin)
          fi
          sudo -n --preserve-env=KD_CANARY_SECRET python3 -B kit/confinement/linux_boundary.py selftest "${arguments[@]}" --record "$RUNNER_TEMP/kd-records/selftest.json"
      - name: Mint verifier scoped source-reader token
        id: verifier-token
        if: ${{ inputs.mode == 'source' }}
        env:
          SOURCE_READER_PRIVATE_KEY: ${{ secrets.SOURCE_READER_PRIVATE_KEY }}
        run: python3 -B kit/confinement/linux_source_build.py mint-verifier-token
      - name: Verify source independently against binding, tree, signatures and lock
        id: verifier-checkout
        if: ${{ inputs.mode == 'source' }}
        env:
          SOURCE_READER_TOKEN: ${{ steps.verifier-token.outputs.token }}
        run: python3 -B kit/confinement/linux_source_build.py checkout
      - name: Revoke verifier token and verify rejection
        if: ${{ always() && steps.verifier-token.outputs.token != '' }}
        env:
          SOURCE_READER_TOKEN: ${{ steps.verifier-token.outputs.token }}
        run: python3 -B kit/confinement/linux_source_build.py revoke
      - name: Derive independent verifier Rust cache key
        continue-on-error: true
        id: verifier-rust-cache-key
        if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' }}
        env:
          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.source_path }}
          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}
          RUST_CACHE_SCOPE: linux-source-verifier
          RUST_CACHE_TRUST_CLASS: independent-verifier
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
        run: timeout 1m python3 -B kit/confinement/linux_source_build.py rust-cache-key
      - name: Prepare independent verifier Rust cache staging
        continue-on-error: true
        if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' }}
        run: timeout 1m install -d -m 755 "$RUNNER_TEMP/kd-rust-cache/target" "$RUNNER_TEMP/kd-rust-cache/cargo-home/registry" "$RUNNER_TEMP/kd-rust-cache/cargo-home/git"
      - name: Restore the independent verifier Rust build cache
        continue-on-error: true
        id: verifier-rust-cache
        if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' }}
        timeout-minutes: 5
        uses: actions/cache/restore@3edfce9056124e459a23f683a21433670d47daca
        with:
          path: ${{ runner.temp }}/kd-rust-cache/rust-cache.tar
          key: ${{ steps.verifier-rust-cache-key.outputs.cache_key }}
      - name: Import the independent verifier Rust cache
        id: verifier-rust-cache-import
        if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && steps.verifier-rust-cache.outputs.cache-hit == 'true' }}
        continue-on-error: true
        timeout-minutes: 45
        env:
          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.source_path }}
          KD_RUST_CACHE_MODE: read
          KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-cache
          KD_RUST_CACHE_KEY: ${{ steps.verifier-rust-cache-key.outputs.cache_key }}
          KD_RUST_CACHE_HIT: true
          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}
          RUST_CACHE_SCOPE: linux-source-verifier
          RUST_CACHE_TRUST_CLASS: independent-verifier
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
          KD_RUST_CACHE_ENCRYPTION_KEY_B64: ${{ secrets.RUST_CACHE_ENCRYPTION_KEY }}
        run: timeout 45m python3 -B kit/confinement/linux_source_build.py rust-cache-import
      - name: Fetch verifier Rust dependencies from committed lockfiles
        id: verifier-cargo-fetch
        if: ${{ inputs.mode == 'source' }}
        env:
          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.source_path }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          RUST_ROOT: ${{ steps.verifier-toolchain.outputs.rust_root }}
          KD_CARGO_FETCH_HOME: ${{ runner.temp }}/kd-verifier-cargo-fetch-home
          KD_RUST_CACHE_MODE: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && 'read' || 'none' }}
          KD_RUST_CACHE_DIR: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && format('{0}/kd-rust-cache', runner.temp) || '' }}
          KD_RUST_CACHE_KEY: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && steps.verifier-rust-cache-key.outputs.cache_key || '' }}
          KD_RUST_CACHE_HIT: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && (steps.verifier-rust-cache.outputs.cache-hit == 'true' && steps.verifier-rust-cache-import.outcome == 'success' && 'true' || 'false') || '' }}
          RUST_CACHE_OS: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && format('{0}-{1}', runner.os, runner.arch) || '' }}
          RUST_CACHE_SCOPE: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && 'linux-source-verifier' || '' }}
          RUST_CACHE_TRUST_CLASS: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && 'independent-verifier' || '' }}
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
        run: python3 -B kit/confinement/linux_source_build.py rust-lock-fetch
      - name: Fetch independent npm tarballs by lock integrity
        id: verifier-npm
        if: ${{ inputs.mode == 'source' }}
        env:
          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.source_path }}
        run: python3 -B kit/confinement/linux_source_build.py npm-tarballs
      - name: Prepare independent offline project inputs
        id: verifier-project
        if: ${{ inputs.mode == 'source' }}
        env:
          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.source_path }}
          NPM_TARBALL_INDEX: ${{ steps.verifier-npm.outputs.tarball_index }}
          RUST_ROOT: ${{ steps.verifier-toolchain.outputs.rust_root }}
          KD_CARGO_FETCH_HOME: ${{ runner.temp }}/kd-verifier-cargo-fetch-home
          EXPECTED_NODE_LOCK_SHA256: ${{ steps.verifier-checkout.outputs.lock_sha256 }}
          EXPECTED_MANIFEST_SHA256: ${{ steps.verifier-checkout.outputs.manifest_sha256 }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          KD_RUST_CACHE_MODE: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && 'read' || 'none' }}
          KD_RUST_CACHE_DIR: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && format('{0}/kd-rust-cache', runner.temp) || '' }}
          KD_RUST_CACHE_KEY: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && steps.verifier-rust-cache-key.outputs.cache_key || '' }}
          KD_RUST_CACHE_HIT: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && (steps.verifier-rust-cache.outputs.cache-hit == 'true' && steps.verifier-rust-cache-import.outcome == 'success' && 'true' || 'false') || '' }}
          RUST_CACHE_OS: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && format('{0}-{1}', runner.os, runner.arch) || '' }}
          RUST_CACHE_SCOPE: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && 'linux-source-verifier' || '' }}
          RUST_CACHE_TRUST_CLASS: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && 'independent-verifier' || '' }}
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
        run: sudo -n --preserve-env=SOURCE_PATH,NPM_TARBALL_INDEX,RUST_ROOT,KD_CARGO_FETCH_HOME,EXPECTED_NODE_LOCK_SHA256,EXPECTED_MANIFEST_SHA256,REQUESTED_SOURCE_SHA,RUNNER_TEMP,GITHUB_OUTPUT,KD_RUST_CACHE_MODE,KD_RUST_CACHE_DIR,KD_RUST_CACHE_KEY,KD_RUST_CACHE_HIT,RUST_CACHE_OS,RUST_CACHE_SCOPE,RUST_CACHE_TRUST_CLASS,CI_REPOSITORY,SOURCE_REPOSITORY_ID,CONTROL_SHA,CI_SHA,CI_REF,CI_EVENT_NAME python3 -B kit/confinement/linux_source_build.py prepare-project
      - name: Re-run independent positive controls before project execution
        id: verifier-recheck
        env:
          KD_CANARY_SECRET: ${{ inputs.mode == 'synthetic' && 'kd-synthetic-standin-NOT-A-SECRET-0123456789abcdef0123456789abcd' || secrets.KD_LINUX_LOG_CANARY }}
          KD_RUST_SYSROOT: ${{ steps.verifier-toolchain.outputs.rust_sysroot }}
          KD_NODE_BIN: ${{ steps.verifier-toolchain.outputs.node_bin }}
        run: |
          set -euo pipefail
          arguments=(--control-sha "$CI_SHA" --runner-uid "$(id -u)" --runner-home "$HOME" --runner-temp "$RUNNER_TEMP" --rust-sysroot "$KD_RUST_SYSROOT" --node-bin "$KD_NODE_BIN")
          if [[ "$CI_MODE" == "synthetic" ]]; then
            arguments+=(--synthetic-standin)
          fi
          sudo -n --preserve-env=KD_CANARY_SECRET python3 -B kit/confinement/linux_boundary.py recheck "${arguments[@]}" --record "$RUNNER_TEMP/kd-records/recheck.json"
      - name: Run independent offline project gates
        id: verifier-gates
        if: ${{ inputs.mode == 'source' }}
        env:
          WORKER_PATH: ${{ steps.verifier-project.outputs.worker_path }}
          CARGO_HOME: ${{ steps.verifier-project.outputs.cargo_home }}
          BROWSER_ROOT: ${{ steps.verifier-toolchain.outputs.browser_root }}
          RUST_ROOT: ${{ steps.verifier-toolchain.outputs.rust_root }}
          NODE_BIN: ${{ steps.verifier-toolchain.outputs.node_bin }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          CI_SHA: ${{ github.sha }}
        run: sudo -n --preserve-env=WORKER_PATH,CARGO_HOME,RUST_ROOT,NODE_BIN,RUNNER_TEMP,REQUESTED_SOURCE_SHA,BROWSER_ROOT,CI_SHA,GITHUB_EVENT_PATH,GITHUB_RUN_ID,GITHUB_RUN_ATTEMPT,GITHUB_WORKFLOW_REF python3 -B kit/confinement/linux_source_build.py gates
      - name: Merge independent confinement records
        if: ${{ always() && steps.verifier-selftest.outcome != 'skipped' && steps.verifier-recheck.outcome != 'skipped' }}
        run: |
          set -euo pipefail
          sudo -n python3 -B kit/confinement/linux_boundary.py merge --selftest "$RUNNER_TEMP/kd-records/selftest.json" --recheck "$RUNNER_TEMP/kd-records/recheck.json" --out "$RUNNER_TEMP/kd-records/merged.json" --reader-uid "$(id -u)" --reader-gid "$(id -g)"
      - name: Export the independent verifier Rust cache after confined work
        id: verifier-rust-cache-export
        if: ${{ success() && steps.verifier-gates.outcome == 'success' && (steps.verifier-rust-cache.outputs.cache-hit != 'true' || steps.verifier-rust-cache-import.outcome != 'success') && steps.verifier-rust-cache-key.outcome == 'success' && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}
        continue-on-error: true
        timeout-minutes: 15
        env:
          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.source_path }}
          WORKER_PATH: ${{ steps.verifier-project.outputs.worker_path }}
          CARGO_HOME: ${{ steps.verifier-project.outputs.cargo_home }}
          KD_RUST_CACHE_MODE: read
          KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-cache
          KD_RUST_CACHE_KEY: ${{ steps.verifier-rust-cache-key.outputs.cache_key }}
          KD_RUST_CACHE_HIT: false
          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}
          RUST_CACHE_SCOPE: linux-source-verifier
          RUST_CACHE_TRUST_CLASS: independent-verifier
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
        run: timeout 10m sudo -n --preserve-env=SOURCE_PATH,WORKER_PATH,CARGO_HOME,RUNNER_TEMP,KD_RUST_CACHE_MODE,KD_RUST_CACHE_DIR,KD_RUST_CACHE_KEY,KD_RUST_CACHE_HIT,RUST_CACHE_OS,RUST_CACHE_SCOPE,RUST_CACHE_TRUST_CLASS,CI_REPOSITORY,SOURCE_REPOSITORY_ID,REQUESTED_SOURCE_SHA,CONTROL_SHA,CI_SHA,CI_REF,CI_EVENT_NAME python3 -B kit/confinement/linux_source_build.py rust-cache-export
      - name: Package the independent verifier Rust cache
        id: verifier-rust-cache-package
        if: ${{ success() && steps.verifier-gates.outcome == 'success' && (steps.verifier-rust-cache.outputs.cache-hit != 'true' || steps.verifier-rust-cache-import.outcome != 'success') && steps.verifier-rust-cache-export.outcome == 'success' && steps.verifier-rust-cache-key.outcome == 'success' && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}
        continue-on-error: true
        timeout-minutes: 50
        env:
          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.source_path }}
          KD_RUST_CACHE_MODE: read
          KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-cache
          KD_RUST_CACHE_KEY: ${{ steps.verifier-rust-cache-key.outputs.cache_key }}
          KD_RUST_CACHE_HIT: false
          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}
          RUST_CACHE_SCOPE: linux-source-verifier
          RUST_CACHE_TRUST_CLASS: independent-verifier
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
          KD_RUST_CACHE_ENCRYPTION_KEY_B64: ${{ secrets.RUST_CACHE_ENCRYPTION_KEY }}
        run: timeout 45m python3 -B kit/confinement/linux_source_build.py rust-cache-package
      - name: Save the independent verifier Rust cache
        continue-on-error: true
        if: ${{ success() && steps.verifier-gates.outcome == 'success' && steps.verifier-rust-cache-package.outcome == 'success' && (steps.verifier-rust-cache.outputs.cache-hit != 'true' || steps.verifier-rust-cache-import.outcome != 'success') && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}
        uses: actions/cache/save@3edfce9056124e459a23f683a21433670d47daca
        with:
          path: ${{ runner.temp }}/kd-rust-cache/rust-cache.tar
          key: ${{ steps.verifier-rust-cache-key.outputs.cache_key }}
      - name: Verify unprivileged proof handoff
        if: ${{ always() && steps.verifier-selftest.outcome != 'skipped' && steps.verifier-recheck.outcome != 'skipped' }}
        run: python3 -B kit/confinement/linux_source_build.py verify-handoff
      - name: Publish confinement verdict
        if: ${{ always() }}
        run: python3 -B kit/confinement/linux_source_build.py verdict
  linux-source-admission-audit:
    needs:
      - linux-source-admission-settings
      - linux-source-admission-unit
      - linux-source-admission-source-read
      - linux-source-admission-verdict
    if: ${{ always() && github.event_name == 'workflow_dispatch' && (github.ref == 'refs/heads/main' || github.ref == 'refs/heads/untrusted') }}
    runs-on: ubuntu-24.04
    environment: ${{ inputs.mode == 'source' && 'linux-source-read' || '' }}
    timeout-minutes: 15
    permissions:
      actions: read
      checks: read
    defaults:
      run:
        shell: bash
    env:
      CI_MODE: ${{ inputs.mode }}
      CONFINEMENT_AUDIT_EXPECTED: ${{ needs.linux-source-admission-settings.outputs.expected }}
      CONFINEMENT_AUDIT_CACHE_KEYS: ${{ (needs.linux-source-admission-source-read.outputs.cache_key != '' && needs.linux-source-admission-verdict.outputs.cache_key != '' && format('{0},{1}', needs.linux-source-admission-source-read.outputs.cache_key, needs.linux-source-admission-verdict.outputs.cache_key)) || needs.linux-source-admission-source-read.outputs.cache_key || needs.linux-source-admission-verdict.outputs.cache_key || '' }}
    steps:
      - name: Fetch exact public control
        run: |
          set -euo pipefail
          git init -q . 2>/dev/null
          git config core.autocrlf false 2>/dev/null
          git remote add origin "${GITHUB_SERVER_URL%/}/${GITHUB_REPOSITORY}.git" 2>/dev/null
          git fetch --quiet --no-tags --depth=1 origin "$GITHUB_REF" 2>/dev/null
          git checkout --quiet --detach FETCH_HEAD 2>/dev/null
          [[ "$(git rev-parse --verify HEAD 2>/dev/null)" == "$GITHUB_SHA" ]]
      - name: Audit logs, artifacts, cache metadata and verdict
        env:
          GITHUB_TOKEN: ${{ github.token }}
          KD_LINUX_LOG_CANARY: ${{ inputs.mode == 'synthetic' && '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' || secrets.KD_LINUX_LOG_CANARY }}
        run: python3 -B kit/confinement/linux_source_build.py audit
"""

LINUX_QUICK_RETURN_WORKFLOW_TEMPLATE = r"""name: core-linux-quick-return
run-name: ${{ (inputs.tests != '' || (inputs.platforms && inputs.platforms != 'all')) && 'DIAGNOSTIC ' || '' }}Linux quick source ${{ inputs.source_sha }}
on:
  workflow_dispatch:
    inputs:
      platforms:
        type: string
        default: all
        description: all preserves this workflow's Linux arm; linux is diagnostic
      tests:
        type: string
        default: ''
        description: Anonymous private target IDs only, up to ten distinct tNN IDs
      source_sha:
        description: Candidate private source commit
        required: true
        type: string
      base_sha:
        description: Admitted source base commit
        required: true
        type: string
      base_branch:
        description: Admitted permanent source branch
        required: true
        type: choice
        options:
          - main
          - develop
          - uat
      fingerprint:
        description: Reviewed source diff fingerprint
        required: true
        type: string
      request_id:
        description: One-use quick request identifier
        required: true
        type: string
      recipient_spki_b64:
        description: Public recipient key in canonical base64
        required: true
        type: string
permissions: {}
jobs:
  core-linux-quick-return-settings:
    if: ${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/untrusted' }}
    runs-on: ubuntu-24.04
    environment: linux-source-read
    timeout-minutes: 15
    permissions:
      actions: read
      contents: read
    outputs:
      expected: ${{ steps.snapshot.outputs.expected }}
      cache_digest: ${{ steps.snapshot.outputs.cache_digest }}
    defaults:
      run:
        shell: bash
    env:
      CI_REPOSITORY: ${{ github.repository }}
      CI_REF: ${{ github.ref }}
      CI_SHA: ${{ github.sha }}
      CI_SERVER_URL: ${{ github.server_url }}
      CI_EVENT_NAME: ${{ github.event_name }}
      CI_MODE: source
      KD_LINUX_TIER: quick
      CACHE_MODE: none
      REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
      REQUESTED_BASE_SHA: ${{ inputs.base_sha }}
      REQUESTED_BASE_BRANCH: ${{ inputs.base_branch }}
      REQUESTED_FINGERPRINT: ${{ inputs.fingerprint }}
      REQUESTED_ENVIRONMENT_NAME: linux-source-read
      SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
      SOURCE_REPOSITORY_OWNER: ${{ secrets.SOURCE_REPOSITORY_OWNER }}
      SOURCE_REPOSITORY_NAME: ${{ secrets.SOURCE_REPOSITORY_NAME }}
      SOURCE_READER_INSTALLATION_ID: ${{ vars.SOURCE_READER_INSTALLATION_ID }}
      SOURCE_READER_CLIENT_ID: ${{ vars.SOURCE_READER_CLIENT_ID }}
      LINUX_SOURCE_ALLOWED_SHA: ${{ vars.LINUX_QUICK_ALLOWED_SHA }}
      LINUX_SOURCE_ALLOWED_BASE_SHA: ${{ vars.LINUX_QUICK_ALLOWED_BASE_SHA }}
      LINUX_SOURCE_ALLOWED_BASE_BRANCH: ${{ vars.LINUX_QUICK_ALLOWED_BASE_BRANCH }}
      LINUX_SOURCE_ALLOWED_FINGERPRINT: ${{ vars.LINUX_QUICK_ALLOWED_FINGERPRINT }}
      LINUX_SOURCE_ALLOWED_CONTROL_SHA: ${{ vars.LINUX_QUICK_ALLOWED_CONTROL_SHA }}
      LINUX_SOURCE_ENVIRONMENT_NAME: ${{ vars.LINUX_QUICK_ENVIRONMENT_NAME }}
      LINUX_SOURCE_ENVIRONMENT_ID: ${{ vars.LINUX_QUICK_ENVIRONMENT_ID }}
      LINUX_SOURCE_MAIN_BRANCH_POLICY_ID: ${{ vars.LINUX_QUICK_MAIN_BRANCH_POLICY_ID }}
      LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID: ${{ vars.LINUX_QUICK_UNTRUSTED_BRANCH_POLICY_ID }}
      LINUX_API_FEATURE_GATE_NAMES: api_feature_clippy,api_feature_tests
      KD_QUICK_REQUEST_ID: ${{ inputs.request_id }}
      KD_QUICK_RECIPIENT_SPKI_B64: ${{ inputs.recipient_spki_b64 }}
      KD_QUICK_ALLOWED_REQUEST_ID: ${{ vars.LINUX_QUICK_ALLOWED_REQUEST_ID }}
      KD_QUICK_ALLOWED_RECIPIENT_FINGERPRINT: ${{ vars.LINUX_QUICK_ALLOWED_RECIPIENT_FINGERPRINT }}
      KD_QUICK_ALLOWED_NONCE: ${{ vars.LINUX_QUICK_ALLOWED_NONCE }}
      KD_QUICK_ALLOWED_EXPIRY: ${{ vars.LINUX_QUICK_ALLOWED_EXPIRY }}
    steps:
      - name: Fetch exact public control
        run: |
          set -euo pipefail
          [[ "$CI_REPOSITORY" == "keeldock-platform/platform-ci" && "$CI_SERVER_URL" == "https://github.com" ]]
          [[ "$CI_REF" == "refs/heads/untrusted" ]]
          [[ "$CI_SHA" =~ ^[a-f0-9]{40}$ ]]
          git init -q . 2>/dev/null
          git config core.autocrlf false 2>/dev/null
          git remote add origin "${CI_SERVER_URL%/}/${CI_REPOSITORY}.git" 2>/dev/null
          git fetch --quiet --no-tags --depth=1 origin "$CI_REF" 2>/dev/null
          git checkout --quiet --detach FETCH_HEAD 2>/dev/null
          [[ "$(git rev-parse --verify HEAD 2>/dev/null)" == "$CI_SHA" ]]
      - name: Validate quick request and binding
        run: python3 -B core-ci/linux_quick_return.py preflight
      - name: Snapshot cache inventory and validate preflight
        id: snapshot
        env:
          GITHUB_TOKEN: ${{ github.token }}
        run: python3 -B kit/confinement/linux_source_build.py snapshot
  core-linux-quick-return-unit:
    needs: core-linux-quick-return-settings
    if: ${{ github.event_name == 'workflow_dispatch' && needs.core-linux-quick-return-settings.result == 'success' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    permissions: {}
    defaults:
      run:
        shell: bash
    env:
      CI_REPOSITORY: ${{ github.repository }}
      CI_REF: ${{ github.ref }}
      CI_SHA: ${{ github.sha }}
      CI_SERVER_URL: ${{ github.server_url }}
      CI_EVENT_NAME: ${{ github.event_name }}
      CI_WORKSPACE: ${{ github.workspace }}
    steps:
      - name: Fetch exact public control
        run: |
          set -euo pipefail
          [[ "$CI_REPOSITORY" == "keeldock-platform/platform-ci" && "$CI_SERVER_URL" == "https://github.com" ]]
          [[ "$CI_REF" == "refs/heads/untrusted" ]]
          [[ "$CI_SHA" =~ ^[a-f0-9]{40}$ ]]
          git init -q . 2>/dev/null
          git config core.autocrlf false 2>/dev/null
          git remote add origin "${CI_SERVER_URL%/}/${CI_REPOSITORY}.git" 2>/dev/null
          git fetch --quiet --no-tags --depth=1 origin "$CI_REF" 2>/dev/null
          git checkout --quiet --detach FETCH_HEAD 2>/dev/null
          [[ "$(git rev-parse --verify HEAD 2>/dev/null)" == "$CI_SHA" ]]
      - name: Run unprivileged source-free checks
        run: |
          set -euo pipefail
          python3 -B kit/bootstrap/test_policy.py
          python3 -B kit/bootstrap/test_policy_linux.py
          python3 -B kit/bootstrap/test_public_tree.py
          python3 -B kit/confinement/test_linux_boundary.py
          python3 -B kit/confinement/test_linux_session.py
          python3 -B kit/confinement/test_linux_source_build.py
          python3 -B core-ci/test_linux_quick_return.py
          python3 -B core-ci/test_separation.py
          python3 -B kit/bootstrap/check_candidate.py --root "$CI_WORKSPACE" --pool platform --sha "$CI_SHA"
  core-linux-quick-return-producer:
    needs:
      - core-linux-quick-return-settings
      - core-linux-quick-return-unit
    if: ${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/untrusted' && needs.core-linux-quick-return-settings.result == 'success' && needs.core-linux-quick-return-unit.result == 'success' }}
    runs-on: ubuntu-24.04
    environment: linux-source-read
    timeout-minutes: 350
    permissions:
      actions: read
      contents: read
    defaults:
      run:
        shell: bash
    env:
      CI_REPOSITORY: ${{ github.repository }}
      CI_REF: ${{ github.ref }}
      CI_SHA: ${{ github.sha }}
      CI_SERVER_URL: ${{ github.server_url }}
      CI_EVENT_NAME: ${{ github.event_name }}
      CI_MODE: source
      CI_WORKSPACE: ${{ github.workspace }}
      KD_LINUX_TIER: quick
      CACHE_MODE: none
      REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
      REQUESTED_BASE_SHA: ${{ inputs.base_sha }}
      REQUESTED_BASE_BRANCH: ${{ inputs.base_branch }}
      REQUESTED_FINGERPRINT: ${{ inputs.fingerprint }}
      REQUESTED_ENVIRONMENT_NAME: linux-source-read
      SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
      SOURCE_REPOSITORY_OWNER: ${{ secrets.SOURCE_REPOSITORY_OWNER }}
      SOURCE_REPOSITORY_NAME: ${{ secrets.SOURCE_REPOSITORY_NAME }}
      SOURCE_READER_INSTALLATION_ID: ${{ vars.SOURCE_READER_INSTALLATION_ID }}
      SOURCE_READER_CLIENT_ID: ${{ vars.SOURCE_READER_CLIENT_ID }}
      LINUX_SOURCE_ALLOWED_SHA: ${{ vars.LINUX_QUICK_ALLOWED_SHA }}
      LINUX_SOURCE_ALLOWED_BASE_SHA: ${{ vars.LINUX_QUICK_ALLOWED_BASE_SHA }}
      LINUX_SOURCE_ALLOWED_BASE_BRANCH: ${{ vars.LINUX_QUICK_ALLOWED_BASE_BRANCH }}
      LINUX_SOURCE_ALLOWED_FINGERPRINT: ${{ vars.LINUX_QUICK_ALLOWED_FINGERPRINT }}
      LINUX_SOURCE_ALLOWED_CONTROL_SHA: ${{ vars.LINUX_QUICK_ALLOWED_CONTROL_SHA }}
      LINUX_SOURCE_ENVIRONMENT_NAME: ${{ vars.LINUX_QUICK_ENVIRONMENT_NAME }}
      LINUX_SOURCE_ENVIRONMENT_ID: ${{ vars.LINUX_QUICK_ENVIRONMENT_ID }}
      LINUX_SOURCE_MAIN_BRANCH_POLICY_ID: ${{ vars.LINUX_QUICK_MAIN_BRANCH_POLICY_ID }}
      LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID: ${{ vars.LINUX_QUICK_UNTRUSTED_BRANCH_POLICY_ID }}
      LINUX_API_FEATURE_GATE_NAMES: api_feature_clippy,api_feature_tests
      KD_QUICK_REQUEST_ID: ${{ inputs.request_id }}
      KD_QUICK_RECIPIENT_SPKI_B64: ${{ inputs.recipient_spki_b64 }}
      KD_QUICK_ALLOWED_REQUEST_ID: ${{ vars.LINUX_QUICK_ALLOWED_REQUEST_ID }}
      KD_QUICK_ALLOWED_RECIPIENT_FINGERPRINT: ${{ vars.LINUX_QUICK_ALLOWED_RECIPIENT_FINGERPRINT }}
      KD_QUICK_ALLOWED_NONCE: ${{ vars.LINUX_QUICK_ALLOWED_NONCE }}
      KD_QUICK_ALLOWED_EXPIRY: ${{ vars.LINUX_QUICK_ALLOWED_EXPIRY }}
    steps:
      - name: Fetch exact public control
        run: |
          set -euo pipefail
          [[ "$CI_REPOSITORY" == "keeldock-platform/platform-ci" && "$CI_SERVER_URL" == "https://github.com" ]]
          [[ "$CI_REF" == "refs/heads/untrusted" ]]
          [[ "$CI_SHA" =~ ^[a-f0-9]{40}$ ]]
          git init -q . 2>/dev/null
          git config core.autocrlf false 2>/dev/null
          git remote add origin "${CI_SERVER_URL%/}/${CI_REPOSITORY}.git" 2>/dev/null
          git fetch --quiet --no-tags --depth=1 origin "$CI_REF" 2>/dev/null
          git checkout --quiet --detach FETCH_HEAD 2>/dev/null
          [[ "$(git rev-parse --verify HEAD 2>/dev/null)" == "$CI_SHA" ]]
      - name: Repeat quick preflight before source read
        env:
          GITHUB_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          python3 -B core-ci/linux_quick_return.py preflight
          python3 -B kit/confinement/linux_source_build.py preflight
      - name: Record image and fetch pinned Rust and Node toolchains
        id: toolchains
        env:
          KD_BROWSER_TIER: "1"
        run: python3 -B kit/confinement/linux_source_build.py toolchains
      - name: Harden runner paths before the proof
        run: |
          set -euo pipefail
          sudo -n python3 -B kit/confinement/linux_boundary.py harden --runner-uid "$(id -u)" --runner-home "$HOME" --runner-temp "$RUNNER_TEMP"
      - name: Boundary self-test before source-reader mint
        id: selftest
        env:
          KD_CANARY_SECRET: ${{ secrets.KD_LINUX_LOG_CANARY }}
          KD_RUST_SYSROOT: ${{ steps.toolchains.outputs.rust_sysroot }}
          KD_NODE_BIN: ${{ steps.toolchains.outputs.node_bin }}
        run: |
          set -euo pipefail
          arguments=(--control-sha "$CI_SHA" --runner-uid "$(id -u)" --runner-home "$HOME" --runner-temp "$RUNNER_TEMP" --rust-sysroot "$KD_RUST_SYSROOT" --node-bin "$KD_NODE_BIN")
          sudo -n --preserve-env=KD_CANARY_SECRET python3 -B kit/confinement/linux_boundary.py selftest "${arguments[@]}" --record "$RUNNER_TEMP/kd-records/selftest.json"
      - name: Mint scoped source-reader token
        id: source-reader-token
        uses: actions/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510
        env:
          SOURCE_READER_PRIVATE_KEY: ${{ secrets.SOURCE_READER_PRIVATE_KEY }}
        with:
          client-id: ${{ vars.SOURCE_READER_CLIENT_ID }}
          private-key: ${{ env.SOURCE_READER_PRIVATE_KEY }}
          owner: ${{ secrets.SOURCE_REPOSITORY_OWNER }}
          repositories: ${{ secrets.SOURCE_REPOSITORY_NAME }}
          permission-contents: read
          skip-token-revoke: true # zizmor: ignore[github-app] -- Always-run explicit early revocation is followed by a 401 rejection check.
      - name: Verify selected installation identity
        env:
          EXPECTED_INSTALLATION_ID: ${{ vars.SOURCE_READER_INSTALLATION_ID }}
          ACTUAL_INSTALLATION_ID: ${{ steps.source-reader-token.outputs.installation-id }}
        run: |
          set -euo pipefail
          [[ "$EXPECTED_INSTALLATION_ID" =~ ^[1-9][0-9]{0,18}$ ]]
          [[ "$ACTUAL_INSTALLATION_ID" =~ ^[1-9][0-9]{0,18}$ && "$ACTUAL_INSTALLATION_ID" == "$EXPECTED_INSTALLATION_ID" ]]
          printf '%s\n' "linux-source-installation=verified id=$ACTUAL_INSTALLATION_ID"
      - name: Fetch exact source and verify binding, tree, signatures and committed locks
        id: checkout
        env:
          SOURCE_READER_TOKEN: ${{ steps.source-reader-token.outputs.token }}
        run: python3 -B kit/confinement/linux_source_build.py checkout
      - name: Revoke source-reader token and verify rejection
        if: ${{ always() && steps.source-reader-token.outputs.token != '' }}
        env:
          SOURCE_READER_TOKEN: ${{ steps.source-reader-token.outputs.token }}
        run: python3 -B kit/confinement/linux_source_build.py revoke
      - name: Fetch Rust dependencies from the committed lockfiles
        id: cargo-fetch
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          RUST_ROOT: ${{ steps.toolchains.outputs.rust_root }}
          KD_CARGO_FETCH_HOME: ${{ runner.temp }}/kd-quick-cargo-fetch-home
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
        run: python3 -B kit/confinement/linux_source_build.py rust-lock-fetch
      - name: Fetch npm tarballs by committed lock integrity
        id: npm-tarballs
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
        run: python3 -B kit/confinement/linux_source_build.py npm-tarballs
      - name: Prepare offline project inputs
        id: project-deps
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
          NPM_TARBALL_INDEX: ${{ steps.npm-tarballs.outputs.tarball_index }}
          RUST_ROOT: ${{ steps.toolchains.outputs.rust_root }}
          KD_CARGO_FETCH_HOME: ${{ runner.temp }}/kd-quick-cargo-fetch-home
          EXPECTED_NODE_LOCK_SHA256: ${{ steps.checkout.outputs.lock_sha256 }}
          EXPECTED_MANIFEST_SHA256: ${{ steps.checkout.outputs.manifest_sha256 }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
          CI_REPOSITORY: ${{ github.repository }}
          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}
          CONTROL_SHA: ${{ github.sha }}
          CI_SHA: ${{ github.sha }}
          CI_REF: ${{ github.ref }}
          CI_EVENT_NAME: ${{ github.event_name }}
        run: sudo -n --preserve-env=SOURCE_PATH,NPM_TARBALL_INDEX,RUST_ROOT,KD_CARGO_FETCH_HOME,EXPECTED_NODE_LOCK_SHA256,EXPECTED_MANIFEST_SHA256,REQUESTED_SOURCE_SHA,RUNNER_TEMP,GITHUB_OUTPUT,CI_REPOSITORY,SOURCE_REPOSITORY_ID,CONTROL_SHA,CI_SHA,CI_REF,CI_EVENT_NAME python3 -B kit/confinement/linux_source_build.py prepare-project
      - name: Re-run positive controls immediately before the first project command
        id: recheck
        env:
          KD_CANARY_SECRET: ${{ secrets.KD_LINUX_LOG_CANARY }}
          KD_RUST_SYSROOT: ${{ steps.toolchains.outputs.rust_sysroot }}
          KD_NODE_BIN: ${{ steps.toolchains.outputs.node_bin }}
        run: |
          set -euo pipefail
          arguments=(--control-sha "$CI_SHA" --runner-uid "$(id -u)" --runner-home "$HOME" --runner-temp "$RUNNER_TEMP" --rust-sysroot "$KD_RUST_SYSROOT" --node-bin "$KD_NODE_BIN")
          sudo -n --preserve-env=KD_CANARY_SECRET python3 -B kit/confinement/linux_boundary.py recheck "${arguments[@]}" --record "$RUNNER_TEMP/kd-records/recheck.json"
      - name: Run all offline project gates
        id: gates
        env:
          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}
          NPM_TARBALL_INDEX: ${{ steps.npm-tarballs.outputs.tarball_index }}
          RUST_ROOT: ${{ steps.toolchains.outputs.rust_root }}
          NODE_BIN: ${{ steps.toolchains.outputs.node_bin }}
          WORKER_PATH: ${{ steps.project-deps.outputs.worker_path }}
          CARGO_HOME: ${{ steps.project-deps.outputs.cargo_home }}
          BROWSER_ROOT: ${{ steps.toolchains.outputs.browser_root }}
          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}
        run: sudo -n --preserve-env=WORKER_PATH,CARGO_HOME,RUST_ROOT,NODE_BIN,RUNNER_TEMP,REQUESTED_SOURCE_SHA,BROWSER_ROOT,CI_SHA,GITHUB_EVENT_PATH,GITHUB_RUN_ID,GITHUB_RUN_ATTEMPT,GITHUB_WORKFLOW_REF python3 -B kit/confinement/linux_source_build.py gates
      - name: Merge confinement phase records
        if: ${{ always() && steps.selftest.outcome != 'skipped' && steps.recheck.outcome != 'skipped' }}
        run: |
          set -euo pipefail
          sudo -n python3 -B kit/confinement/linux_boundary.py merge --selftest "$RUNNER_TEMP/kd-records/selftest.json" --recheck "$RUNNER_TEMP/kd-records/recheck.json" --out "$RUNNER_TEMP/kd-records/merged.json"
      - name: Encrypt bounded quick return
        id: encrypt
        if: ${{ always() && steps.gates.outcome != 'skipped' }}
        env:
          NODE_BIN: ${{ steps.toolchains.outputs.node_bin }}
          WORKER_PATH: ${{ steps.project-deps.outputs.worker_path }}
        run: python3 -B core-ci/linux_quick_return.py encrypt --reader-uid "$(id -u)" --reader-gid "$(id -g)"
      - name: Upload the single encrypted member
        id: uploader
        if: ${{ always() && steps.encrypt.outcome == 'success' }}
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: linux-quick-${{ inputs.request_id }}
          path: ${{ runner.temp }}/kd-quick-upload/
          archive: true
          retention-days: 1
          compression-level: 0
          overwrite: false
          include-hidden-files: false
          if-no-files-found: error
      - name: Record quick return counts
        if: ${{ always() && steps.uploader.outcome == 'success' }}
        env:
          ARTIFACT_ID: ${{ steps.uploader.outputs.artifact-id }}
          KD_QUICK_GATES_SELECTED: ${{ steps.encrypt.outputs.gates_selected }}
          KD_QUICK_GATES_PASSED: ${{ steps.encrypt.outputs.gates_passed }}
          KD_QUICK_GATES_FAILED: ${{ steps.encrypt.outputs.gates_failed }}
        run: |
          set -euo pipefail
          [[ "$GITHUB_RUN_ATTEMPT" == "1" && "$ARTIFACT_ID" =~ ^[1-9][0-9]{0,18}$ ]]
          line="$(python3 -B core-ci/linux_quick_return.py record)"
          printf '%s\n' "$line" >> "$GITHUB_STEP_SUMMARY"
          printf '%s\n' "$line"
      - name: Remove staged ciphertext
        if: ${{ always() }}
        run: |
          set -euo pipefail
          staged_dir="${RUNNER_TEMP%/}/kd-quick-upload"
          if [[ -d "$staged_dir" && ! -L "$staged_dir" ]]; then rm -rf -- "$staged_dir"; fi
  core-linux-quick-return-audit:
    needs:
      - core-linux-quick-return-settings
      - core-linux-quick-return-unit
      - core-linux-quick-return-producer
    if: ${{ always() && github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/untrusted' }}
    runs-on: ubuntu-24.04
    environment: linux-source-read
    timeout-minutes: 15
    permissions:
      actions: read
      checks: read
    defaults:
      run:
        shell: bash
    env:
      CI_MODE: source
      KD_LINUX_TIER: quick
      CONFINEMENT_AUDIT_EXPECTED: ${{ needs.core-linux-quick-return-settings.outputs.expected }}
    steps:
      - name: Fetch exact public control
        run: |
          set -euo pipefail
          git init -q . 2>/dev/null
          git config core.autocrlf false 2>/dev/null
          git remote add origin "${GITHUB_SERVER_URL%/}/${GITHUB_REPOSITORY}.git" 2>/dev/null
          git fetch --quiet --no-tags --depth=1 origin "$GITHUB_REF" 2>/dev/null
          git checkout --quiet --detach FETCH_HEAD 2>/dev/null
          [[ "$(git rev-parse --verify HEAD 2>/dev/null)" == "$GITHUB_SHA" ]]
      - name: Audit logs, artifact, cache metadata and quick return
        env:
          GITHUB_TOKEN: ${{ github.token }}
          KD_LINUX_LOG_CANARY: ${{ secrets.KD_LINUX_LOG_CANARY }}
        run: python3 -B kit/confinement/linux_source_build.py audit
"""

WORKFLOW_TEMPLATES = {
    "linux-confinement": LINUX_CONFINEMENT_WORKFLOW_TEMPLATE,
    "linux-confinement-diagnostic": LINUX_CONFINEMENT_DIAGNOSTIC_WORKFLOW_TEMPLATE,
    "linux-source-admission": LINUX_SOURCE_ADMISSION_WORKFLOW_TEMPLATE,
    "core-linux-quick-return": LINUX_QUICK_RETURN_WORKFLOW_TEMPLATE,
}
WORKFLOW_SHA256 = {}
CANDIDATE_WORKFLOWS = (
    (".github/workflows/linux-confinement.yml", "linux-confinement", "linux-workflow-too-large"),
    (
        ".github/workflows/windows-confinement-diagnostic.yml",
        "linux-confinement-diagnostic",
        "linux-confinement-diagnostic-workflow-too-large",
    ),
    (
        ".github/workflows/linux-source-admission.yml",
        "linux-source-admission",
        "linux-source-admission-workflow-too-large",
    ),
    (
        ".github/workflows/core-linux-quick-return.yml",
        "core-linux-quick-return",
        "core-linux-quick-return-workflow-too-large",
    ),
)

