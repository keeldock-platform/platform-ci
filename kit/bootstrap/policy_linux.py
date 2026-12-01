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

LINUX_SOURCE_ADMISSION_WORKFLOW_TEMPLATE = (
    "name: linux-source-admission\nrun-name: ${{ (inputs.tests != '' || (inputs.platforms && inp"
    "uts.platforms != 'all')) && 'DIAGNOSTIC ' || '' }}Linux admission ${{ inputs.mode }} ${{ i"
    "nputs.mode == 'source' && inputs.source_sha || 'synthetic' }}\non:\n  workflow_dispatch:\n  "
    "  inputs:\n      mode:\n        description: Run the synthetic proof or the bound source can"
    "didate\n        required: true\n        type: choice\n        options:\n          - syntheti"
    "c\n          - source\n        default: synthetic\n      platforms:\n        type: string\n "
    "       default: all\n        description: all preserves this workflow's Linux arm; linux is"
    " diagnostic\n      tests:\n        type: string\n        default: ''\n        description: A"
    "nonymous private target IDs only, up to ten distinct tNN IDs\n      source_sha:\n        des"
    "cription: Bound private source commit\n        required: false\n        type: string\n      "
    "base_sha:\n        description: Admitted source base commit\n        required: false\n      "
    "  type: string\n      base_branch:\n        description: Admitted permanent source branch\n "
    "       required: false\n        type: choice\n        options:\n          - main\n          "
    "- develop\n          - uat\n      fingerprint:\n        description: Reviewed source diff fi"
    "ngerprint\n        required: false\n        type: string\n      environment_name:\n        d"
    "escription: Protected source-read environment\n        required: false\n        type: string"
    "\n        default: linux-source-read\npermissions: {}\nconcurrency:\n  group: ${{ github.rep"
    "ository == 'keeldock-platform/platform-ci' && 'platform-rust-cache-inventory' || format('p"
    "latform-ci-run-{0}-{1}-{2}', github.workflow, github.run_id, github.run_attempt) }}\n  canc"
    "el-in-progress: false\njobs:\n  linux-source-admission-settings:\n    if: ${{ github.event_n"
    "ame == 'workflow_dispatch' && (github.ref == 'refs/heads/main' || github.ref == 'refs/head"
    "s/untrusted') && (inputs.mode == 'source' || (inputs.mode == 'synthetic' && github.ref == "
    "'refs/heads/main')) }}\n    runs-on: ubuntu-24.04\n    environment: ${{ inputs.mode == 'sour"
    "ce' && 'linux-source-read' || '' }}\n    timeout-minutes: 15\n    permissions:\n      action"
    "s: read\n      contents: read\n    outputs:\n      mode: ${{ inputs.mode }}\n      expected:"
    " ${{ steps.snapshot.outputs.expected || steps.identity.outputs.expected }}\n      cache_dig"
    "est: ${{ steps.snapshot.outputs.cache_digest }}\n    defaults:\n      run:\n        shell: b"
    "ash\n    env:\n      CI_REPOSITORY: ${{ github.repository }}\n      CI_REF: ${{ github.ref }"
    "}\n      CI_SHA: ${{ github.sha }}\n      CI_SERVER_URL: ${{ github.server_url }}\n      CI_"
    "EVENT_NAME: ${{ github.event_name }}\n      CI_MODE: ${{ inputs.mode }}\n      CACHE_MODE: n"
    "one\n      REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}\n      REQUESTED_BASE_SHA: ${{ inp"
    "uts.base_sha }}\n      REQUESTED_BASE_BRANCH: ${{ inputs.base_branch }}\n      REQUESTED_FIN"
    "GERPRINT: ${{ inputs.fingerprint }}\n      REQUESTED_ENVIRONMENT_NAME: ${{ inputs.environme"
    "nt_name }}\n      SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}\n      SOURCE_REPOS"
    "ITORY_OWNER: ${{ secrets.SOURCE_REPOSITORY_OWNER }}\n      SOURCE_REPOSITORY_NAME: ${{ secr"
    "ets.SOURCE_REPOSITORY_NAME }}\n      SOURCE_READER_INSTALLATION_ID: ${{ vars.SOURCE_READER_"
    "INSTALLATION_ID }}\n      SOURCE_READER_CLIENT_ID: ${{ vars.SOURCE_READER_CLIENT_ID }}\n    "
    "  LINUX_SOURCE_ALLOWED_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_SHA }}\n      LINUX_SOURCE_ALLOWE"
    "D_BASE_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_BASE_SHA }}\n      LINUX_SOURCE_ALLOWED_BASE_BRAN"
    "CH: ${{ vars.LINUX_SOURCE_ALLOWED_BASE_BRANCH }}\n      LINUX_SOURCE_ALLOWED_FINGERPRINT: $"
    "{{ vars.LINUX_SOURCE_ALLOWED_FINGERPRINT }}\n      LINUX_SOURCE_ALLOWED_CONTROL_SHA: ${{ va"
    "rs.LINUX_SOURCE_ALLOWED_CONTROL_SHA }}\n      LINUX_SOURCE_ENVIRONMENT_NAME: ${{ vars.LINUX"
    "_SOURCE_ENVIRONMENT_NAME }}\n      LINUX_SOURCE_ENVIRONMENT_ID: ${{ vars.LINUX_SOURCE_ENVIR"
    "ONMENT_ID }}\n      LINUX_SOURCE_MAIN_BRANCH_POLICY_ID: ${{ vars.LINUX_SOURCE_MAIN_BRANCH_P"
    "OLICY_ID }}\n      LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID: ${{ vars.LINUX_SOURCE_UNTRUSTED"
    "_BRANCH_POLICY_ID }}\n      LINUX_API_FEATURE_GATE_NAMES: api_feature_clippy,api_feature_te"
    "sts\n    steps:\n      - name: Fetch exact public control\n        run: |\n          set -eu"
    "o pipefail\n          [[ \"$CI_REPOSITORY\" == \"keeldock-platform/platform-ci\" && \"$CI_SE"
    "RVER_URL\" == \"https://github.com\" ]]\n          [[ \"$CI_REF\" == \"refs/heads/main\" || "
    "\"$CI_REF\" == \"refs/heads/untrusted\" ]]\n          [[ \"$CI_SHA\" =~ ^[a-f0-9]{40}$ ]]\n "
    "         git init -q . 2>/dev/null\n          git config core.autocrlf false 2>/dev/null\n  "
    "        git remote add origin \"${CI_SERVER_URL%/}/${CI_REPOSITORY}.git\" 2>/dev/null\n     "
    "     git fetch --quiet --no-tags --depth=1 origin \"$CI_REF\" 2>/dev/null\n          git che"
    "ckout --quiet --detach FETCH_HEAD 2>/dev/null\n          [[ \"$(git rev-parse --verify HEAD "
    "2>/dev/null)\" == \"$CI_SHA\" ]]\n      - name: Prepare audit identity\n        id: identity"
    "\n        run: python3 -B kit/confinement/linux_source_build.py audit-expected\n      - name"
    ": Snapshot cache inventory and validate preflight\n        id: snapshot\n        env:\n     "
    "     GITHUB_TOKEN: ${{ github.token }}\n        run: python3 -B kit/confinement/linux_sourc"
    "e_build.py snapshot\n  linux-source-admission-unit:\n    needs: linux-source-admission-setti"
    "ngs\n    if: ${{ github.event_name == 'workflow_dispatch' && needs.linux-source-admission-s"
    "ettings.result == 'success' }}\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n    perm"
    "issions: {}\n    defaults:\n      run:\n        shell: bash\n    env:\n      CI_REPOSITORY: "
    "${{ github.repository }}\n      CI_REF: ${{ github.ref }}\n      CI_SHA: ${{ github.sha }}\n"
    "      CI_SERVER_URL: ${{ github.server_url }}\n      CI_EVENT_NAME: ${{ github.event_name }"
    "}\n      CI_WORKSPACE: ${{ github.workspace }}\n    steps:\n      - name: Fetch exact public"
    " control\n        run: |\n          set -euo pipefail\n          [[ \"$CI_REPOSITORY\" == \""
    "keeldock-platform/platform-ci\" && \"$CI_SERVER_URL\" == \"https://github.com\" ]]\n        "
    "  [[ \"$CI_REF\" == \"refs/heads/main\" || \"$CI_REF\" == \"refs/heads/untrusted\" ]]\n     "
    "     [[ \"$CI_SHA\" =~ ^[a-f0-9]{40}$ ]]\n          git init -q . 2>/dev/null\n          git"
    " config core.autocrlf false 2>/dev/null\n          git remote add origin \"${CI_SERVER_URL%/"
    "}/${CI_REPOSITORY}.git\" 2>/dev/null\n          git fetch --quiet --no-tags --depth=1 origin"
    " \"$CI_REF\" 2>/dev/null\n          git checkout --quiet --detach FETCH_HEAD 2>/dev/null\n  "
    "        [[ \"$(git rev-parse --verify HEAD 2>/dev/null)\" == \"$CI_SHA\" ]]\n      - name: R"
    "un unprivileged source-free checks\n        env:\n          CI_WORKSPACE: ${{ github.workspa"
    "ce }}\n        run: |\n          set -euo pipefail\n          python3 -B kit/bootstrap/test_"
    "policy.py\n          python3 -B kit/bootstrap/test_policy_linux.py\n          python3 -B kit"
    "/bootstrap/test_public_tree.py\n          python3 -B kit/confinement/test_linux_harness.py\n"
    "          python3 -B kit/confinement/test_linux_boundary.py\n          python3 -B kit/confi"
    "nement/test_linux_session.py\n          python3 -B kit/confinement/test_linux_canaries.py\n "
    "         python3 -B kit/confinement/test_linux_channels.py\n          python3 -B kit/confin"
    "ement/test_linux_source_build.py\n          python3 -B kit/bootstrap/check_candidate.py --r"
    "oot \"$CI_WORKSPACE\" --pool platform --sha \"$CI_SHA\"\n  linux-source-admission-source-rea"
    "d:\n    needs:\n      - linux-source-admission-settings\n      - linux-source-admission-unit"
    "\n    if: ${{ github.event_name == 'workflow_dispatch' && needs.linux-source-admission-sett"
    "ings.result == 'success' && needs.linux-source-admission-unit.result == 'success' && (inpu"
    "ts.mode == 'source' || (inputs.mode == 'synthetic' && github.ref == 'refs/heads/main')) &&"
    " (github.ref == 'refs/heads/main' || github.ref == 'refs/heads/untrusted') }}\n    outputs:"
    "\n      cache_key: ${{ steps.rust-cache-key.outputs.cache_key }}\n    runs-on: ubuntu-24.04"
    "\n    environment: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && 'linux"
    "-source-read-main' || inputs.mode == 'source' && 'linux-source-read' || '' }}\n    timeout-"
    "minutes: 350\n    permissions:\n      actions: read\n      contents: read\n    defaults:\n  "
    "    run:\n        shell: bash\n    env:\n      CI_REPOSITORY: ${{ github.repository }}\n    "
    "  CI_REF: ${{ github.ref }}\n      CI_SHA: ${{ github.sha }}\n      CI_SERVER_URL: ${{ githu"
    "b.server_url }}\n      CI_EVENT_NAME: ${{ github.event_name }}\n      CI_MODE: ${{ inputs.mo"
    "de }}\n      CI_WORKSPACE: ${{ github.workspace }}\n      CACHE_MODE: none\n      REQUESTED_"
    "SOURCE_SHA: ${{ inputs.source_sha }}\n      REQUESTED_BASE_SHA: ${{ inputs.base_sha }}\n    "
    "  REQUESTED_BASE_BRANCH: ${{ inputs.base_branch }}\n      REQUESTED_FINGERPRINT: ${{ inputs"
    ".fingerprint }}\n      REQUESTED_ENVIRONMENT_NAME: ${{ inputs.environment_name }}\n      SOU"
    "RCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}\n      SOURCE_REPOSITORY_OWNER: ${{ sec"
    "rets.SOURCE_REPOSITORY_OWNER }}\n      SOURCE_REPOSITORY_NAME: ${{ secrets.SOURCE_REPOSITOR"
    "Y_NAME }}\n      SOURCE_READER_INSTALLATION_ID: ${{ vars.SOURCE_READER_INSTALLATION_ID }}\n "
    "     SOURCE_READER_CLIENT_ID: ${{ vars.SOURCE_READER_CLIENT_ID }}\n      LINUX_SOURCE_ALLOW"
    "ED_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_SHA }}\n      LINUX_SOURCE_ALLOWED_BASE_SHA: ${{ vars"
    ".LINUX_SOURCE_ALLOWED_BASE_SHA }}\n      LINUX_SOURCE_ALLOWED_BASE_BRANCH: ${{ vars.LINUX_S"
    "OURCE_ALLOWED_BASE_BRANCH }}\n      LINUX_SOURCE_ALLOWED_FINGERPRINT: ${{ vars.LINUX_SOURCE"
    "_ALLOWED_FINGERPRINT }}\n      LINUX_SOURCE_ALLOWED_CONTROL_SHA: ${{ vars.LINUX_SOURCE_ALLO"
    "WED_CONTROL_SHA }}\n      LINUX_SOURCE_ENVIRONMENT_NAME: ${{ vars.LINUX_SOURCE_ENVIRONMENT_"
    "NAME }}\n      LINUX_SOURCE_ENVIRONMENT_ID: ${{ vars.LINUX_SOURCE_ENVIRONMENT_ID }}\n      L"
    "INUX_SOURCE_MAIN_BRANCH_POLICY_ID: ${{ vars.LINUX_SOURCE_MAIN_BRANCH_POLICY_ID }}\n      LI"
    "NUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID: ${{ vars.LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID }}"
    "\n      LINUX_API_FEATURE_GATE_NAMES: api_feature_clippy,api_feature_tests\n    steps:\n    "
    "  - name: Fetch exact public control\n        run: |\n          set -euo pipefail\n         "
    " [[ \"$CI_REPOSITORY\" == \"keeldock-platform/platform-ci\" && \"$CI_SERVER_URL\" == \"https"
    "://github.com\" ]]\n          [[ \"$CI_REF\" == \"refs/heads/main\" || \"$CI_REF\" == \"refs"
    "/heads/untrusted\" ]]\n          [[ \"$CI_SHA\" =~ ^[a-f0-9]{40}$ ]]\n          git init -q "
    ". 2>/dev/null\n          git config core.autocrlf false 2>/dev/null\n          git remote ad"
    "d origin \"${CI_SERVER_URL%/}/${CI_REPOSITORY}.git\" 2>/dev/null\n          git fetch --quie"
    "t --no-tags --depth=1 origin \"$CI_REF\" 2>/dev/null\n          git checkout --quiet --detac"
    "h FETCH_HEAD 2>/dev/null\n          [[ \"$(git rev-parse --verify HEAD 2>/dev/null)\" == \"$"
    "CI_SHA\" ]]\n      - name: Repeat preflight in source-read\n        env:\n          GITHUB_T"
    "OKEN: ${{ github.token }}\n        run: python3 -B kit/confinement/linux_source_build.py pr"
    "eflight\n      - name: Record image and fetch pinned Rust and Node toolchains\n        id: t"
    "oolchains\n        env:\n          KD_BROWSER_TIER: \"1\"\n        run: |\n          set -eu"
    "o pipefail\n          if [[ \"$CI_MODE\" == \"source\" ]]; then\n            python3 -B kit/"
    "confinement/linux_source_build.py toolchains\n          else\n            [[ \"${ImageOS:-}"
    "\" =~ ^[A-Za-z0-9._-]{1,64}$ && \"${ImageVersion:-}\" =~ ^[A-Za-z0-9._-]{1,64}$ ]]\n        "
    "    sysroot=\"$(rustc --print sysroot)\"\n            node_path=\"$(command -v node)\"\n    "
    "        [[ \"$sysroot\" =~ ^/[A-Za-z0-9._/@+=-]{1,300}$ && -x \"$sysroot/bin/rustc\" ]]\n   "
    "         [[ \"$node_path\" == /usr/* ]]\n            mkdir -p \"$RUNNER_TEMP/kd-records\"\n "
    "           printf '%s\\n' \"rust_sysroot=$sysroot\" >> \"$GITHUB_OUTPUT\"\n            print"
    "f '%s\\n' \"linux-source-image schema=1 image-os=$ImageOS image-version=$ImageVersion mode=s"
    "ynthetic\"\n          fi\n      - name: Harden runner paths before the proof\n        run: |"
    "\n          set -euo pipefail\n          sudo -n python3 -B kit/confinement/linux_boundary.p"
    "y harden --runner-uid \"$(id -u)\" --runner-home \"$HOME\" --runner-temp \"$RUNNER_TEMP\"\n "
    "     - name: Boundary self-test before source-reader mint\n        id: selftest\n        env"
    ":\n          KD_CANARY_SECRET: ${{ inputs.mode == 'synthetic' && 'kd-synthetic-standin-NOT-"
    "A-SECRET-0123456789abcdef0123456789abcd' || secrets.KD_LINUX_LOG_CANARY }}\n          KD_RU"
    "ST_SYSROOT: ${{ steps.toolchains.outputs.rust_sysroot }}\n          KD_NODE_BIN: ${{ steps."
    "toolchains.outputs.node_bin }}\n        run: |\n          set -euo pipefail\n          argum"
    "ents=(--control-sha \"$CI_SHA\" --runner-uid \"$(id -u)\" --runner-home \"$HOME\" --runner-t"
    "emp \"$RUNNER_TEMP\" --rust-sysroot \"$KD_RUST_SYSROOT\" --node-bin \"$KD_NODE_BIN\")\n     "
    "     if [[ \"$CI_MODE\" == \"synthetic\" ]]; then\n            arguments+=(--synthetic-stand"
    "in)\n          fi\n          sudo -n --preserve-env=KD_CANARY_SECRET python3 -B kit/confinem"
    "ent/linux_boundary.py selftest \"${arguments[@]}\" --record \"$RUNNER_TEMP/kd-records/selfte"
    "st.json\"\n      - name: Mint scoped source-reader token\n        id: source-reader-token\n "
    "       if: ${{ inputs.mode == 'source' }}\n        uses: actions/create-github-app-token@64"
    "ab729a6294000f5aa4a4bc0b73d1f32bc45510\n        env:\n          SOURCE_READER_PRIVATE_KEY: $"
    "{{ secrets.SOURCE_READER_PRIVATE_KEY }}\n        with:\n          client-id: ${{ vars.SOURCE"
    "_READER_CLIENT_ID }}\n          private-key: ${{ env.SOURCE_READER_PRIVATE_KEY }}\n         "
    " owner: ${{ secrets.SOURCE_REPOSITORY_OWNER }}\n          repositories: ${{ secrets.SOURCE_"
    "REPOSITORY_NAME }}\n          permission-contents: read\n          skip-token-revoke: true #"
    " zizmor: ignore[github-app] -- Always-run explicit early revocation is followed by a 401 r"
    "ejection check.\n      - name: Verify selected installation identity\n        if: ${{ inputs"
    ".mode == 'source' }}\n        env:\n          EXPECTED_INSTALLATION_ID: ${{ vars.SOURCE_READ"
    "ER_INSTALLATION_ID }}\n          ACTUAL_INSTALLATION_ID: ${{ steps.source-reader-token.outp"
    "uts.installation-id }}\n        run: |\n          set -euo pipefail\n          [[ \"$EXPECTE"
    "D_INSTALLATION_ID\" =~ ^[1-9][0-9]{0,18}$ ]]\n          [[ \"$ACTUAL_INSTALLATION_ID\" =~ ^["
    "1-9][0-9]{0,18}$ && \"$ACTUAL_INSTALLATION_ID\" == \"$EXPECTED_INSTALLATION_ID\" ]]\n       "
    "   printf '%s\\n' \"linux-source-installation=verified id=$ACTUAL_INSTALLATION_ID\"\n      -"
    " name: Fetch exact source and verify binding, tree, signatures and committed locks\n       "
    " id: checkout\n        if: ${{ inputs.mode == 'source' }}\n        env:\n          SOURCE_RE"
    "ADER_TOKEN: ${{ steps.source-reader-token.outputs.token }}\n        run: python3 -B kit/con"
    "finement/linux_source_build.py checkout\n      - name: Revoke source-reader token and verif"
    "y rejection\n        if: ${{ always() && steps.source-reader-token.outputs.token != '' }}\n "
    "       env:\n          SOURCE_READER_TOKEN: ${{ steps.source-reader-token.outputs.token }}\n"
    "        run: python3 -B kit/confinement/linux_source_build.py revoke\n      - name: Derive "
    "Rust cache key\n        continue-on-error: true\n        id: rust-cache-key\n        if: ${{"
    " inputs.mode == 'source' && github.ref == 'refs/heads/main' }}\n        env:\n          SOUR"
    "CE_PATH: ${{ steps.checkout.outputs.source_path }}\n          RUST_CACHE_OS: ${{ runner.os "
    "}}-${{ runner.arch }}\n          RUST_CACHE_SCOPE: linux-source-admission\n          RUST_CA"
    "CHE_TRUST_CLASS: primary\n          CI_REPOSITORY: ${{ github.repository }}\n          SOURC"
    "E_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}\n          REQUESTED_SOURCE_SHA: ${{ inpu"
    "ts.source_sha }}\n          CONTROL_SHA: ${{ github.sha }}\n          CI_SHA: ${{ github.sha"
    " }}\n          CI_REF: ${{ github.ref }}\n          CI_EVENT_NAME: ${{ github.event_name }}"
    "\n        run: timeout 1m python3 -B kit/confinement/linux_source_build.py rust-cache-key\n "
    "     - name: Prepare runner-local Rust cache staging\n        continue-on-error: true\n     "
    "   if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && steps.rust-cache-"
    "key.outcome == 'success' }}\n        run: timeout 1m install -d -m 755 \"$RUNNER_TEMP/kd-rus"
    "t-cache/target\" \"$RUNNER_TEMP/kd-rust-cache/cargo-home/registry\" \"$RUNNER_TEMP/kd-rust-c"
    "ache/cargo-home/git\"\n      - name: Restore exact Rust build cache\n        continue-on-err"
    "or: true\n        id: rust-cache\n        if: ${{ inputs.mode == 'source' && github.ref == '"
    "refs/heads/main' && steps.rust-cache-key.outcome == 'success' }}\n        timeout-minutes: "
    "5\n        uses: actions/cache/restore@3edfce9056124e459a23f683a21433670d47daca\n        wit"
    "h:\n          path: ${{ runner.temp }}/kd-rust-cache/rust-cache.tar\n          key: ${{ step"
    "s.rust-cache-key.outputs.cache_key }}\n      - name: Import validated Rust build cache\n    "
    "    id: rust-cache-import\n        if: ${{ inputs.mode == 'source' && github.ref == 'refs/h"
    "eads/main' && steps.rust-cache-key.outcome == 'success' && steps.rust-cache.outputs.cache-"
    "hit == 'true' }}\n        continue-on-error: true\n        timeout-minutes: 45\n        env:"
    "\n          SOURCE_PATH: ${{ steps.checkout.outputs.source_path }}\n          RUNNER_TEMP: $"
    "{{ runner.temp }}\n          KD_RUST_CACHE_MODE: read\n          KD_RUST_CACHE_DIR: ${{ runn"
    "er.temp }}/kd-rust-cache\n          KD_RUST_CACHE_KEY: ${{ steps.rust-cache-key.outputs.cac"
    "he_key }}\n          KD_RUST_CACHE_HIT: true\n          RUST_CACHE_OS: ${{ runner.os }}-${{ "
    "runner.arch }}\n          RUST_CACHE_SCOPE: linux-source-admission\n          RUST_CACHE_TRU"
    "ST_CLASS: primary\n          CI_REPOSITORY: ${{ github.repository }}\n          SOURCE_REPOS"
    "ITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}\n          REQUESTED_SOURCE_SHA: ${{ inputs.sour"
    "ce_sha }}\n          CONTROL_SHA: ${{ github.sha }}\n          CI_SHA: ${{ github.sha }}\n  "
    "        CI_REF: ${{ github.ref }}\n          CI_EVENT_NAME: ${{ github.event_name }}\n      "
    "    KD_RUST_CACHE_ENCRYPTION_KEY_B64: ${{ secrets.RUST_CACHE_ENCRYPTION_KEY }}\n        run"
    ": timeout 45m python3 -B kit/confinement/linux_source_build.py rust-cache-import\n      - n"
    "ame: Fetch Rust dependencies from the committed lockfiles\n        id: cargo-fetch\n        "
    "if: ${{ inputs.mode == 'source' }}\n        env:\n          SOURCE_PATH: ${{ steps.checkout."
    "outputs.source_path }}\n          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}\n          "
    "RUST_ROOT: ${{ steps.toolchains.outputs.rust_root }}\n          KD_CARGO_FETCH_HOME: ${{ ru"
    "nner.temp }}/kd-cargo-fetch-home\n          KD_RUST_CACHE_MODE: ${{ github.ref == 'refs/hea"
    "ds/main' && steps.rust-cache-key.outcome == 'success' && 'read' || 'none' }}\n          KD_"
    "RUST_CACHE_DIR: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'su"
    "ccess' && format('{0}/kd-rust-cache', runner.temp) || '' }}\n          KD_RUST_CACHE_KEY: $"
    "{{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && steps.r"
    "ust-cache-key.outputs.cache_key || '' }}\n          KD_RUST_CACHE_HIT: ${{ github.ref == 'r"
    "efs/heads/main' && steps.rust-cache-key.outcome == 'success' && (steps.rust-cache.outputs."
    "cache-hit == 'true' && steps.rust-cache-import.outcome == 'success' && 'true' || 'false') "
    "|| '' }}\n          RUST_CACHE_OS: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-"
    "key.outcome == 'success' && format('{0}-{1}', runner.os, runner.arch) || '' }}\n          R"
    "UST_CACHE_SCOPE: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 's"
    "uccess' && 'linux-source-admission' || '' }}\n          RUST_CACHE_TRUST_CLASS: ${{ github."
    "ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && 'primary' || '' }"
    "}\n          CI_REPOSITORY: ${{ github.repository }}\n          SOURCE_REPOSITORY_ID: ${{ va"
    "rs.SOURCE_REPOSITORY_ID }}\n          CONTROL_SHA: ${{ github.sha }}\n          CI_SHA: ${{ "
    "github.sha }}\n          CI_REF: ${{ github.ref }}\n          CI_EVENT_NAME: ${{ github.even"
    "t_name }}\n        run: python3 -B kit/confinement/linux_source_build.py rust-lock-fetch\n  "
    "    - name: Fetch npm tarballs by committed lock integrity\n        id: npm-tarballs\n      "
    "  if: ${{ inputs.mode == 'source' }}\n        env:\n          SOURCE_PATH: ${{ steps.checkou"
    "t.outputs.source_path }}\n        run: python3 -B kit/confinement/linux_source_build.py npm"
    "-tarballs\n      - name: Prepare offline project inputs\n        id: project-deps\n        i"
    "f: ${{ inputs.mode == 'source' }}\n        env:\n          SOURCE_PATH: ${{ steps.checkout.o"
    "utputs.source_path }}\n          NPM_TARBALL_INDEX: ${{ steps.npm-tarballs.outputs.tarball_"
    "index }}\n          RUST_ROOT: ${{ steps.toolchains.outputs.rust_root }}\n          KD_CARGO"
    "_FETCH_HOME: ${{ runner.temp }}/kd-cargo-fetch-home\n          EXPECTED_NODE_LOCK_SHA256: $"
    "{{ steps.checkout.outputs.lock_sha256 }}\n          EXPECTED_MANIFEST_SHA256: ${{ steps.che"
    "ckout.outputs.manifest_sha256 }}\n          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}\n"
    "          KD_RUST_CACHE_MODE: ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key."
    "outcome == 'success' && 'read' || 'none' }}\n          KD_RUST_CACHE_DIR: ${{ github.ref =="
    " 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && format('{0}/kd-rust-cac"
    "he', runner.temp) || '' }}\n          KD_RUST_CACHE_KEY: ${{ github.ref == 'refs/heads/main"
    "' && steps.rust-cache-key.outcome == 'success' && steps.rust-cache-key.outputs.cache_key |"
    "| '' }}\n          KD_RUST_CACHE_HIT: ${{ github.ref == 'refs/heads/main' && steps.rust-cac"
    "he-key.outcome == 'success' && (steps.rust-cache.outputs.cache-hit == 'true' && steps.rust"
    "-cache-import.outcome == 'success' && 'true' || 'false') || '' }}\n          RUST_CACHE_OS:"
    " ${{ github.ref == 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && forma"
    "t('{0}-{1}', runner.os, runner.arch) || '' }}\n          RUST_CACHE_SCOPE: ${{ github.ref ="
    "= 'refs/heads/main' && steps.rust-cache-key.outcome == 'success' && 'linux-source-admissio"
    "n' || '' }}\n          RUST_CACHE_TRUST_CLASS: ${{ github.ref == 'refs/heads/main' && steps"
    ".rust-cache-key.outcome == 'success' && 'primary' || '' }}\n          CI_REPOSITORY: ${{ gi"
    "thub.repository }}\n          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}\n      "
    "    CONTROL_SHA: ${{ github.sha }}\n          CI_SHA: ${{ github.sha }}\n          CI_REF: $"
    "{{ github.ref }}\n          CI_EVENT_NAME: ${{ github.event_name }}\n        run: sudo -n --"
    "preserve-env=SOURCE_PATH,NPM_TARBALL_INDEX,RUST_ROOT,KD_CARGO_FETCH_HOME,EXPECTED_NODE_LOC"
    "K_SHA256,EXPECTED_MANIFEST_SHA256,REQUESTED_SOURCE_SHA,RUNNER_TEMP,GITHUB_OUTPUT,KD_RUST_C"
    "ACHE_MODE,KD_RUST_CACHE_DIR,KD_RUST_CACHE_KEY,KD_RUST_CACHE_HIT,RUST_CACHE_OS,RUST_CACHE_S"
    "COPE,RUST_CACHE_TRUST_CLASS,CI_REPOSITORY,SOURCE_REPOSITORY_ID,CONTROL_SHA,CI_SHA,CI_REF,C"
    "I_EVENT_NAME python3 -B kit/confinement/linux_source_build.py prepare-project\n      - name"
    ": Re-run positive controls immediately before the first project command\n        id: rechec"
    "k\n        env:\n          KD_CANARY_SECRET: ${{ inputs.mode == 'synthetic' && 'kd-synthetic"
    "-standin-NOT-A-SECRET-0123456789abcdef0123456789abcd' || secrets.KD_LINUX_LOG_CANARY }}\n  "
    "        KD_RUST_SYSROOT: ${{ steps.toolchains.outputs.rust_sysroot }}\n          KD_NODE_BI"
    "N: ${{ steps.toolchains.outputs.node_bin }}\n        run: |\n          set -euo pipefail\n  "
    "        arguments=(--control-sha \"$CI_SHA\" --runner-uid \"$(id -u)\" --runner-home \"$HOME"
    "\" --runner-temp \"$RUNNER_TEMP\" --rust-sysroot \"$KD_RUST_SYSROOT\" --node-bin \"$KD_NODE_"
    "BIN\")\n          if [[ \"$CI_MODE\" == \"synthetic\" ]]; then\n            arguments+=(--sy"
    "nthetic-standin)\n          fi\n          sudo -n --preserve-env=KD_CANARY_SECRET python3 -B"
    " kit/confinement/linux_boundary.py recheck \"${arguments[@]}\" --record \"$RUNNER_TEMP/kd-re"
    "cords/recheck.json\"\n      - name: Run all offline project gates\n        id: gates\n      "
    "  if: ${{ inputs.mode == 'source' }}\n        env:\n          SOURCE_PATH: ${{ steps.checkou"
    "t.outputs.source_path }}\n          NPM_TARBALL_INDEX: ${{ steps.npm-tarballs.outputs.tarba"
    "ll_index }}\n          RUST_ROOT: ${{ steps.toolchains.outputs.rust_root }}\n          NODE_"
    "BIN: ${{ steps.toolchains.outputs.node_bin }}\n          WORKER_PATH: ${{ steps.project-dep"
    "s.outputs.worker_path }}\n          CARGO_HOME: ${{ steps.project-deps.outputs.cargo_home }"
    "}\n          BROWSER_ROOT: ${{ steps.toolchains.outputs.browser_root }}\n          REQUESTED"
    "_SOURCE_SHA: ${{ inputs.source_sha }}\n        run: sudo -n --preserve-env=WORKER_PATH,CARG"
    "O_HOME,RUST_ROOT,NODE_BIN,RUNNER_TEMP,REQUESTED_SOURCE_SHA,BROWSER_ROOT,CI_SHA,GITHUB_EVEN"
    "T_PATH,GITHUB_RUN_ID,GITHUB_RUN_ATTEMPT,GITHUB_WORKFLOW_REF python3 -B kit/confinement/lin"
    "ux_source_build.py gates\n      - name: Merge confinement phase records\n        if: ${{ alw"
    "ays() && steps.selftest.outcome != 'skipped' && steps.recheck.outcome != 'skipped' }}\n    "
    "    run: |\n          set -euo pipefail\n          sudo -n python3 -B kit/confinement/linux_"
    "boundary.py merge --selftest \"$RUNNER_TEMP/kd-records/selftest.json\" --recheck \"$RUNNER_T"
    "EMP/kd-records/recheck.json\" --out \"$RUNNER_TEMP/kd-records/merged.json\"\n      - name: E"
    "xport validated Rust build cache after confined work\n        id: rust-cache-export\n       "
    " if: ${{ success() && steps.gates.outcome == 'success' && (steps.rust-cache.outputs.cache-"
    "hit != 'true' || steps.rust-cache-import.outcome != 'success') && steps.rust-cache-key.out"
    "come == 'success' && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}\n       "
    " continue-on-error: true\n        timeout-minutes: 15\n        env:\n          SOURCE_PATH: "
    "${{ steps.checkout.outputs.source_path }}\n          WORKER_PATH: ${{ steps.project-deps.ou"
    "tputs.worker_path }}\n          CARGO_HOME: ${{ steps.project-deps.outputs.cargo_home }}\n  "
    "        KD_RUST_CACHE_MODE: read\n          KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-c"
    "ache\n          KD_RUST_CACHE_KEY: ${{ steps.rust-cache-key.outputs.cache_key }}\n          "
    "KD_RUST_CACHE_HIT: false\n          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}\n    "
    "      RUST_CACHE_SCOPE: linux-source-admission\n          RUST_CACHE_TRUST_CLASS: ${{ githu"
    "b.ref == 'refs/heads/main' && 'primary' || 'untrusted' }}\n          CI_REPOSITORY: ${{ git"
    "hub.repository }}\n          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}\n       "
    "   REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}\n          CONTROL_SHA: ${{ github.sha }}"
    "\n          CI_SHA: ${{ github.sha }}\n          CI_REF: ${{ github.ref }}\n          CI_EVE"
    "NT_NAME: ${{ github.event_name }}\n        run: timeout 10m sudo -n --preserve-env=SOURCE_P"
    "ATH,WORKER_PATH,CARGO_HOME,RUNNER_TEMP,KD_RUST_CACHE_MODE,KD_RUST_CACHE_DIR,KD_RUST_CACHE_"
    "KEY,KD_RUST_CACHE_HIT,RUST_CACHE_OS,RUST_CACHE_SCOPE,RUST_CACHE_TRUST_CLASS,CI_REPOSITORY,"
    "SOURCE_REPOSITORY_ID,REQUESTED_SOURCE_SHA,CONTROL_SHA,CI_SHA,CI_REF,CI_EVENT_NAME python3 "
    "-B kit/confinement/linux_source_build.py rust-cache-export\n      - name: Package the Rust "
    "build cache\n        id: rust-cache-package\n        if: ${{ success() && steps.gates.outcom"
    "e == 'success' && (steps.rust-cache.outputs.cache-hit != 'true' || steps.rust-cache-import"
    ".outcome != 'success') && steps.rust-cache-export.outcome == 'success' && steps.rust-cache"
    "-key.outcome == 'success' && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}"
    "\n        continue-on-error: true\n        timeout-minutes: 50\n        env:\n          SOUR"
    "CE_PATH: ${{ steps.checkout.outputs.source_path }}\n          KD_RUST_CACHE_MODE: read\n    "
    "      KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-cache\n          KD_RUST_CACHE_KEY: ${{"
    " steps.rust-cache-key.outputs.cache_key }}\n          KD_RUST_CACHE_HIT: false\n          RU"
    "ST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}\n          RUST_CACHE_SCOPE: linux-source-"
    "admission\n          RUST_CACHE_TRUST_CLASS: ${{ github.ref == 'refs/heads/main' && 'primar"
    "y' || 'untrusted' }}\n          CI_REPOSITORY: ${{ github.repository }}\n          SOURCE_RE"
    "POSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}\n          REQUESTED_SOURCE_SHA: ${{ inputs.s"
    "ource_sha }}\n          CONTROL_SHA: ${{ github.sha }}\n          CI_SHA: ${{ github.sha }}"
    "\n          CI_REF: ${{ github.ref }}\n          CI_EVENT_NAME: ${{ github.event_name }}\n  "
    "        KD_RUST_CACHE_ENCRYPTION_KEY_B64: ${{ secrets.RUST_CACHE_ENCRYPTION_KEY }}\n       "
    " run: timeout 45m python3 -B kit/confinement/linux_source_build.py rust-cache-package\n    "
    "  - name: Save the exact Rust build cache\n        continue-on-error: true\n        if: ${{ "
    "success() && steps.gates.outcome == 'success' && steps.rust-cache-package.outcome == 'succ"
    "ess' && (steps.rust-cache.outputs.cache-hit != 'true' || steps.rust-cache-import.outcome !"
    "= 'success') && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}\n        uses"
    ": actions/cache/save@3edfce9056124e459a23f683a21433670d47daca\n        with:\n          path"
    ": ${{ runner.temp }}/kd-rust-cache/rust-cache.tar\n          key: ${{ steps.rust-cache-key."
    "outputs.cache_key }}\n      - name: Forced faults must fail closed\n        if: ${{ inputs.m"
    "ode == 'synthetic' }}\n        env:\n          KD_CANARY_SECRET: kd-synthetic-standin-NOT-A-"
    "SECRET-0123456789abcdef0123456789abcd\n          KD_RUST_SYSROOT: ${{ steps.toolchains.outp"
    "uts.rust_sysroot }}\n        run: |\n          set -euo pipefail\n          arguments=(--con"
    "trol-sha \"$CI_SHA\" --runner-uid \"$(id -u)\" --runner-home \"$HOME\" --runner-temp \"$RUNN"
    "ER_TEMP\" --rust-sysroot \"$KD_RUST_SYSROOT\" --synthetic-standin)\n          sudo -n --pres"
    "erve-env=KD_CANARY_SECRET python3 -B kit/confinement/linux_boundary.py faults \"${arguments"
    "[@]}\"\n  linux-source-admission-verdict:\n    needs:\n      - linux-source-admission-settin"
    "gs\n      - linux-source-admission-unit\n      - linux-source-admission-source-read\n    out"
    "puts:\n      cache_key: ${{ steps.verifier-rust-cache-key.outputs.cache_key }}\n    if: ${{ "
    "always() && github.event_name == 'workflow_dispatch' && (github.ref == 'refs/heads/main' |"
    "| github.ref == 'refs/heads/untrusted') }}\n    runs-on: ubuntu-24.04\n    environment: ${{ "
    "inputs.mode == 'source' && github.ref == 'refs/heads/main' && 'linux-source-read-main' || "
    "inputs.mode == 'source' && 'linux-source-read' || '' }}\n    timeout-minutes: 350\n    permi"
    "ssions:\n      actions: read\n      contents: read\n    defaults:\n      run:\n        shell"
    ": bash\n    env:\n      CI_REPOSITORY: ${{ github.repository }}\n      CI_REF: ${{ github.re"
    "f }}\n      CI_SHA: ${{ github.sha }}\n      CI_SERVER_URL: ${{ github.server_url }}\n      "
    "CI_EVENT_NAME: ${{ github.event_name }}\n      CI_MODE: ${{ inputs.mode }}\n      CI_WORKSPA"
    "CE: ${{ github.workspace }}\n      CACHE_MODE: none\n      PRODUCER_RESULT: ${{ needs.linux-"
    "source-admission-source-read.result }}\n      REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }"
    "}\n      REQUESTED_BASE_SHA: ${{ inputs.base_sha }}\n      REQUESTED_BASE_BRANCH: ${{ inputs"
    ".base_branch }}\n      REQUESTED_FINGERPRINT: ${{ inputs.fingerprint }}\n      REQUESTED_ENV"
    "IRONMENT_NAME: ${{ inputs.environment_name }}\n      SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_"
    "REPOSITORY_ID }}\n      SOURCE_REPOSITORY_OWNER: ${{ secrets.SOURCE_REPOSITORY_OWNER }}\n   "
    "   SOURCE_REPOSITORY_NAME: ${{ secrets.SOURCE_REPOSITORY_NAME }}\n      SOURCE_READER_INSTA"
    "LLATION_ID: ${{ vars.SOURCE_READER_INSTALLATION_ID }}\n      SOURCE_READER_CLIENT_ID: ${{ v"
    "ars.SOURCE_READER_CLIENT_ID }}\n      LINUX_SOURCE_ALLOWED_SHA: ${{ vars.LINUX_SOURCE_ALLOW"
    "ED_SHA }}\n      LINUX_SOURCE_ALLOWED_BASE_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_BASE_SHA }}\n "
    "     LINUX_SOURCE_ALLOWED_BASE_BRANCH: ${{ vars.LINUX_SOURCE_ALLOWED_BASE_BRANCH }}\n      "
    "LINUX_SOURCE_ALLOWED_FINGERPRINT: ${{ vars.LINUX_SOURCE_ALLOWED_FINGERPRINT }}\n      LINUX"
    "_SOURCE_ALLOWED_CONTROL_SHA: ${{ vars.LINUX_SOURCE_ALLOWED_CONTROL_SHA }}\n      LINUX_SOUR"
    "CE_ENVIRONMENT_NAME: ${{ vars.LINUX_SOURCE_ENVIRONMENT_NAME }}\n      LINUX_SOURCE_ENVIRONM"
    "ENT_ID: ${{ vars.LINUX_SOURCE_ENVIRONMENT_ID }}\n      LINUX_SOURCE_MAIN_BRANCH_POLICY_ID: "
    "${{ vars.LINUX_SOURCE_MAIN_BRANCH_POLICY_ID }}\n      LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_"
    "ID: ${{ vars.LINUX_SOURCE_UNTRUSTED_BRANCH_POLICY_ID }}\n      LINUX_API_FEATURE_GATE_NAMES"
    ": api_feature_clippy,api_feature_tests\n    steps:\n      - name: Fetch exact public control"
    "\n        run: |\n          set -euo pipefail\n          git init -q . 2>/dev/null\n        "
    "  git config core.autocrlf false 2>/dev/null\n          git remote add origin \"${GITHUB_SER"
    "VER_URL%/}/${GITHUB_REPOSITORY}.git\" 2>/dev/null\n          git fetch --quiet --no-tags --d"
    "epth=1 origin \"$GITHUB_REF\" 2>/dev/null\n          git checkout --quiet --detach FETCH_HEA"
    "D 2>/dev/null\n          [[ \"$(git rev-parse --verify HEAD 2>/dev/null)\" == \"$GITHUB_SHA"
    "\" ]]\n      - name: Repeat independent preflight\n        env:\n          GITHUB_TOKEN: ${{"
    " github.token }}\n        run: python3 -B kit/confinement/linux_source_build.py preflight\n "
    "     - name: Record verifier image and fetch pinned toolchains\n        id: verifier-toolch"
    "ain\n        env:\n          KD_BROWSER_TIER: \"1\"\n        run: |\n          set -euo pipe"
    "fail\n          if [[ \"$CI_MODE\" == \"source\" ]]; then\n            python3 -B kit/confin"
    "ement/linux_source_build.py toolchains\n          else\n            [[ \"${ImageOS:-}\" =~ ^"
    "[A-Za-z0-9._-]{1,64}$ && \"${ImageVersion:-}\" =~ ^[A-Za-z0-9._-]{1,64}$ ]]\n            sys"
    "root=\"$(rustc --print sysroot)\"\n            [[ \"$sysroot\" =~ ^/[A-Za-z0-9._/@+=-]{1,300"
    "}$ && -x \"$sysroot/bin/rustc\" ]]\n            mkdir -p \"$RUNNER_TEMP/kd-records\"\n      "
    "      printf '%s\\n' \"rust_sysroot=$sysroot\" >> \"$GITHUB_OUTPUT\"\n            printf '%s"
    "\\n' \"linux-verifier-image schema=1 image-os=$ImageOS image-version=$ImageVersion mode=synt"
    "hetic\"\n          fi\n      - name: Harden verifier runner paths\n        run: |\n         "
    " set -euo pipefail\n          sudo -n python3 -B kit/confinement/linux_boundary.py harden -"
    "-runner-uid \"$(id -u)\" --runner-home \"$HOME\" --runner-temp \"$RUNNER_TEMP\"\n      - nam"
    "e: Run independent boundary self-test\n        id: verifier-selftest\n        env:\n        "
    "  KD_CANARY_SECRET: ${{ inputs.mode == 'synthetic' && 'kd-synthetic-standin-NOT-A-SECRET-0"
    "123456789abcdef0123456789abcd' || secrets.KD_LINUX_LOG_CANARY }}\n          KD_RUST_SYSROOT"
    ": ${{ steps.verifier-toolchain.outputs.rust_sysroot }}\n          KD_NODE_BIN: ${{ steps.ve"
    "rifier-toolchain.outputs.node_bin }}\n        run: |\n          set -euo pipefail\n         "
    " arguments=(--control-sha \"$CI_SHA\" --runner-uid \"$(id -u)\" --runner-home \"$HOME\" --ru"
    "nner-temp \"$RUNNER_TEMP\" --rust-sysroot \"$KD_RUST_SYSROOT\" --node-bin \"$KD_NODE_BIN\")"
    "\n          if [[ \"$CI_MODE\" == \"synthetic\" ]]; then\n            arguments+=(--syntheti"
    "c-standin)\n          fi\n          sudo -n --preserve-env=KD_CANARY_SECRET python3 -B kit/c"
    "onfinement/linux_boundary.py selftest \"${arguments[@]}\" --record \"$RUNNER_TEMP/kd-records"
    "/selftest.json\"\n      - name: Mint verifier scoped source-reader token\n        id: verifi"
    "er-token\n        if: ${{ inputs.mode == 'source' }}\n        env:\n          SOURCE_READER_"
    "PRIVATE_KEY: ${{ secrets.SOURCE_READER_PRIVATE_KEY }}\n        run: python3 -B kit/confinem"
    "ent/linux_source_build.py mint-verifier-token\n      - name: Verify source independently ag"
    "ainst binding, tree, signatures and lock\n        id: verifier-checkout\n        if: ${{ inp"
    "uts.mode == 'source' }}\n        env:\n          SOURCE_READER_TOKEN: ${{ steps.verifier-tok"
    "en.outputs.token }}\n        run: python3 -B kit/confinement/linux_source_build.py checkout"
    "\n      - name: Revoke verifier token and verify rejection\n        if: ${{ always() && step"
    "s.verifier-token.outputs.token != '' }}\n        env:\n          SOURCE_READER_TOKEN: ${{ st"
    "eps.verifier-token.outputs.token }}\n        run: python3 -B kit/confinement/linux_source_b"
    "uild.py revoke\n      - name: Derive independent verifier Rust cache key\n        continue-o"
    "n-error: true\n        id: verifier-rust-cache-key\n        if: ${{ inputs.mode == 'source' "
    "&& github.ref == 'refs/heads/main' }}\n        env:\n          SOURCE_PATH: ${{ steps.verifi"
    "er-checkout.outputs.source_path }}\n          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.ar"
    "ch }}\n          RUST_CACHE_SCOPE: linux-source-verifier\n          RUST_CACHE_TRUST_CLASS: "
    "independent-verifier\n          CI_REPOSITORY: ${{ github.repository }}\n          SOURCE_RE"
    "POSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}\n          REQUESTED_SOURCE_SHA: ${{ inputs.s"
    "ource_sha }}\n          CONTROL_SHA: ${{ github.sha }}\n          CI_SHA: ${{ github.sha }}"
    "\n          CI_REF: ${{ github.ref }}\n          CI_EVENT_NAME: ${{ github.event_name }}\n  "
    "      run: timeout 1m python3 -B kit/confinement/linux_source_build.py rust-cache-key\n    "
    "  - name: Prepare independent verifier Rust cache staging\n        continue-on-error: true\n"
    "        if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' && steps.verifi"
    "er-rust-cache-key.outcome == 'success' }}\n        run: timeout 1m install -d -m 755 \"$RUNN"
    "ER_TEMP/kd-rust-cache/target\" \"$RUNNER_TEMP/kd-rust-cache/cargo-home/registry\" \"$RUNNER_"
    "TEMP/kd-rust-cache/cargo-home/git\"\n      - name: Restore the independent verifier Rust bui"
    "ld cache\n        continue-on-error: true\n        id: verifier-rust-cache\n        if: ${{ "
    "inputs.mode == 'source' && github.ref == 'refs/heads/main' && steps.verifier-rust-cache-ke"
    "y.outcome == 'success' }}\n        timeout-minutes: 5\n        uses: actions/cache/restore@3"
    "edfce9056124e459a23f683a21433670d47daca\n        with:\n          path: ${{ runner.temp }}/k"
    "d-rust-cache/rust-cache.tar\n          key: ${{ steps.verifier-rust-cache-key.outputs.cache"
    "_key }}\n      - name: Import the independent verifier Rust cache\n        id: verifier-rust"
    "-cache-import\n        if: ${{ inputs.mode == 'source' && github.ref == 'refs/heads/main' &"
    "& steps.verifier-rust-cache-key.outcome == 'success' && steps.verifier-rust-cache.outputs."
    "cache-hit == 'true' }}\n        continue-on-error: true\n        timeout-minutes: 45\n      "
    "  env:\n          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.source_path }}\n         "
    " KD_RUST_CACHE_MODE: read\n          KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-cache\n  "
    "        KD_RUST_CACHE_KEY: ${{ steps.verifier-rust-cache-key.outputs.cache_key }}\n        "
    "  KD_RUST_CACHE_HIT: true\n          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}\n   "
    "       RUST_CACHE_SCOPE: linux-source-verifier\n          RUST_CACHE_TRUST_CLASS: independe"
    "nt-verifier\n          CI_REPOSITORY: ${{ github.repository }}\n          SOURCE_REPOSITORY_"
    "ID: ${{ vars.SOURCE_REPOSITORY_ID }}\n          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha"
    " }}\n          CONTROL_SHA: ${{ github.sha }}\n          CI_SHA: ${{ github.sha }}\n        "
    "  CI_REF: ${{ github.ref }}\n          CI_EVENT_NAME: ${{ github.event_name }}\n          KD"
    "_RUST_CACHE_ENCRYPTION_KEY_B64: ${{ secrets.RUST_CACHE_ENCRYPTION_KEY }}\n        run: time"
    "out 45m python3 -B kit/confinement/linux_source_build.py rust-cache-import\n      - name: F"
    "etch verifier Rust dependencies from committed lockfiles\n        id: verifier-cargo-fetch\n"
    "        if: ${{ inputs.mode == 'source' }}\n        env:\n          SOURCE_PATH: ${{ steps.v"
    "erifier-checkout.outputs.source_path }}\n          REQUESTED_SOURCE_SHA: ${{ inputs.source_"
    "sha }}\n          RUST_ROOT: ${{ steps.verifier-toolchain.outputs.rust_root }}\n          KD"
    "_CARGO_FETCH_HOME: ${{ runner.temp }}/kd-verifier-cargo-fetch-home\n          KD_RUST_CACHE"
    "_MODE: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'su"
    "ccess' && 'read' || 'none' }}\n          KD_RUST_CACHE_DIR: ${{ github.ref == 'refs/heads/m"
    "ain' && steps.verifier-rust-cache-key.outcome == 'success' && format('{0}/kd-rust-cache', "
    "runner.temp) || '' }}\n          KD_RUST_CACHE_KEY: ${{ github.ref == 'refs/heads/main' && "
    "steps.verifier-rust-cache-key.outcome == 'success' && steps.verifier-rust-cache-key.output"
    "s.cache_key || '' }}\n          KD_RUST_CACHE_HIT: ${{ github.ref == 'refs/heads/main' && s"
    "teps.verifier-rust-cache-key.outcome == 'success' && (steps.verifier-rust-cache.outputs.ca"
    "che-hit == 'true' && steps.verifier-rust-cache-import.outcome == 'success' && 'true' || 'f"
    "alse') || '' }}\n          RUST_CACHE_OS: ${{ github.ref == 'refs/heads/main' && steps.veri"
    "fier-rust-cache-key.outcome == 'success' && format('{0}-{1}', runner.os, runner.arch) || '"
    "' }}\n          RUST_CACHE_SCOPE: ${{ github.ref == 'refs/heads/main' && steps.verifier-rus"
    "t-cache-key.outcome == 'success' && 'linux-source-verifier' || '' }}\n          RUST_CACHE_"
    "TRUST_CLASS: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome "
    "== 'success' && 'independent-verifier' || '' }}\n          CI_REPOSITORY: ${{ github.reposi"
    "tory }}\n          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPOSITORY_ID }}\n          CONTROL"
    "_SHA: ${{ github.sha }}\n          CI_SHA: ${{ github.sha }}\n          CI_REF: ${{ github.r"
    "ef }}\n          CI_EVENT_NAME: ${{ github.event_name }}\n        run: python3 -B kit/confin"
    "ement/linux_source_build.py rust-lock-fetch\n      - name: Fetch independent npm tarballs b"
    "y lock integrity\n        id: verifier-npm\n        if: ${{ inputs.mode == 'source' }}\n    "
    "    env:\n          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.source_path }}\n       "
    " run: python3 -B kit/confinement/linux_source_build.py npm-tarballs\n      - name: Prepare "
    "independent offline project inputs\n        id: verifier-project\n        if: ${{ inputs.mod"
    "e == 'source' }}\n        env:\n          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.s"
    "ource_path }}\n          NPM_TARBALL_INDEX: ${{ steps.verifier-npm.outputs.tarball_index }}"
    "\n          RUST_ROOT: ${{ steps.verifier-toolchain.outputs.rust_root }}\n          KD_CARGO"
    "_FETCH_HOME: ${{ runner.temp }}/kd-verifier-cargo-fetch-home\n          EXPECTED_NODE_LOCK_"
    "SHA256: ${{ steps.verifier-checkout.outputs.lock_sha256 }}\n          EXPECTED_MANIFEST_SHA"
    "256: ${{ steps.verifier-checkout.outputs.manifest_sha256 }}\n          REQUESTED_SOURCE_SHA"
    ": ${{ inputs.source_sha }}\n          KD_RUST_CACHE_MODE: ${{ github.ref == 'refs/heads/mai"
    "n' && steps.verifier-rust-cache-key.outcome == 'success' && 'read' || 'none' }}\n          "
    "KD_RUST_CACHE_DIR: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.ou"
    "tcome == 'success' && format('{0}/kd-rust-cache', runner.temp) || '' }}\n          KD_RUST_"
    "CACHE_KEY: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome =="
    " 'success' && steps.verifier-rust-cache-key.outputs.cache_key || '' }}\n          KD_RUST_C"
    "ACHE_HIT: ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == "
    "'success' && (steps.verifier-rust-cache.outputs.cache-hit == 'true' && steps.verifier-rust"
    "-cache-import.outcome == 'success' && 'true' || 'false') || '' }}\n          RUST_CACHE_OS:"
    " ${{ github.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success'"
    " && format('{0}-{1}', runner.os, runner.arch) || '' }}\n          RUST_CACHE_SCOPE: ${{ git"
    "hub.ref == 'refs/heads/main' && steps.verifier-rust-cache-key.outcome == 'success' && 'lin"
    "ux-source-verifier' || '' }}\n          RUST_CACHE_TRUST_CLASS: ${{ github.ref == 'refs/hea"
    "ds/main' && steps.verifier-rust-cache-key.outcome == 'success' && 'independent-verifier' |"
    "| '' }}\n          CI_REPOSITORY: ${{ github.repository }}\n          SOURCE_REPOSITORY_ID: "
    "${{ vars.SOURCE_REPOSITORY_ID }}\n          CONTROL_SHA: ${{ github.sha }}\n          CI_SHA"
    ": ${{ github.sha }}\n          CI_REF: ${{ github.ref }}\n          CI_EVENT_NAME: ${{ githu"
    "b.event_name }}\n        run: sudo -n --preserve-env=SOURCE_PATH,NPM_TARBALL_INDEX,RUST_ROO"
    "T,KD_CARGO_FETCH_HOME,EXPECTED_NODE_LOCK_SHA256,EXPECTED_MANIFEST_SHA256,REQUESTED_SOURCE_"
    "SHA,RUNNER_TEMP,GITHUB_OUTPUT,KD_RUST_CACHE_MODE,KD_RUST_CACHE_DIR,KD_RUST_CACHE_KEY,KD_RU"
    "ST_CACHE_HIT,RUST_CACHE_OS,RUST_CACHE_SCOPE,RUST_CACHE_TRUST_CLASS,CI_REPOSITORY,SOURCE_RE"
    "POSITORY_ID,CONTROL_SHA,CI_SHA,CI_REF,CI_EVENT_NAME python3 -B kit/confinement/linux_sourc"
    "e_build.py prepare-project\n      - name: Re-run independent positive controls before proje"
    "ct execution\n        id: verifier-recheck\n        env:\n          KD_CANARY_SECRET: ${{ in"
    "puts.mode == 'synthetic' && 'kd-synthetic-standin-NOT-A-SECRET-0123456789abcdef0123456789a"
    "bcd' || secrets.KD_LINUX_LOG_CANARY }}\n          KD_RUST_SYSROOT: ${{ steps.verifier-toolc"
    "hain.outputs.rust_sysroot }}\n          KD_NODE_BIN: ${{ steps.verifier-toolchain.outputs.n"
    "ode_bin }}\n        run: |\n          set -euo pipefail\n          arguments=(--control-sha "
    "\"$CI_SHA\" --runner-uid \"$(id -u)\" --runner-home \"$HOME\" --runner-temp \"$RUNNER_TEMP\""
    " --rust-sysroot \"$KD_RUST_SYSROOT\" --node-bin \"$KD_NODE_BIN\")\n          if [[ \"$CI_MOD"
    "E\" == \"synthetic\" ]]; then\n            arguments+=(--synthetic-standin)\n          fi\n "
    "         sudo -n --preserve-env=KD_CANARY_SECRET python3 -B kit/confinement/linux_boundary"
    ".py recheck \"${arguments[@]}\" --record \"$RUNNER_TEMP/kd-records/recheck.json\"\n      - n"
    "ame: Run independent offline project gates\n        id: verifier-gates\n        if: ${{ inpu"
    "ts.mode == 'source' }}\n        env:\n          WORKER_PATH: ${{ steps.verifier-project.outp"
    "uts.worker_path }}\n          CARGO_HOME: ${{ steps.verifier-project.outputs.cargo_home }}\n"
    "          BROWSER_ROOT: ${{ steps.verifier-toolchain.outputs.browser_root }}\n          RUS"
    "T_ROOT: ${{ steps.verifier-toolchain.outputs.rust_root }}\n          NODE_BIN: ${{ steps.ve"
    "rifier-toolchain.outputs.node_bin }}\n          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha"
    " }}\n          CI_SHA: ${{ github.sha }}\n        run: sudo -n --preserve-env=WORKER_PATH,CA"
    "RGO_HOME,RUST_ROOT,NODE_BIN,RUNNER_TEMP,REQUESTED_SOURCE_SHA,BROWSER_ROOT,CI_SHA,GITHUB_EV"
    "ENT_PATH,GITHUB_RUN_ID,GITHUB_RUN_ATTEMPT,GITHUB_WORKFLOW_REF python3 -B kit/confinement/l"
    "inux_source_build.py gates\n      - name: Merge independent confinement records\n        if:"
    " ${{ always() && steps.verifier-selftest.outcome != 'skipped' && steps.verifier-recheck.ou"
    "tcome != 'skipped' }}\n        run: |\n          set -euo pipefail\n          sudo -n python"
    "3 -B kit/confinement/linux_boundary.py merge --selftest \"$RUNNER_TEMP/kd-records/selftest."
    "json\" --recheck \"$RUNNER_TEMP/kd-records/recheck.json\" --out \"$RUNNER_TEMP/kd-records/me"
    "rged.json\" --reader-uid \"$(id -u)\" --reader-gid \"$(id -g)\"\n      - name: Export the in"
    "dependent verifier Rust cache after confined work\n        id: verifier-rust-cache-export\n "
    "       if: ${{ success() && steps.verifier-gates.outcome == 'success' && (steps.verifier-r"
    "ust-cache.outputs.cache-hit != 'true' || steps.verifier-rust-cache-import.outcome != 'succ"
    "ess') && steps.verifier-rust-cache-key.outcome == 'success' && inputs.mode == 'source' && "
    "github.ref == 'refs/heads/main' }}\n        continue-on-error: true\n        timeout-minutes"
    ": 15\n        env:\n          SOURCE_PATH: ${{ steps.verifier-checkout.outputs.source_path }"
    "}\n          WORKER_PATH: ${{ steps.verifier-project.outputs.worker_path }}\n          CARGO"
    "_HOME: ${{ steps.verifier-project.outputs.cargo_home }}\n          KD_RUST_CACHE_MODE: read"
    "\n          KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-cache\n          KD_RUST_CACHE_KEY"
    ": ${{ steps.verifier-rust-cache-key.outputs.cache_key }}\n          KD_RUST_CACHE_HIT: fals"
    "e\n          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}\n          RUST_CACHE_SCOPE:"
    " linux-source-verifier\n          RUST_CACHE_TRUST_CLASS: independent-verifier\n          CI"
    "_REPOSITORY: ${{ github.repository }}\n          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REPO"
    "SITORY_ID }}\n          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}\n          CONTROL_SH"
    "A: ${{ github.sha }}\n          CI_SHA: ${{ github.sha }}\n          CI_REF: ${{ github.ref "
    "}}\n          CI_EVENT_NAME: ${{ github.event_name }}\n        run: timeout 10m sudo -n --pr"
    "eserve-env=SOURCE_PATH,WORKER_PATH,CARGO_HOME,RUNNER_TEMP,KD_RUST_CACHE_MODE,KD_RUST_CACHE"
    "_DIR,KD_RUST_CACHE_KEY,KD_RUST_CACHE_HIT,RUST_CACHE_OS,RUST_CACHE_SCOPE,RUST_CACHE_TRUST_C"
    "LASS,CI_REPOSITORY,SOURCE_REPOSITORY_ID,REQUESTED_SOURCE_SHA,CONTROL_SHA,CI_SHA,CI_REF,CI_"
    "EVENT_NAME python3 -B kit/confinement/linux_source_build.py rust-cache-export\n      - name"
    ": Package the independent verifier Rust cache\n        id: verifier-rust-cache-package\n    "
    "    if: ${{ success() && steps.verifier-gates.outcome == 'success' && (steps.verifier-rust"
    "-cache.outputs.cache-hit != 'true' || steps.verifier-rust-cache-import.outcome != 'success"
    "') && steps.verifier-rust-cache-export.outcome == 'success' && steps.verifier-rust-cache-k"
    "ey.outcome == 'success' && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}\n "
    "       continue-on-error: true\n        timeout-minutes: 50\n        env:\n          SOURCE_"
    "PATH: ${{ steps.verifier-checkout.outputs.source_path }}\n          KD_RUST_CACHE_MODE: rea"
    "d\n          KD_RUST_CACHE_DIR: ${{ runner.temp }}/kd-rust-cache\n          KD_RUST_CACHE_KE"
    "Y: ${{ steps.verifier-rust-cache-key.outputs.cache_key }}\n          KD_RUST_CACHE_HIT: fal"
    "se\n          RUST_CACHE_OS: ${{ runner.os }}-${{ runner.arch }}\n          RUST_CACHE_SCOPE"
    ": linux-source-verifier\n          RUST_CACHE_TRUST_CLASS: independent-verifier\n          C"
    "I_REPOSITORY: ${{ github.repository }}\n          SOURCE_REPOSITORY_ID: ${{ vars.SOURCE_REP"
    "OSITORY_ID }}\n          REQUESTED_SOURCE_SHA: ${{ inputs.source_sha }}\n          CONTROL_S"
    "HA: ${{ github.sha }}\n          CI_SHA: ${{ github.sha }}\n          CI_REF: ${{ github.ref"
    " }}\n          CI_EVENT_NAME: ${{ github.event_name }}\n          KD_RUST_CACHE_ENCRYPTION_K"
    "EY_B64: ${{ secrets.RUST_CACHE_ENCRYPTION_KEY }}\n        run: timeout 45m python3 -B kit/c"
    "onfinement/linux_source_build.py rust-cache-package\n      - name: Save the independent ver"
    "ifier Rust cache\n        continue-on-error: true\n        if: ${{ success() && steps.verifi"
    "er-gates.outcome == 'success' && steps.verifier-rust-cache-package.outcome == 'success' &&"
    " (steps.verifier-rust-cache.outputs.cache-hit != 'true' || steps.verifier-rust-cache-impor"
    "t.outcome != 'success') && inputs.mode == 'source' && github.ref == 'refs/heads/main' }}\n "
    "       uses: actions/cache/save@3edfce9056124e459a23f683a21433670d47daca\n        with:\n   "
    "       path: ${{ runner.temp }}/kd-rust-cache/rust-cache.tar\n          key: ${{ steps.veri"
    "fier-rust-cache-key.outputs.cache_key }}\n      - name: Verify unprivileged proof handoff\n "
    "       if: ${{ always() && steps.verifier-selftest.outcome != 'skipped' && steps.verifier-"
    "recheck.outcome != 'skipped' }}\n        run: python3 -B kit/confinement/linux_source_build"
    ".py verify-handoff\n      - name: Publish confinement verdict\n        if: ${{ always() }}\n"
    "        run: python3 -B kit/confinement/linux_source_build.py verdict\n  linux-source-admis"
    "sion-audit:\n    needs:\n      - linux-source-admission-settings\n      - linux-source-admis"
    "sion-unit\n      - linux-source-admission-source-read\n      - linux-source-admission-verdic"
    "t\n    if: ${{ always() && github.event_name == 'workflow_dispatch' && (github.ref == 'refs"
    "/heads/main' || github.ref == 'refs/heads/untrusted') }}\n    runs-on: ubuntu-24.04\n    env"
    "ironment: ${{ inputs.mode == 'source' && 'linux-source-read' || '' }}\n    timeout-minutes:"
    " 15\n    permissions:\n      actions: read\n      checks: read\n    defaults:\n      run:\n "
    "       shell: bash\n    env:\n      CI_MODE: ${{ inputs.mode }}\n      CONFINEMENT_AUDIT_EXP"
    "ECTED: ${{ needs.linux-source-admission-settings.outputs.expected }}\n      CONFINEMENT_AUD"
    "IT_CACHE_KEYS: ${{ (needs.linux-source-admission-source-read.outputs.cache_key != '' && ne"
    "eds.linux-source-admission-verdict.outputs.cache_key != '' && format('{0},{1}', needs.linu"
    "x-source-admission-source-read.outputs.cache_key, needs.linux-source-admission-verdict.out"
    "puts.cache_key)) || needs.linux-source-admission-source-read.outputs.cache_key || needs.li"
    "nux-source-admission-verdict.outputs.cache_key || '' }}\n    steps:\n      - name: Fetch exa"
    "ct public control\n        run: |\n          set -euo pipefail\n          git init -q . 2>/d"
    "ev/null\n          git config core.autocrlf false 2>/dev/null\n          git remote add orig"
    "in \"${GITHUB_SERVER_URL%/}/${GITHUB_REPOSITORY}.git\" 2>/dev/null\n          git fetch --qu"
    "iet --no-tags --depth=1 origin \"$GITHUB_REF\" 2>/dev/null\n          git checkout --quiet -"
    "-detach FETCH_HEAD 2>/dev/null\n          [[ \"$(git rev-parse --verify HEAD 2>/dev/null)\" "
    "== \"$GITHUB_SHA\" ]]\n      - name: Audit logs, artifacts, cache metadata and verdict\n    "
    "    env:\n          GITHUB_TOKEN: ${{ github.token }}\n          KD_LINUX_LOG_CANARY: ${{ in"
    "puts.mode == 'synthetic' && '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abc"
    "def' || secrets.KD_LINUX_LOG_CANARY }}\n        run: python3 -B kit/confinement/linux_sourc"
    "e_build.py audit\n"
)

LINUX_QUICK_RETURN_WORKFLOW_TEMPLATE = r"""name: core-linux-quick-return
run-name: Linux quick source ${{ inputs.source_sha }}
on:
  workflow_dispatch:
    inputs:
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
          skip-token-revoke: true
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
        run: sudo -n --preserve-env=WORKER_PATH,CARGO_HOME,RUST_ROOT,NODE_BIN,RUNNER_TEMP,REQUESTED_SOURCE_SHA,BROWSER_ROOT python3 -B kit/confinement/linux_source_build.py gates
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
        ".github/workflows/linux-confinement-diagnostic.yml",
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

