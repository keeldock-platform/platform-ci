"""Windows lane workflow validation data.

This module holds the exact reviewed workflow templates and digests that belong
to the Windows lane. It is imported statically by the shared policy module,
which dispatches to it through a fixed registry. It must not import the shared
policy module, so that the registry stays free of import cycles.

Lane interface, identical in every lane module:

WORKFLOW_TEMPLATES maps a workflow kind to its exact expected text.
WORKFLOW_SHA256 maps a workflow kind to the expected SHA-256 of its text.
CANDIDATE_WORKFLOWS lists, in order, the path, workflow kind and size-failure
code that the candidate checker validates when the pool is platform.
"""

WINDOWS_NATIVE_PREFLIGHT_WORKFLOW_TEMPLATE = """name: windows-native-preflight
on:
  workflow_dispatch:
permissions: {}
jobs:
  windows-native-preflight:
    if: ${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' }}
    runs-on: windows-2025
    timeout-minutes: 20
    defaults:
      run:
        shell: pwsh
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
          $ErrorActionPreference = 'Stop'
          $ProgressPreference = 'SilentlyContinue'
          if ($env:CI_EVENT_NAME -ne 'workflow_dispatch' -or $env:CI_REF -ne 'refs/heads/main') { exit 1 }
          if ($env:CI_REPOSITORY -ne 'keeldock-platform/platform-ci' -or $env:CI_SERVER_URL -ne 'https://github.com') { exit 1 }
          if ($env:CI_SHA -notmatch '^[a-f0-9]{40}$') { exit 1 }
          git init --quiet . 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git config core.autocrlf false 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git remote add origin "$($env:CI_SERVER_URL)/$($env:CI_REPOSITORY).git" 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git fetch --quiet --no-tags --depth=1 origin $env:CI_REF 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git checkout --quiet --detach FETCH_HEAD 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          $actualSha = git rev-parse --verify HEAD 2>$null
          if ($LASTEXITCODE -ne 0 -or $actualSha.Trim() -ne $env:CI_SHA) { exit 1 }
      - name: Validate source-free control tree
        run: |
          $ErrorActionPreference = 'Stop'
          python -B kit/bootstrap/test_policy.py
          if ($LASTEXITCODE -ne 0) { exit 1 }
          python -B kit/bootstrap/test_public_tree.py
          if ($LASTEXITCODE -ne 0) { exit 1 }
          python -B kit/confinement/test_windows_native_preflight.py
          if ($LASTEXITCODE -ne 0) { exit 1 }
          python -B kit/bootstrap/check_candidate.py --root $env:CI_WORKSPACE --pool platform --sha $env:CI_SHA
          if ($LASTEXITCODE -ne 0) { exit 1 }
      - name: Run source-free native diagnostic
        run: |
          $ErrorActionPreference = 'Stop'
          & kit/confinement/windows_native_preflight.ps1
          if ($LASTEXITCODE -ne 0) { exit 1 }
"""

WINDOWS_CONFINEMENT_WORKFLOW_TEMPLATE = 'name: windows-confinement\non:\n  workflow_call:\npermissions: {}\njobs:\n  windows-policy:\n    runs-on: windows-2025\n    timeout-minutes: 15\n    defaults:\n      run:\n        shell: pwsh\n    env:\n      CI_REPOSITORY: ${{ github.repository }}\n      CI_REF: ${{ github.ref }}\n      CI_SHA: ${{ github.sha }}\n      CI_SERVER_URL: ${{ github.server_url }}\n      CI_EVENT_NAME: ${{ github.event_name }}\n      CI_WORKSPACE: ${{ github.workspace }}\n    steps:\n      - name: Fetch public candidate\n        run: |\n          $ErrorActionPreference = \'Stop\'\n          $ProgressPreference = \'SilentlyContinue\'\n          if ($env:CI_REPOSITORY -ne \'keeldock-platform/platform-ci\') { exit 1 }\n          if ($env:CI_SHA -notmatch \'^[a-f0-9]{40}$\') { exit 1 }\n          if ($env:CI_SERVER_URL -ne \'https://github.com\') { exit 1 }\n          if ($env:CI_EVENT_NAME -ne \'workflow_dispatch\') { exit 1 }\n          if ($env:CI_REF -notmatch \'^refs/heads/[A-Za-z0-9._/-]{1,200}$\') { exit 1 }\n          git init --quiet . 2>$null\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          git config core.autocrlf false 2>$null\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          git remote add origin "$($env:CI_SERVER_URL)/$($env:CI_REPOSITORY).git" 2>$null\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          git fetch --quiet --no-tags --depth=1 origin $env:CI_SHA 2>$null\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          git checkout --quiet --detach FETCH_HEAD 2>$null\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          $actualSha = git rev-parse --verify HEAD 2>$null\n          if ($LASTEXITCODE -ne 0 -or $actualSha.Trim() -ne $env:CI_SHA) { exit 1 }\n      - name: Run unprivileged source-free checks\n        run: |\n          $ErrorActionPreference = \'Stop\'\n          python -B kit/bootstrap/test_public_tree.py\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          python -B kit/bootstrap/test_policy_windows.py\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          python -B kit/confinement/test_windows_confinement.py\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          python -B kit/devlane/test_powershell_live.py\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          python -B kit/bootstrap/check_candidate.py --root $env:CI_WORKSPACE --pool platform --sha $env:CI_SHA\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n  windows-native-synthetic:\n    name: windows-native-synthetic\n    runs-on: windows-2025\n    timeout-minutes: 15\n    defaults:\n      run:\n        shell: pwsh\n    env:\n      CI_REPOSITORY: ${{ github.repository }}\n      CI_REF: ${{ github.ref }}\n      CI_SHA: ${{ github.sha }}\n      CI_SERVER_URL: ${{ github.server_url }}\n      CI_EVENT_NAME: ${{ github.event_name }}\n    steps:\n      - name: Fetch public candidate\n        run: |\n          $ErrorActionPreference = \'Stop\'\n          $ProgressPreference = \'SilentlyContinue\'\n          if ($env:CI_REPOSITORY -ne \'keeldock-platform/platform-ci\') { exit 1 }\n          if ($env:CI_SHA -notmatch \'^[a-f0-9]{40}$\') { exit 1 }\n          if ($env:CI_SERVER_URL -ne \'https://github.com\') { exit 1 }\n          if ($env:CI_EVENT_NAME -ne \'workflow_dispatch\') { exit 1 }\n          if ($env:CI_REF -notmatch \'^refs/heads/[A-Za-z0-9._/-]{1,200}$\') { exit 1 }\n          git init --quiet . 2>$null\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          git config core.autocrlf false 2>$null\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          git remote add origin "$($env:CI_SERVER_URL)/$($env:CI_REPOSITORY).git" 2>$null\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          git fetch --quiet --no-tags --depth=1 origin $env:CI_SHA 2>$null\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          git checkout --quiet --detach FETCH_HEAD 2>$null\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n          $actualSha = git rev-parse --verify HEAD 2>$null\n          if ($LASTEXITCODE -ne 0 -or $actualSha.Trim() -ne $env:CI_SHA) { exit 1 }\n      - name: Parse every PowerShell file under kit\n        run: |\n          $ErrorActionPreference = \'Stop\'\n          $root = (Get-Location).Path\n          $files = @(Get-ChildItem -LiteralPath (Join-Path $root \'kit\') -Recurse -File -Force | Where-Object { $_.Extension -in @(\'.ps1\', \'.psm1\') })\n          if ($files.Count -eq 0) { Write-Output \'parse-error reason=no_files\'; exit 1 }\n          $bad = 0\n          foreach ($file in $files) {\n            $tokens = $null\n            $errors = $null\n            [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)\n            $relative = [IO.Path]::GetRelativePath($root, $file.FullName)\n            foreach ($item in $errors) { Write-Output (\'parse-error file=\' + $relative + \' line=\' + $item.Extent.StartLineNumber + \' id=\' + $item.ErrorId); $bad = 1 }\n          }\n          if ($bad -ne 0) { exit 1 }\n          Write-Output (\'parsed-powershell-files=\' + $files.Count + \' errors=0\')\n      - name: Compile native confinement module\n        run: |\n          $ErrorActionPreference = \'Stop\'\n          & kit/confinement/windows_confinement.ps1 -Mode compile\n          if ($LASTEXITCODE -ne 0) { exit 1 }\n'

WINDOWS_CONFINEMENT_DIAGNOSTIC_WORKFLOW_TEMPLATE = r"""name: windows-confinement-diagnostic
on:
  workflow_dispatch:
permissions: {}
jobs:
  windows-confinement-spike:
    if: ${{ github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' }}
    runs-on: windows-2025
    timeout-minutes: 240
    defaults:
      run:
        shell: pwsh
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
          $ErrorActionPreference = 'Stop'
          $ProgressPreference = 'SilentlyContinue'
          if ($env:CI_EVENT_NAME -ne 'workflow_dispatch' -or $env:CI_REF -ne 'refs/heads/main') { exit 1 }
          if ($env:CI_REPOSITORY -ne 'keeldock-platform/platform-ci' -or $env:CI_SERVER_URL -ne 'https://github.com') { exit 1 }
          if ($env:CI_SHA -notmatch '^[a-f0-9]{40}$') { exit 1 }
          git init --quiet . 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git config core.autocrlf false 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git remote add origin "$($env:CI_SERVER_URL)/$($env:CI_REPOSITORY).git" 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git fetch --quiet --no-tags --depth=1 origin $env:CI_REF 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git checkout --quiet --detach FETCH_HEAD 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          $actualSha = git rev-parse --verify HEAD 2>$null
          if ($LASTEXITCODE -ne 0 -or $actualSha.Trim() -ne $env:CI_SHA) { exit 1 }
      - name: Check reviewed control tree
        run: |
          $ErrorActionPreference = 'Stop'
          python -B kit/bootstrap/test_public_tree.py
          if ($LASTEXITCODE -ne 0) { exit 1 }
          python -B kit/bootstrap/test_policy_windows.py
          if ($LASTEXITCODE -ne 0) { exit 1 }
          python -B kit/confinement/test_windows_confinement.py
          if ($LASTEXITCODE -ne 0) { exit 1 }
          python -B kit/bootstrap/check_candidate.py --root $env:CI_WORKSPACE --pool platform --sha $env:CI_SHA
          if ($LASTEXITCODE -ne 0) { exit 1 }
      - name: Run source-free LPAC toolchain spike
        run: |
          $ErrorActionPreference = 'Stop'
          & kit/confinement/windows_confinement.ps1 -Mode spike
          if ($LASTEXITCODE -ne 0) { exit 1 }
"""

CAPSULE_VECTORS_WORKFLOW_TEMPLATE = """name: capsule-vectors
on:
  workflow_dispatch:
permissions: {}
jobs:
  windows-generate:
    runs-on: windows-2025
    timeout-minutes: 35
    permissions: {}
    outputs:
      vector_b64: ${{ steps.generate.outputs.vector_b64 }}
    defaults:
      run:
        shell: pwsh
    env:
      CI_REPOSITORY: ${{ github.repository }}
      CI_REF: ${{ github.ref }}
      CI_SHA: ${{ github.sha }}
      CI_SERVER_URL: ${{ github.server_url }}
      CI_EVENT_NAME: ${{ github.event_name }}
      CI_WORKSPACE: ${{ github.workspace }}
    steps:
      - name: Refuse any dispatch outside reviewed main
        run: |
          $ErrorActionPreference = 'Stop'
          if ($env:CI_EVENT_NAME -ne 'workflow_dispatch' -or $env:CI_REF -ne 'refs/heads/main') { exit 1 }
          if ($env:CI_REPOSITORY -ne 'keeldock-platform/platform-ci' -or $env:CI_SERVER_URL -ne 'https://github.com') { exit 1 }
          if ($env:CI_SHA -notmatch '^[a-f0-9]{40}$') { exit 1 }
      - name: Fetch reviewed public control
        run: |
          $ErrorActionPreference = 'Stop'
          $ProgressPreference = 'SilentlyContinue'
          git init --quiet . 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git config core.autocrlf false 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git remote add origin "$($env:CI_SERVER_URL)/$($env:CI_REPOSITORY).git" 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git fetch --quiet --no-tags --depth=1 origin $env:CI_REF 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          git checkout --quiet --detach FETCH_HEAD 2>$null
          if ($LASTEXITCODE -ne 0) { exit 1 }
          $actualSha = git rev-parse --verify HEAD 2>$null
          if ($LASTEXITCODE -ne 0 -or $actualSha.Trim() -ne $env:CI_SHA) { exit 1 }
      - name: Validate public control
        run: |
          $ErrorActionPreference = 'Stop'
          python -B kit/bootstrap/test_policy_windows.py
          if ($LASTEXITCODE -ne 0) { exit 1 }
          python -B kit/bootstrap/test_public_tree.py
          if ($LASTEXITCODE -ne 0) { exit 1 }
          python -B kit/bootstrap/check_candidate.py --root $env:CI_WORKSPACE --pool platform --sha $env:CI_SHA
          if ($LASTEXITCODE -ne 0) { exit 1 }
      - name: Compile and generate independent vectors
        id: generate
        run: |
          $ErrorActionPreference = 'Stop'
          function Write-CapsuleRefusal([string]$Reason) {
            if (@('compiler_missing', 'compile_failed', 'vector_generation_failed', 'vector_mismatch', 'encoding') -notcontains $Reason) {
              $Reason = 'vector_generation_failed'
            }
            [Console]::Out.WriteLine('capsule-frame=refused reason=' + $Reason)
          }
          function Forward-CapsuleRefusal($Lines, [string]$Fallback) {
            if ($Lines.Count -eq 1) {
              $match = [regex]::Match([string]$Lines[0], '^capsule-frame=refused reason=(compiler_missing|compile_failed|vector_generation_failed|vector_mismatch|encoding)$')
              if ($match.Success) {
                Write-CapsuleRefusal $match.Groups[1].Value
                return
              }
            }
            Write-CapsuleRefusal $Fallback
          }
          try {
            $compileOutput = @(& pwsh -NoProfile -File kit/confinement/capsule_frame.ps1 -Mode compile 2>$null)
            $compileExitCode = $LASTEXITCODE
          } catch {
            Write-CapsuleRefusal 'compiler_missing'
            exit 1
          }
          if ($compileExitCode -ne 0) {
            Forward-CapsuleRefusal $compileOutput 'compile_failed'
            exit 1
          }
          if ($compileOutput.Count -ne 1 -or [string]$compileOutput[0] -ne 'capsule-frame-compile=observed result=compiled') {
            Write-CapsuleRefusal 'compile_failed'
            exit 1
          }
          try {
            $vectorOutput = @(& pwsh -NoProfile -File kit/confinement/capsule_frame.ps1 -Mode vectors 2>$null)
            $vectorExitCode = $LASTEXITCODE
          } catch {
            Write-CapsuleRefusal 'compiler_missing'
            exit 1
          }
          if ($vectorExitCode -ne 0) {
            Forward-CapsuleRefusal $vectorOutput 'vector_generation_failed'
            exit 1
          }
          if ($vectorOutput.Count -ne 1 -or $vectorOutput[0] -isnot [string]) {
            Write-CapsuleRefusal 'vector_mismatch'
            exit 1
          }
          $vectorText = [string]$vectorOutput[0]
          if ($vectorText -match '[^\\x00-\\x7F]') {
            Write-CapsuleRefusal 'encoding'
            exit 1
          }
          if ($vectorText.Contains("`r") -or $vectorText.Contains("`n")) {
            Write-CapsuleRefusal 'vector_mismatch'
            exit 1
          }
          if ($vectorText.Length -gt 262143 -or
              -not $vectorText.StartsWith('{"format":"KDWH-v1-protocol-vectors","producer":"independent-csharp","status":"generated",', [StringComparison]::Ordinal) -or
              -not $vectorText.EndsWith('}}}', [StringComparison]::Ordinal)) {
            Write-CapsuleRefusal 'vector_mismatch'
            exit 1
          }
          try {
            $vectorPath = Join-Path $env:RUNNER_TEMP 'capsule_frame_vectors.json'
            [System.IO.File]::WriteAllText($vectorPath, $vectorText + "`n", [System.Text.Encoding]::ASCII)
            $bytes = [System.Text.Encoding]::ASCII.GetBytes($vectorText)
            $memory = [System.IO.MemoryStream]::new()
            $zip = [System.IO.Compression.GZipStream]::new($memory, [System.IO.Compression.CompressionMode]::Compress, $true)
            $zip.Write($bytes, 0, $bytes.Length)
            $zip.Dispose()
            $encoded = [Convert]::ToBase64String($memory.ToArray())
            "vector_b64=$encoded" | Add-Content -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8
          } catch {
            Write-CapsuleRefusal 'vector_generation_failed'
            exit 1
          }
      - name: Preserve generated vectors for review
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: capsule-frame-vectors
          path: ${{ runner.temp }}/capsule_frame_vectors.json
          if-no-files-found: error
          retention-days: 1
  ubuntu-compare:
    needs: windows-generate
    runs-on: ubuntu-24.04
    timeout-minutes: 35
    permissions: {}
    env:
      CI_REPOSITORY: ${{ github.repository }}
      CI_REF: ${{ github.ref }}
      CI_SHA: ${{ github.sha }}
      CI_SERVER_URL: ${{ github.server_url }}
      KD_CAPSULE_VECTOR_B64: ${{ needs.windows-generate.outputs.vector_b64 }}
    steps:
      - name: Fetch same reviewed public control
        shell: bash
        run: |
          set -euo pipefail
          test "$CI_REPOSITORY" = 'keeldock-platform/platform-ci'
          test "$CI_REF" = 'refs/heads/main'
          git init --quiet .
          git config core.autocrlf false
          git remote add origin "$CI_SERVER_URL/$CI_REPOSITORY.git"
          git fetch --quiet --no-tags --depth=1 origin "$CI_REF"
          git checkout --quiet --detach FETCH_HEAD
          test "$(git rev-parse --verify HEAD)" = "$CI_SHA"
      - name: Compare with reviewed vectors and platform AES-GCM
        shell: bash
        run: |
          set -euo pipefail
          python -B kit/confinement/capsule_frame_vector_gate.py
  verdict:
    needs: [windows-generate, ubuntu-compare]
    if: always()
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {}
    env:
      GENERATE_RESULT: ${{ needs.windows-generate.result }}
      COMPARE_RESULT: ${{ needs.ubuntu-compare.result }}
    steps:
      - name: Emit one capsule vector verdict
        shell: bash
        run: |
          if [[ "$GENERATE_RESULT" = 'success' && "$COMPARE_RESULT" = 'success' ]]; then
            echo 'capsule-vectors=observed result=matched'
          else
            echo 'capsule-vectors=refused reason=gate'
            exit 1
          fi
"""

WORKFLOW_TEMPLATES = {
    "windows-native-preflight": WINDOWS_NATIVE_PREFLIGHT_WORKFLOW_TEMPLATE,
    "windows-confinement": WINDOWS_CONFINEMENT_WORKFLOW_TEMPLATE,
    "windows-confinement-diagnostic": WINDOWS_CONFINEMENT_DIAGNOSTIC_WORKFLOW_TEMPLATE,
    "capsule-vectors": CAPSULE_VECTORS_WORKFLOW_TEMPLATE,
}
WORKFLOW_SHA256 = {}
CANDIDATE_WORKFLOWS = (
    (
        ".github/workflows/windows-confinement-diagnostic.yml",
        "windows-native-preflight",
        "windows-workflow-too-large",
    ),
    (
        ".github/workflows/windows-confinement.yml",
        "windows-confinement",
        "windows-confinement-workflow-too-large",
    ),
    (
        ".github/workflows/windows-confinement-diagnostic.yml",
        "windows-confinement-diagnostic",
        "windows-confinement-diagnostic-workflow-too-large",
    ),
    (
        ".github/workflows/windows-confinement-diagnostic.yml",
        "capsule-vectors",
        "capsule-vectors-workflow-too-large",
    ),
)
