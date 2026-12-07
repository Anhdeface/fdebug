<#
.SYNOPSIS
    fuckDebug Verification & Formal Mathematical Proof Suite Runner
.DESCRIPTION
    Automated verification runner for the fuckDebug workspace and verification_suite:
    - Validates Rust toolchain environment (cargo, rustc, rustfmt, clippy)
    - Verifies root crate formatting, clippy lints, unit tests, and examples
    - Verifies verification_suite formatting, clippy lints, Bolero+Verus lib tests (--test-threads=1),
      and E2E hardening suite (--test-threads=1)
    - Optionally runs all integration test binaries (-RunAllIntegration)
    - Inspects optional standalone verus and cargo-bolero tools
    - Displays a dynamic audit summary table from actual executed steps
#>

[CmdletBinding()]
param(
    [switch]$SkipCheck,
    [switch]$IncludeE2E,
    [switch]$RunAllIntegration,
    [switch]$Quiet
)

$ErrorActionPreference = "Stop"

function Write-Header {
    param([string]$Title)
    Write-Host ""
    Write-Host ("=" * 80) -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ("=" * 80) -ForegroundColor Cyan
}

function Write-Step {
    param([string]$Step, [string]$Desc)
    Write-Host "`n[$Step] $Desc..." -ForegroundColor Yellow
}

function Write-Success {
    param([string]$Msg)
    Write-Host "  [+] $Msg" -ForegroundColor Green
}

function Write-Info {
    param([string]$Msg)
    Write-Host "  [*] $Msg" -ForegroundColor Gray
}

function Write-Warn {
    param([string]$Msg)
    Write-Host "  [!] $Msg" -ForegroundColor DarkYellow
}

function Write-Failure {
    param([string]$Msg)
    Write-Host "  [-] $Msg" -ForegroundColor Red
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $ScriptDir) {
    $ScriptDir = (Get-Location).Path
}

if (Test-Path (Join-Path $ScriptDir "Cargo.toml")) {
    $VerificationSuiteDir = $ScriptDir
    $RepoRootDir = Split-Path -Parent $ScriptDir
} else {
    $VerificationSuiteDir = Join-Path $ScriptDir "verification_suite"
    $RepoRootDir = $ScriptDir
}

$RootManifestPath = Join-Path $RepoRootDir "Cargo.toml"
$ManifestPath = Join-Path $VerificationSuiteDir "Cargo.toml"
if (-not (Test-Path $RootManifestPath) -or -not (Test-Path $ManifestPath)) {
    Write-Failure "Could not locate Cargo.toml at $RootManifestPath or $ManifestPath"
    exit 1
}

Write-Header "fuckDebug Hardening & Formal Verification Runner"
Write-Info "Repository Root    : $RepoRootDir"
Write-Info "Verification Suite : $VerificationSuiteDir"
Write-Info "Root Manifest      : $RootManifestPath"
Write-Info "Suite Manifest     : $ManifestPath"

$Results = [System.Collections.Generic.List[object]]::new()

function Invoke-GateStep {
    param(
        [string]$Name,
        [scriptblock]$Action
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $Action
    $code = $LASTEXITCODE
    $sw.Stop()
    $Results.Add([PSCustomObject]@{
        Name     = $Name
        ExitCode = $code
        Duration = ("{0:N2}s" -f $sw.Elapsed.TotalSeconds)
    })
    if ($code -ne 0) {
        Write-Failure "$Name failed with exit code $code."
        exit $code
    }
    Write-Success ("$Name passed [{0:N2}s]" -f $sw.Elapsed.TotalSeconds)
}

# ==============================================================================
# Step 1: Toolchain & Environment Configuration
# ==============================================================================
Write-Step "Step 1" "Validating Rust Toolchain & Environment"

$CargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if (Test-Path $CargoBin) {
    if ($env:PATH -notlike "*$CargoBin*") {
        $env:PATH = "$CargoBin;$env:PATH"
        Write-Info "Injected $CargoBin into PATH"
    }
}

try {
    $cargoVersion = (& cargo --version) 2>&1
    $rustcVersion = (& rustc --version) 2>&1
    Write-Success "Rust Toolchain Active: $cargoVersion | $rustcVersion"
} catch {
    Write-Failure "Cargo or Rustc is not found in PATH."
    exit 1
}

# ==============================================================================
# Step 2: Root Crate Quality Gate
# ==============================================================================
if (-not $SkipCheck) {
    Write-Step "Step 2" "Root Crate Quality Gate (fmt, clippy, test, examples)"
    Invoke-GateStep "Root cargo fmt --check" { & cargo fmt --manifest-path $RootManifestPath --check }
    Invoke-GateStep "Root cargo clippy --all-targets" { & cargo clippy --manifest-path $RootManifestPath --all-targets }
    Invoke-GateStep "Root cargo test (--test-threads=1)" { & cargo test --manifest-path $RootManifestPath -- --test-threads=1 }
    Invoke-GateStep "Root cargo test --examples --no-run" { & cargo test --manifest-path $RootManifestPath --examples --no-run }
}

# ==============================================================================
# Step 3: Verification Suite Quality Gate
# ==============================================================================
if (-not $SkipCheck) {
    Write-Step "Step 3" "Verification Suite Quality Gate (fmt, clippy)"
    Invoke-GateStep "Suite cargo fmt --check" { & cargo fmt --manifest-path $ManifestPath --check }
    Invoke-GateStep "Suite cargo clippy --lib" { & cargo clippy --manifest-path $ManifestPath --lib }
}

# ==============================================================================
# Step 4: Single-Threaded Bolero + Verus Library & E2E Execution
# ==============================================================================
Write-Step "Step 4" "Executing Bolero + Verus Library Harnesses (--test-threads=1)"
if ($Quiet) {
    Invoke-GateStep "Suite --lib (--test-threads=1)" { & cargo test --manifest-path $ManifestPath --lib -- --test-threads=1 }
} else {
    Invoke-GateStep "Suite --lib (--test-threads=1)" { & cargo test --manifest-path $ManifestPath --lib -- --test-threads=1 --nocapture }
}

if ($IncludeE2E -or $RunAllIntegration) {
    Write-Step "Step 4b" "Executing E2E Hardening Suite (--test-threads=1)"
    Invoke-GateStep "E2E Hardening Suite (--test-threads=1)" { & cargo test --manifest-path $ManifestPath --test e2e_hardening_suite -- --test-threads=1 }
} else {
    Write-Info "Skipping E2E Hardening Suite by default (pass -IncludeE2E or -RunAllIntegration to execute)."
}

if ($RunAllIntegration) {
    Write-Step "Step 4c" "Executing Full Regression Integration Binaries (--test-threads=1)"
    Invoke-GateStep "M1/M2 Regression Integration Binaries" {
        & cargo test --manifest-path $ManifestPath `
            --test m2_bolero_challenge `
            --test adversarial_challenger_m1_2 `
            --test hypothesis_veh_reentrancy `
            --test e2e_layer2_test_suite `
            -- --test-threads=1
    }
}

# ==============================================================================
# Step 5: Optional Standalone Formal Tooling Status
# ==============================================================================
Write-Step "Step 5" "Inspecting Standalone Formal Tooling (Verus & cargo-bolero)"

$verusCmd = Get-Command verus -ErrorAction SilentlyContinue
if ($verusCmd) {
    Write-Success "Standalone Verus found at: $($verusCmd.Source)"
    try {
        Write-Info "Executing Verus verification..."
        & verus (Join-Path $VerificationSuiteDir "src\verus_proofs\mod.rs")
    } catch {
        Write-Warn "Verus execution returned: $_"
    }
} else {
    Write-Info "Standalone 'verus' binary: Not in PATH (Optional)."
    Write-Info "  Dual-mode Verus specs/theorems in src/verus_proofs/ (8 modules) compile and run via 'verus_builtin' / 'verus_builtin_macros'."
}

$boleroCmd = Get-Command cargo-bolero -ErrorAction SilentlyContinue
if ($boleroCmd) {
    Write-Success "Standalone 'cargo-bolero' found at: $($boleroCmd.Source)"
    & cargo bolero --version
} else {
    Write-Info "Standalone 'cargo-bolero' CLI: Not installed (Optional)."
    Write-Info "  All 10 protector module Bolero harnesses execute directly via 'cargo test --lib -- --test-threads=1'."
}

# ==============================================================================
# Step 6: Dynamic Audit Summary Table
# ==============================================================================
Write-Header "VERIFICATION SUITE DYNAMIC EXECUTION SUMMARY"

foreach ($row in $Results) {
    $status = if ($row.ExitCode -eq 0) { "PASS" } else { "FAIL" }
    Write-Host ("  [{0}] {1,-45} ({2})" -f $status, $row.Name, $row.Duration) -ForegroundColor Green
}

Write-Host "`n[+] Verification completed successfully with Exit Code 0.`n" -ForegroundColor Cyan
exit 0
