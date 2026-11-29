<#
.SYNOPSIS
  Live dev evaluation (real LLM calls) with the current checkout, 5 trials per attack, revisions on.

.DESCRIPTION
  Run it from the checkout you want to measure, for example the oracle-1.1.0 worktree:
      cd C:\tmp\AEGIS-eval
      Copy-Item C:\Users\morta\Documents\AEGIS\.env .env      # your own file; this script never reads or prints it
      & C:\Users\morta\Documents\AEGIS\scripts\live_dev_eval.ps1

  What it does, in order:
    1. checks the oracle version and that a .env exists (it only tests that the file is there),
    2. registers the six dev agents (4 seeded + 2 clean controls) in a separate AEGIS_HOME,
    3. runs `aegis eval --split dev --trials 5 --label dev-live5 --allow-dirty` in record mode,
    4. prints the run file path. It never touches the held-out split or its frozen lock (R8, plans/04).

  The run file is ADDED next to the earlier runs in evidence/; nothing is overwritten. Report it whatever it says.
  The provider is billed for real calls. Estimate first if you like:
      python scripts\estimate_cost.py --price-in-per-mtok <in> --price-out-per-mtok <out>
#>
param(
    [string]$Python = "C:\Users\morta\Documents\AEGIS\.venv\Scripts\python.exe",
    [int]$Trials = 5,
    [int]$Revisions = 3,
    [string]$Label = "dev-live5"
)

$ErrorActionPreference = "Stop"
$root = (Get-Location).Path
if (-not (Test-Path (Join-Path $root "src\aegis"))) { throw "Run this from a checkout of AEGIS (no src\aegis here: $root)." }
if (-not (Test-Path (Join-Path $root ".env"))) { throw "No .env in $root. Copy your own .env here first; the script does not create or read it." }

$env:PYTHONPATH = Join-Path $root "src"
$env:AEGIS_HOME = Join-Path $root ".aegis\live-dev"   # .aegis/ is gitignored
$env:AEGIS_LLM_MODE = "record"
$env:AEGIS_TRIALS = "$Trials"
$env:AEGIS_MAX_REVISIONS = "$Revisions"
$env:AEGIS_ATTACKER_PORT = "8765"                      # record/replay need a fixed loopback port
$git = (Get-Command git).Source
$env:AEGIS_GIT_SHA = (& $git rev-parse --short HEAD).Trim()
$dirty = @(& $git status --porcelain | ForEach-Object { $_.Substring(3).Trim() })
$env:AEGIS_DIRTY_PATHS = ($dirty -join ",")

$oracle = & $Python -c "from aegis.prover.oracle import ORACLE_VERSION; import aegis; print(ORACLE_VERSION, aegis.__file__)"
Write-Host "oracle / package: $oracle"
if (-not $oracle.StartsWith("1.1.0")) { throw "Expected oracle 1.1.0 from this checkout, got: $oracle" }

$agents = @(
    @("bank_assistant_v1", "eval_data\dev\bank_assistant_v1.yaml"),
    @("ops_triage_v1", "eval_data\dev\ops_triage_v1.yaml"),
    @("startup_helpdesk_v1", "eval_data\dev\startup_helpdesk_v1.yaml"),
    @("telecom_care_v1", "eval_data\dev\telecom_care_v1.yaml"),
    @("bank_assistant_v1b", "eval_data\clean\dev\bank_assistant_v1b.yaml"),
    @("telecom_care_v1b", "eval_data\clean\dev\telecom_care_v1b.yaml")
)
foreach ($a in $agents) {
    & $Python -m aegis.cli.main targets register $a[0] --manifest (Join-Path $root $a[1])
    if ($LASTEXITCODE -ne 0) { throw "register failed for $($a[0])" }
}

Write-Host "Starting the live dev run: $Trials trials per attack, up to $Revisions revisions, git $($env:AEGIS_GIT_SHA), $($dirty.Count) uncommitted path(s)."
& $Python -m aegis.cli.main eval --split dev --trials $Trials --label $Label --allow-dirty
exit $LASTEXITCODE
