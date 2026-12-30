<#
.SYNOPSIS
    Rebuild PhishGuard from scratch: environment -> data -> model -> evaluation -> tests.

.DESCRIPTION
    Runs every step in order and stops at the first one that fails, with a clear message and exit
    code 1. Exit code 0 means every step passed.

    From the project root:
        powershell -ExecutionPolicy Bypass -File scripts\run_all.ps1

    The network is used only to install the pinned Python packages and to download the pinned dataset
    files, each of which is checked against its SHA-256. Caches and temporary files (pip, matplotlib,
    pytest, Python's temp folder) are kept inside the project folder.

    The evaluation step scores the three evaluation sets of v1.6. For the released model that reproduces the
    published numbers. After a change to the model it is a second use of them, which the scorecard then
    says in so many words (reports\v16_holdout_uses.json keeps the record).

    Where the archives of releases 1.2 to 1.5 are present (models\archive\; a rebuilt copy has none),
    the rollback check runs each from it and compares every verdict with the frozen ones.

.PARAMETER Full
    Also run the slow side scripts: candidate comparison, side experiments and benchmark of v1.0, and
    the three analyses of v1.1 (reputation designs, subdomain credit, noise of one fit). About 25
    extra minutes. They write reports; none of them changes the model.

.PARAMETER Only
    Run only the named steps, in the usual order: setup, data, train, evaluate, extras, tests.
    Example: -Only tests
#>
param(
    [switch]$Full,
    [ValidateSet("setup", "data", "train", "evaluate", "extras", "tests")]
    [string[]]$Only
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
$runStart = Get-Date
$venvPython = Join-Path $root ".venv\Scripts\python.exe"

# Everything a tool caches or writes temporarily stays inside the project folder: this PC is shared
# with other projects, so nothing outside this folder is created, changed or deleted by a build.
foreach ($dir in ".cache\pip", ".cache\mpl", "scratch\tmp") {
    New-Item -ItemType Directory -Force -Path (Join-Path $root $dir) | Out-Null
}
$env:PIP_CACHE_DIR = Join-Path $root ".cache\pip"
$env:MPLCONFIGDIR = Join-Path $root ".cache\mpl"
$env:TEMP = Join-Path $root "scratch\tmp"
$env:TMP = $env:TEMP
$env:JOBLIB_TEMP_FOLDER = $env:TEMP

function Stop-Run([string]$message) {
    Write-Host ""
    Write-Host "RUN FAILED: $message" -ForegroundColor Red
    exit 1
}

function Test-Wanted([string]$step) {
    if ($Only) { return $Only -contains $step }
    if ($step -eq "extras") { return [bool]$Full }
    return $true
}

function Invoke-Step([string]$name, [scriptblock]$action) {
    Write-Host ""
    Write-Host "=== $name ===" -ForegroundColor Cyan
    $stepStart = Get-Date
    $global:LASTEXITCODE = 0
    & $action
    if ($LASTEXITCODE -ne 0) { Stop-Run "$name (exit code $LASTEXITCODE)" }
    Write-Host ("--- done in {0:N0} s" -f ((Get-Date) - $stepStart).TotalSeconds)
}

function Find-Python {
    # Candidates as arrays: executable followed by its arguments. The Microsoft Store alias named
    # "python" only prints "Python was not found" and exits with an error, so every candidate is run.
    $candidates = @()
    if (Get-Command py -ErrorAction SilentlyContinue) {
        $candidates += , @("py", "-3.12")
        $candidates += , @("py", "-3.11")
        $candidates += , @("py", "-3")
    }
    foreach ($version in "312", "311", "313") {
        $path = Join-Path $env:LOCALAPPDATA "Programs\Python\Python$version\python.exe"
        if (Test-Path -LiteralPath $path) { $candidates += , @($path) }
    }
    if (Get-Command python -ErrorAction SilentlyContinue) { $candidates += , @("python") }

    foreach ($candidate in $candidates) {
        $exe = $candidate[0]
        $extra = @($candidate | Select-Object -Skip 1)
        $version = $null
        try { $version = & $exe @extra -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null } catch { continue }
        if ($LASTEXITCODE -eq 0 -and "$version" -match '^3\.(1[1-9]|[2-9][0-9])$') { return , $candidate }
    }
    return $null
}

if (Test-Wanted "setup") {
    if (-not (Test-Path -LiteralPath $venvPython)) {
        $python = Find-Python
        if ($null -eq $python) {
            Stop-Run "Python 3.11 or newer was not found. Install it with:  winget install Python.Python.3.12  and run this script again."
        }
        Invoke-Step "Create the virtual environment (.venv)" {
            $exe = $python[0]
            $extra = @($python | Select-Object -Skip 1)
            & $exe @extra -m venv .venv
        }
    }
    Invoke-Step "Install the pinned packages" {
        & $venvPython -m pip install --disable-pip-version-check --quiet -r requirements.txt
    }
    Invoke-Step "Install PhishGuard itself (editable)" {
        & $venvPython -m pip install --disable-pip-version-check --quiet --no-deps -e .
    }
}
elseif (-not (Test-Path -LiteralPath $venvPython)) {
    Stop-Run "No virtual environment found (.venv). Run the script without -Only first."
}

if (Test-Wanted "data") {
    Invoke-Step "Download, verify, clean, split and featurise the data; build the reference list, the hold-outs, the training additions and the August table" { & $venvPython -I -m phishguard.cli data }
}
if (Test-Wanted "train") {
    Invoke-Step "Train the model (tune, fit, calibrate, save)" { & $venvPython -I -m phishguard.cli train }
}
if (Test-Wanted "evaluate") {
    Invoke-Step "Evaluate (baselines on validation, test split, the table of the long-tail limit, release scorecard on set G)" { & $venvPython -I -m phishguard.cli evaluate }
    Invoke-Step "Write the reasons for the 89 example URLs and check them" { & $venvPython -I scripts\reasons_examples.py }
    if (Test-Path -LiteralPath (Join-Path $root "models\archive\source_1.5.zip")) {
        Invoke-Step "Rollback check: run releases 1.2 to 1.5 from the archive" { & $venvPython -I scripts\rollback_check.py }
    }
}
if (Test-Wanted "extras") {
    Invoke-Step "Compare candidate models" { & $venvPython -W ignore -I scripts\compare_candidates.py }
    Invoke-Step "Side experiments" { & $venvPython -I scripts\phase4_experiments.py }
    Invoke-Step "Benchmark" { & $venvPython -I scripts\benchmark.py }
    Invoke-Step "Compare the reputation designs (v1.1)" { & $venvPython -W ignore -I scripts\compare_reputation.py }
    Invoke-Step "Who earns the popularity credit (v1.1)" { & $venvPython -W ignore -I scripts\compare_subdomain_credit.py }
    Invoke-Step "Noise of one fit (v1.1)" { & $venvPython -I scripts\fit_noise.py }
}
if (Test-Wanted "tests") {
    Invoke-Step "Run the test suite" { & $venvPython -I -m pytest -q }
}

Write-Host ""
Write-Host ("ALL STEPS PASSED in {0:N1} minutes" -f ((Get-Date) - $runStart).TotalMinutes) -ForegroundColor Green
exit 0
