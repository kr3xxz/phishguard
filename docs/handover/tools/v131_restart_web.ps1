# Restarts the web page of this project on port 8797 (my own process only; its id is in scratch\tmp\v13_web.pid).
# The page is started by hand like this because the preview servers of the folder above belong to other sessions.
# Usage: powershell -File scratch\tools\v131_restart_web.ps1 [-StopOnly]
param([switch]$StopOnly)

$root = $PSScriptRoot
while ($root -and -not (Test-Path (Join-Path $root 'pyproject.toml'))) { $root = Split-Path -Parent $root }
Set-Location $root
$env:TEMP = (Resolve-Path scratch\tmp).Path
$env:TMP = $env:TEMP
$env:MPLCONFIGDIR = (Resolve-Path .cache\mpl).Path
$pidFile = "scratch\tmp\v13_web.pid"

if (Test-Path $pidFile) {
    $old = [int](Get-Content $pidFile)
    $mine = Get-CimInstance Win32_Process -Filter "ProcessId = $old"
    if ($mine -and $mine.CommandLine -like '*phishguard\.venv\Scripts\python.exe*phishguard.cli web --port 8797*') {
        foreach ($child in (Get-CimInstance Win32_Process -Filter "ParentProcessId = $old")) {
            Stop-Process -Id $child.ProcessId -Force -Confirm:$false
        }
        Stop-Process -Id $old -Force -Confirm:$false
        "stopped $old"
    } else {
        "process $old is not the web page of this project (or is gone); nothing stopped"
    }
}
Start-Sleep -Seconds 1
$held = Get-NetTCPConnection -LocalPort 8797 -State Listen -ErrorAction SilentlyContinue
if ($held) { "port 8797 is held by process $($held.OwningProcess), which is not mine: not starting"; exit 1 }
if ($StopOnly) { Remove-Item $pidFile -ErrorAction SilentlyContinue; "port 8797 is free"; exit 0 }

$started = Start-Process -FilePath .venv\Scripts\python.exe -ArgumentList '-I', '-m', 'phishguard.cli', 'web', '--port', '8797' -WindowStyle Hidden -PassThru -RedirectStandardOutput scratch\tmp\v131_web.out.log -RedirectStandardError scratch\tmp\v131_web.err.log
Set-Content -Path $pidFile -Value $started.Id -Encoding ascii
foreach ($attempt in 1..20) {
    Start-Sleep -Seconds 2
    try {
        $answer = Invoke-WebRequest -Uri http://127.0.0.1:8797/ -UseBasicParsing -TimeoutSec 5
        "started $($started.Id): HTTP $($answer.StatusCode) after $(2 * $attempt) s"
        exit 0
    } catch { }
}
"the page did not answer"
Get-Content scratch\tmp\v131_web.err.log -Tail 20
exit 1
