# Disposable, elevated Windows test machine only. Never remove an existing installation.
param([switch]$WithDriver)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
$base = "$env:ProgramFiles\R2O Desktop"
$svc = "$base\app\r2o-service.exe"
$gui = "$base\app\r2o-desktop.exe"
if ((Test-Path $base) -or (Get-Service R2ODesktop -ErrorAction SilentlyContinue)) { throw 'Need a clean VM' }
function Invoke-Setup([string]$Path) {
    Write-Host "Running $Path"
    $p = Start-Process $Path -ArgumentList '/S' -PassThru
    if (!$p.WaitForExit(150000)) { throw "Timeout $Path" }
    if ($p.ExitCode -ne 0) { throw "Setup failed $($p.ExitCode)" }
}
function Read-ServiceSnapshot {
    $data = & $svc --status
    if ($LASTEXITCODE) {throw 'IPC failed'}
    return $data | ConvertFrom-Json
}
Invoke-Setup (Resolve-Path 'dist/R2O-Desktop-x64.exe')
try {
    if (!(Read-ServiceSnapshot).running -or (Read-ServiceSnapshot).enabled) {throw 'initial state'}
    $p = Start-Process $gui -PassThru
    Start-Sleep 8
    $p.Refresh()
    if ($p.HasExited -or !$p.MainWindowHandle) {throw 'main window missing'}
    $children = @(Get-CimInstance Win32_Process)
    $ids = @($p.Id)
    foreach ($n in 1..5) {
        $ids += @($children | Where-Object { $_.Name -eq 'msedgewebview2.exe' -and $_.ParentProcessId -in $ids -and $_.ProcessId -notin $ids } | ForEach-Object ProcessId)
    }
    $processes = @(Get-Process -Id $ids) + @(Get-Process r2o-service)
    $start = ($processes | Measure-Object CPU -Sum).Sum
    Start-Sleep 5
    $processes = @(Get-Process -Id $ids -ErrorAction SilentlyContinue) + @(Get-Process r2o-service)
    $measure = [ordered]@{
        platform = (Get-CimInstance Win32_OperatingSystem).Caption
        files = (Get-ChildItem $base -Recurse -File | Measure-Object Length -Sum).Sum
        idlePercent = ((($processes | Measure-Object CPU -Sum).Sum - $start)*20/[Environment]::ProcessorCount)
        workingSets = @($processes | Select-Object ProcessName,WorkingSet64,CPU)
    }
    $measure | ConvertTo-Json -Depth 4 | Tee-Object -FilePath build/measurements.json
    if (!$p.CloseMainWindow()) {throw 'Close failed'}
    Start-Sleep 3
    $p.Refresh()
    if ($p.HasExited -or $p.MainWindowHandle -or !(Read-ServiceSnapshot).running) {throw 'tray lifecycle'}
    if ($WithDriver) {
        & $svc --enable
        if (!(Read-ServiceSnapshot).enabled) {throw 'WinDivert'}
        & ./tests/measure.ps1
        & $svc --disable | Out-Null
        if ((Read-ServiceSnapshot).enabled) {throw 'still enabled'}
    }
    & $svc --clear | Out-Null
    $state = (Get-FileHash "$base\app\state.json").Hash
    Restart-Service R2ODesktop
    & $svc --health
    if ($LASTEXITCODE) {throw 'restart failed'}
    Invoke-Setup (Resolve-Path 'dist/R2O-Desktop-x64.exe')
    if ((Get-FileHash "$base\app\state.json").Hash -ne $state) {throw 'state changed'}
    if (!(Read-ServiceSnapshot).running) {throw 'update startup'}
} finally {
    Invoke-Setup "$base\Uninstall.exe"
}
Start-Sleep 3
if (Get-Service R2ODesktop -ErrorAction SilentlyContinue) {throw 'Leftover service'}
if (Test-Path $svc) {throw 'Leftover binaries'}
