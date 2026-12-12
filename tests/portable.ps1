# На одноразовой машине Windows проверяем именно поставляемый переносной EXE.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
$base = Join-Path $env:TEMP ("R2W Проверка " + [Guid]::NewGuid().ToString('N'))
$registration = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\R2WDesktop'
function Assert-Standalone {
    if ((Test-Path $registration) -or (Get-Service R2WDesktop -ErrorAction SilentlyContinue) -or (Test-Path "$env:ProgramFiles\R2W Desktop")) {throw 'Expected no R2W service or installation'}
}
Assert-Standalone
if (Get-Process R2W,R2W-Engine -ErrorAction SilentlyContinue) {throw 'Need a clean VM'}
New-Item $base -ItemType Directory | Out-Null
$exe=Join-Path $base 'R2W.exe'
Copy-Item build/portable/R2W.exe $exe
function Start-Panel([bool]$Enable) {
    $app = if ($Enable) {Start-Process $exe -ArgumentList '--enable' -PassThru} else {Start-Process $exe -PassThru}
    for ($i=0; $i -lt 60; $i++) {
        $app.Refresh()
        if ($app.HasExited) {throw "R2W exited $($app.ExitCode)"}
        if ($app.MainWindowTitle -eq 'R2W Portable') {return $app}
        Start-Sleep -Milliseconds 250
    }
    throw "Missing portable window $($app.MainWindowTitle)"
}
function Stop-Panel {
    $second=Start-Process $exe -ArgumentList '--shutdown-ui' -PassThru
    if (!$second.WaitForExit(15000) -or !$app.WaitForExit(15000)) {throw 'Portable exit timed out'}
    if (Get-Process R2W-Engine -ErrorAction SilentlyContinue) {throw 'Worker survived normal exit'}
}
$state=Join-Path $base 'R2W.data\state.json'
try {
    $app=Start-Panel $false
    Start-Sleep 3
    if (Get-Process R2W-Engine -ErrorAction SilentlyContinue) {throw 'Unexpected elevation before enable'}
    Assert-Standalone
    Write-Host 'Single EXE opened without installing or starting a worker'
    Stop-Panel
    $app=Start-Panel $true
    Start-Sleep 8
    $child=Get-Process R2W-Engine -ErrorAction Stop
    Assert-Standalone
    if ((Split-Path (Split-Path $child.Path) -Leaf) -notlike "R2W-*") {throw "Unexpected worker path"}
    $runtime=Split-Path $child.Path
    if ((Test-Path "$runtime\state.json") -or !(Test-Path $state)) {throw 'Worker did not complete IPC handshake'}
    Write-Host 'Portable worker connected'
    foreach ($hostName in 'discord.com','youtube.com','x.com') {
        & curl.exe -q -sS -o NUL --connect-timeout 4 --max-time 8 "https://$hostName/"
    }
    Start-Sleep 2
    Stop-Panel
    if ((Test-Path "$runtime\R2W-Engine.exe") -or (Test-Path "$runtime\WinDivert.dll")) {throw 'Portable runtime cleanup failed'}
    $saved=Get-Content $state -Raw | ConvertFrom-Json
    $count=$saved.catalog.rows.Count
    $history=$saved.catalog.experience.Count
    if (!$history -or $history -gt 64) {throw 'Expected bounded portable learning history'}
    if (!$count -or $saved.enabled) {throw "No portable client results or unsafe auto-start ($count)"}
    $app=Start-Panel $true
    Start-Sleep 6
    $child=Get-Process R2W-Engine -ErrorAction Stop
    if ((Get-Content $state -Raw|ConvertFrom-Json).catalog.rows.Count -lt $count) {throw 'Lost portable catalog'}
    if ((Get-Content $state -Raw|ConvertFrom-Json).catalog.experience.Count -lt $history) {throw 'Lost learning history'}
    $app.Kill()
    $app.WaitForExit()
    if (!$child.WaitForExit(10000)) {throw 'Portable worker did not exit after GUI loss'}
    Assert-Standalone
    Write-Host "Portable catalog $count persisted, owner-loss shutdown passed"
    [ordered]@{bindings=$count;experience=$history;size=(Get-Item $exe).Length;driverPending=(Test-Path "$runtime\WinDivert64.sys");service=$false} | ConvertTo-Json | Set-Content build/portable-test.json
} finally {
    if ($app -and !$app.HasExited) {Stop-Panel}
}
