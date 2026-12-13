# Только для одноразовой машины Windows. Существующую установку не трогаем.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
$base = "$env:ProgramFiles\R2W Desktop"
$svc = "$base\app\r2w-service.exe"
$gui = "$base\app\r2w-desktop.exe"
$setup = (Resolve-Path 'dist/R2W-Desktop-x64.exe').Path
if ((Test-Path $base) -or (Get-Service R2WDesktop -ErrorAction SilentlyContinue)) { throw 'Need a clean VM' }
function Install-Desktop {
    $job = Start-Process $setup -PassThru -ArgumentList /S
    if (!$job.WaitForExit(120000) -or $job.ExitCode) {throw "Setup failed $($job.ExitCode)"}
}
function Read-State {
    $s = & $svc --status
    if ($LASTEXITCODE) {throw 'Control failed'}
    return $s | ConvertFrom-Json
}
Install-Desktop
try {
    & $svc --enable | Out-Null
    if (!(Read-State).enabled) {throw 'Initial driver startup failed'}
    $tray = Start-Process $gui -PassThru -ArgumentList '--tray'
    Start-Sleep 3
    $tray.Refresh()
    if ($tray.HasExited -or $tray.MainWindowTitle -eq 'R2W Desktop') {throw 'Tray-only startup failed'}
    $other = Start-Process $gui -PassThru
    if (!$other.WaitForExit(10000)) {throw 'Second instance did not exit'}
    Start-Sleep 5
    $tray.Refresh()
    if ($tray.MainWindowTitle -ne 'R2W Desktop') {throw 'Window did not re-open'}
    Write-Host 'Tray startup and re-opening passed'
    $process = Get-Process -Id (Get-CimInstance Win32_Service -Filter "Name='R2WDesktop'").ProcessId
    if ($process.Path -ne $svc) {throw 'Unexpected service image'}
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Stop-Process -InputObject $process -Force
    & $svc --health
    if ($LASTEXITCODE -or !(Read-State).enabled) {throw 'Did not recover enabled state'}
    $restart = (Get-CimInstance Win32_Service -Filter "Name='R2WDesktop'").ProcessId
    if (!$restart -or $restart -eq $process.Id) {throw 'Service did not restart'}
    Write-Host "Crash recovery with driver after $($watch.ElapsedMilliseconds) ms"
    Install-Desktop
    if (!(Read-State).enabled) {throw 'Update lost driver'}
    Write-Host 'Update with enabled driver passed'
    & $svc --telegram-on | Out-Null
    $until = [DateTime]::UtcNow.AddSeconds(12)
    while ((Read-State).telegram_status -notlike 'SOCKS5*') {
        if ([DateTime]::UtcNow -gt $until) {throw 'Telegram listener failed to start'}
        Start-Sleep -Milliseconds 250
    }
    & $svc --telegram-check | Out-Null
    $until = [DateTime]::UtcNow.AddSeconds(88)
    do {
        Start-Sleep -Milliseconds 500
        $results = (Read-State).dc_checks
        if ([DateTime]::UtcNow -gt $until) {throw 'Telegram check failed to complete'}
    } while ($results.stage -contains 'pending')
    if ($results.Count -ne 12) {throw 'Missing Telegram checks'}
    foreach ($media in @($false, $true)) {
        $routes = @($results | Where-Object { $_.media -eq $media })
        if (($routes.dc -join ',') -ne '1,2,3,4,5,203') {throw 'Wrong DC map'}
        if ($routes | Where-Object { $_.stage -notin @('ok','timeout','invalid','unavailable') }) {throw 'Invalid stage'}
        if ($routes | Where-Object { $_.stage -eq 'ok' -and $_.via -notin @('CFProxy','HTTP/2','Прямой TCP') }) {throw 'Неожиданный маршрут Telegram'}
        if ($routes | Where-Object { $_.via -eq 'HTTP/2' -and (-not $media -or $_.dc -eq 203) }) {throw 'HTTP/2 выбран вне медиа DC1–DC5'}
        Write-Host "Telegram DC1-5,203 via=$($routes.via -join ',') media=$media states=$($routes.stage -join ',') ms=$($routes.ms -join ',')"
    }
    $telemetry = (Read-State).telegram_activity.runtime
    if (!$telemetry -or $telemetry.accepted_connections -ne 0 -or $telemetry.mtproto_success -ne 0 -or $telemetry.client_response_latency_samples -ne 0) {
        throw 'Проверка DC попала в счётчики клиента'
    }
    Write-Host 'Проверки DC отдельно от клиентских сеансов и задержек'
    & $svc --telegram-off | Out-Null
    if ((Read-State).dc_checks.Count) {throw 'Stale DC results after stop'}
    & $svc --disable | Out-Null
    if ((Read-State).enabled) {throw 'Failed to disable'}
    & curl.exe -q -fsS --max-time 10 -o NUL https://example.com/
    if ($LASTEXITCODE) {throw 'Plain HTTPS after disable failed'}
    Write-Host 'HTTPS after disabling passed'
} finally {
    $removed = Start-Process "$base\Uninstall.exe" -ArgumentList '/S' -Wait -PassThru
    if ($removed.ExitCode) {throw 'Uninstall failed'}
}
if ((Get-Service R2WDesktop -ErrorAction SilentlyContinue) -or (Test-Path $svc)) {throw 'Uninstall incomplete'}
& curl.exe -q -fsS --max-time 10 -o NUL https://example.com/
if ($LASTEXITCODE) {throw 'Plain HTTPS after uninstall failed'}
Write-Host 'HTTPS after uninstall passed'
