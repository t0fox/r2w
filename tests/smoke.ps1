# Только на одноразовой Windows с повышенными правами. Существующую установку сохраняем.
param([switch]$WithDriver)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
$base = "$env:ProgramFiles\R2W Desktop"
$svc = "$base\app\r2w-service.exe"
$gui = "$base\app\r2w-desktop.exe"
if ((Test-Path $base) -or (Get-Service R2WDesktop -ErrorAction SilentlyContinue)) { throw 'Need a clean VM' }
function Invoke-Setup([string]$Path, [string]$Arguments = '/S') {
    Write-Host "Running $Path"
    $p = Start-Process $Path -ArgumentList $Arguments -PassThru
    if (!$p.WaitForExit(150000)) { throw "Timeout $Path" }
    if ($p.ExitCode -ne 0) { throw "Setup failed $($p.ExitCode)" }
}
function Read-ServiceSnapshot {
    $data = & $svc --status
    if ($LASTEXITCODE) {throw 'IPC failed'}
    return $data | ConvertFrom-Json
}
$unkey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\R2WDesktop'
$installer = (Resolve-Path 'dist/R2W-Desktop-x64.exe').Path
# Открытие мастера установки не должно менять систему.
$first = Start-Process $installer -PassThru
try {
    for ($i=0; $i -lt 40 -and !$first.MainWindowHandle; $i++) {
        Start-Sleep -Milliseconds 250
        $first.Refresh()
    }
    if ($first.HasExited -or !$first.MainWindowHandle -or (Test-Path $base) -or (Test-Path $unkey)) {throw 'Expected wizard before installation'}
    Write-Host 'Installer waits for user confirmation'
} finally {
    if (!$first.HasExited) { $first.Kill(); $first.WaitForExit() }
}
$helper = (Resolve-Path 'target/x86_64-pc-windows-msvc/release/r2w-folder.exe').Path
$folderCheck = Start-Process $helper -ArgumentList "check `"$base`"" -Wait -PassThru
if ($folderCheck.ExitCode) { throw "Default location check failed $($folderCheck.ExitCode)" }
Invoke-Setup $installer
try {
    if (!(Read-ServiceSnapshot).running -or (Read-ServiceSnapshot).enabled) {throw 'initial state'}
    $expected = ((cargo metadata --format-version 1 --locked --no-deps | ConvertFrom-Json).packages | Where-Object name -eq 'r2w-desktop').version
    $registered = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\R2WDesktop').DisplayVersion
    if ((Read-ServiceSnapshot).version -ne $expected -or $registered -ne $expected) { throw 'Installed version mismatch' }
    if ($env:GITHUB_ACTIONS -eq 'true' -and $WithDriver) {
        & ./qa/standard-user.ps1
        if ((Read-ServiceSnapshot).enabled) { throw 'User test left processing enabled' }
        & $svc --clear | Out-Null
        if ($LASTEXITCODE) {throw 'Could not reset the smoke test catalog'}
    }
    $p = Start-Process $gui -PassThru
    Start-Sleep 8
    $p.Refresh()
    if ($p.HasExited -or !$p.MainWindowHandle -or $p.MainWindowTitle -ne 'R2W Desktop') {throw 'main window missing'}
    $children = @(Get-CimInstance Win32_Process)
    $ids = @($p.Id)
    foreach ($n in 1..5) {
        $ids += @($children | Where-Object { $_.Name -eq 'msedgewebview2.exe' -and $_.ParentProcessId -in $ids -and $_.ProcessId -notin $ids } | ForEach-Object ProcessId)
    }
    if ($ids.Count -ne 1) {throw "Панель запустила браузер"}
    $processes = @(Get-Process -Id $ids -ErrorAction SilentlyContinue) + @(Get-Process r2w-service)
    $start = ($processes | Measure-Object CPU -Sum).Sum
    Start-Sleep 5
    $processes = @(Get-Process -Id $ids -ErrorAction SilentlyContinue) + @(Get-Process r2w-service)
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
    # После закрытия окна остаётся значок в трее.
    if ($p.HasExited -or $p.MainWindowTitle -eq 'R2W Desktop' -or !(Read-ServiceSnapshot).running) {throw 'tray lifecycle'}
    if ($WithDriver) {
        $p.Refresh()
        $measure.trayWorkingSet = $p.WorkingSet64
        $measure.trayWebViewProcesses = @(Get-Process -Id $ids -ErrorAction SilentlyContinue | Where-Object ProcessName -eq 'msedgewebview2').Count
        & $svc --enable | Out-Null
        if (!(Read-ServiceSnapshot).enabled) {throw 'WinDivert'}
        $idle = Get-Process r2w-service
        $t = [Diagnostics.Stopwatch]::StartNew()
        $idleTime = $idle.CPU
        Start-Sleep 5
        $measure.serviceEnabledIdlePercent = 100*((Get-Process r2w-service).CPU-$idleTime)/($t.Elapsed.TotalSeconds*[Environment]::ProcessorCount)
        $measure | ConvertTo-Json -Depth 4 | Set-Content build/measurements.json
        # Возвращаем процесс из трея. Измеряем его дерево во время настоящих
        # запросов, исключая посторонние браузеры на той же машине.
        Start-Process $gui
        Start-Sleep 8
        $p.Refresh()
        if ($p.MainWindowTitle -ne 'R2W Desktop') {throw 'Could not reopen panel from tray'}
        $tree = @(Get-CimInstance Win32_Process)
        $ids = @($p.Id)
        foreach ($n in 1..5) {
            $ids += @($tree | Where-Object { $_.Name -eq 'msedgewebview2.exe' -and $_.ParentProcessId -in $ids -and $_.ProcessId -notin $ids } | ForEach-Object ProcessId)
        }
        $ids += (Get-Process r2w-service).Id
        $startCpu = @{}
        foreach ($proc in Get-Process -Id $ids -ErrorAction SilentlyContinue) { $startCpu[$proc.Id]=$proc.CPU }
        $elapsed = [Diagnostics.Stopwatch]::StartNew()
        & ./tests/measure.ps1
        Start-Sleep 3
        $end = @(Get-Process -Id $ids -ErrorAction SilentlyContinue)
        $duration = $elapsed.Elapsed.TotalSeconds
        $measure.activeSeconds = $duration
        $measure.active = @($end | ForEach-Object {
            [ordered]@{name=$_.ProcessName;workingSet=$_.WorkingSet64;percent=100*($_.CPU-$startCpu[$_.Id])/$duration/[Environment]::ProcessorCount}
        })
        $measure | ConvertTo-Json -Depth 5 | Set-Content build/measurements.json
        # Повторное сворачивание тоже должно уничтожать окно панели.
        Add-Type -Namespace R2W -Name Window -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern bool ShowWindowAsync(System.IntPtr hWnd, int nCmdShow);
'@
        $p.Refresh()
        if (![R2W.Window]::ShowWindowAsync($p.MainWindowHandle, 6)) { throw 'Minimize request failed' }
        for ($i=0; $i -lt 40; $i++) {
            Start-Sleep -Milliseconds 250
            $p.Refresh()
            $remaining = @(Get-Process -Id $ids -ErrorAction SilentlyContinue | Where-Object ProcessName -eq 'msedgewebview2').Count
            if ($p.MainWindowTitle -ne 'R2W Desktop' -and !$remaining) {break}
        }
        if ($p.HasExited -or $remaining -or $p.MainWindowTitle -eq 'R2W Desktop' -or !(Read-ServiceSnapshot).enabled) {throw 'Minimize did not unload panel to tray'}
        $measure.minimizedWorkingSet = $p.WorkingSet64
        $measure.minimizedWebViewProcesses = $remaining
        $measure | ConvertTo-Json -Depth 5 | Set-Content build/measurements.json
        Write-Host 'Minimized to tray, panel released, processing still enabled'
        $after = Read-ServiceSnapshot
        if ($after.capacity -le 0 -or $after.activity.Count -gt 24 -or $after.outcomes.Count -gt 80) {throw 'Invalid Discovery snapshot'}
        if ($after.stats.protocol -and !$after.outcomes.Count) {throw 'Missing Discovery outcomes'}
        Write-Host "Client results for panel $($after.outcomes.Count), saved bindings $($after.catalog.Count)"
        if ($after.stats.local_errors -or !$after.stats.packets) {throw 'Packet path failed'}

        if ($env:GITHUB_ACTIONS -eq 'true') {
            $env:R2W_TEST_STATE = Join-Path $base 'app\state.json'
            try {
                cargo test --release --locked --offline --target x86_64-pc-windows-msvc -p r2w-engine --test catalog_windows -- --ignored --exact installed_service_exclusions --nocapture
                if ($LASTEXITCODE) {throw 'Ошибка проверки исключений с драйвером'}
            } finally {
                Remove-Item -LiteralPath Env:R2W_TEST_STATE
            }
        }
        & $svc --meta-on | Out-Null
        Start-Sleep 9
        $meta = Read-ServiceSnapshot
        if (!$meta.enabled -or !$meta.meta_enabled -or $meta.protection.Count -ne 7) {throw 'Meta activation failed'}
        $names = ($meta.protection | Measure-Object -Property seen -Sum).Sum
        $verified = ($meta.protection | Measure-Object -Property verified -Sum).Sum
        Write-Host "Meta Protector seeded $names names, $verified verified by TLS"
        if ($names -lt 7) {throw 'Missing Meta checks'}
        & $svc --meta-off | Out-Null
        $afterMeta = Read-ServiceSnapshot
        if (!$afterMeta.enabled -or $afterMeta.meta_enabled -or $afterMeta.protection.Count) {throw 'Meta deactivation failed'}
        & $svc --telegram-on | Out-Null
        for ($i=0; $i -lt 30 -and (Read-ServiceSnapshot).telegram_status -notlike 'SOCKS5*'; $i++) { Start-Sleep -Milliseconds 250 }
        $status = (Read-ServiceSnapshot).telegram_status
        if ($status -notlike 'SOCKS5*') { throw "Telegram listener: $status" }
        $tg = [Net.Sockets.TcpClient]::new('127.0.0.1',11443)
        try {
            $s = $tg.GetStream()
            $s.ReadTimeout = 3000
            $s.Write([byte[]](5,1,0),0,3)
            if ($s.ReadByte() -ne 5 -or $s.ReadByte() -ne 0) { throw 'Telegram SOCKS negotiation failed' }
            Write-Host 'Telegram local SOCKS5 handshake passed'
        } finally { $tg.Dispose() }
        $activity = (Read-ServiceSnapshot).telegram_activity
        if (!$activity.supports_monitor -or !$activity.runtime -or $activity.runtime.accepted_connections -ne 0 -or $activity.runtime.mtproto_success -ne 0) {
            throw 'Приветствие SOCKS5 не должно подтверждать сеанс MTProto'
        }
        & $svc --telegram-off | Out-Null
        & $svc --disable | Out-Null
        if ((Read-ServiceSnapshot).enabled) {throw 'still enabled'}
    }
    if (!$WithDriver) {& $svc --clear | Out-Null}
    $state = (Get-FileHash "$base\app\state.json").Hash
    Restart-Service R2WDesktop
    & $svc --health
    if ($LASTEXITCODE) {throw 'restart failed'}
    Invoke-Setup (Resolve-Path 'dist/R2W-Desktop-x64.exe')
    if ((Get-FileHash "$base\app\state.json").Hash -ne $state) {throw 'state changed'}
    if (!(Read-ServiceSnapshot).running) {throw 'update startup'}
    Write-Host 'Update preserved previous state'
    $original = $base
    $dest = "$env:SystemDrive\R2W Проверка $([Guid]::NewGuid().ToString('N').Substring(0,8))"
    if (Test-Path $dest) {throw 'Destination already exists'}
    Invoke-Setup $installer "/S /D=$dest"
    $base = (Get-ItemProperty $unkey).InstallLocation
    $svc = "$base\app\r2w-service.exe"
    if ($base -ne $dest -or (Test-Path "$original\app\r2w-service.exe")) {throw "Relocation failed $base"}
    if (!(Read-ServiceSnapshot).running -or (Get-FileHash "$base\app\state.json").Hash -ne $state) {throw 'State missing after move'}
    if (!(Test-Path "$env:PUBLIC\Desktop\R2W Desktop.lnk")) {throw 'Application shortcut missing'}
    Invoke-Setup $installer
    if ((Get-ItemProperty $unkey).InstallLocation -ne $dest -or !(Read-ServiceSnapshot).running) {throw 'Update ignored custom path'}
    Write-Host 'Moved service and catalog to custom folder and updated in place'

    $compiler = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
    & $compiler /V2 /INPUTCHARSET UTF8 /DR2W_ROLLBACK_TEST packaging/setup.nsi
    if ($LASTEXITCODE) {throw 'Could not compile rollback test'}
    # До перезагрузки Windows может удерживать драйвер в прежнем каталоге.
    # Проверяем причину отказа для существующего пути и сохраняем содержимое папки.
    if (Test-Path $original) {
        Get-ChildItem -Force -Recurse $original | Select-Object Name,Length
        $probe = Start-Process $helper -ArgumentList "check `"$original`" `"$dest`"" -Wait -PassThru
        Write-Host "Previous directory check $($probe.ExitCode)"
    }
    $failedPath = "$dest rollback"
    if (Test-Path $failedPath) {throw 'Rollback path occupied'}
    $failure = Start-Process (Resolve-Path 'build/failed-update.exe') -ArgumentList "/S /D=$failedPath" -PassThru
    if (!$failure.WaitForExit(90000) -or $failure.ExitCode -ne 81) {throw "Rollback test exit $($failure.ExitCode)"}
    & $svc --health
    if ($LASTEXITCODE -or (Get-FileHash "$base\app\state.json").Hash -ne $state) {throw 'Rollback failed'}
    if ((Get-ItemProperty $unkey).InstallLocation -ne $dest) {throw 'Rollback changed location'}
    Write-Host 'Rollback restored service and state'
    if (Test-Path "$failedPath\app\r2w-service.exe") {throw 'Rollback left a new service executable'}
    if ((Test-Path $failedPath) -and !(Get-ChildItem -Force $failedPath)) { [IO.Directory]::Delete($failedPath) }
    & $svc --stop | Out-Null
    (Get-Service R2WDesktop).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(10))
} finally {
    $removed = Start-Process "$base\Uninstall.exe" -ArgumentList '/S' -Wait -PassThru
    if ($removed.ExitCode) {throw "Uninstall failed $($removed.ExitCode)"}
}
Start-Sleep 3
if (Get-Service R2WDesktop -ErrorAction SilentlyContinue) {throw 'Leftover service'}
if (Test-Path $svc) {throw 'Leftover binaries'}
