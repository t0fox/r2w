# Проверяем автономный запуск с единственным EXE и реальное уничтожение окна.
param([string]$Source='build/portable/R2W.exe', [switch]$BlockInternet)
$ErrorActionPreference='Stop'
if (Get-Process R2W,R2W-Engine,r2w-desktop -ErrorAction SilentlyContinue) {throw 'Нужен отдельный экземпляр R2W'}
$dir = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ("R2W Автономно " + [guid]::NewGuid().ToString("N")))
$file = Join-Path $dir.FullName 'R2W.exe'
Copy-Item -LiteralPath $Source -Destination $file
$rule=$null
$app=$null
function Start-NativePanel([string]$Option) {
    $params=@{FilePath=$file;WorkingDirectory=$dir.FullName;PassThru=$true;WindowStyle='Hidden'}
    if ($Option) {$params.ArgumentList=$Option}
    Start-Process @params
}
function Wait-PanelState([bool]$Visible) {
    for ($i=0;$i -lt 100;$i++) {
        $app.Refresh()
        if ($app.HasExited) {throw "Преждевременный выход $($app.ExitCode)"}
        if (($app.MainWindowTitle -eq 'R2W Portable') -eq $Visible) {return}
        Start-Sleep -Milliseconds 100
    }
    throw "Не получено ожидаемое состояние окна $Visible"
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class NativePanelQA {
    [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr hwnd,int cmd);
}
'@ -ErrorAction SilentlyContinue
try {
    if ($BlockInternet) {
        # Только для одноразовой ВМ CI. Правило относится исключительно к тестовой копии.
        $rule=New-NetFirewallRule -DisplayName $dir.Name -Direction Outbound -Program $file -Action Block -Profile Any -Enabled True
        if (!(Get-NetFirewallProfile | Where-Object Enabled -eq True)) {throw 'На ВМ выключен брандмауэр'}
    }
    $test=Start-NativePanel '--self-test'
    if (!$test.WaitForExit(15000) -or $test.ExitCode) {throw 'Не прошла самопроверка'}
    $app=Start-NativePanel
    Wait-PanelState $true
    Start-Sleep 2
    $modules=@($app.Modules | ForEach-Object ModuleName)
    if ($modules -match 'webview|msedge|chrome_elf|libcef|VCRUNTIME140|MSVCP140') {throw 'Посторонний runtime'}
    if (Get-CimInstance Win32_Process -Filter "ParentProcessId=$($app.Id)" | Where-Object Name -ne 'conhost.exe') {throw 'Обнаружен дочерний процесс'}
    if (Get-NetTCPConnection -OwningProcess $app.Id -ErrorAction SilentlyContinue) {throw 'Панель открыла соединение'}
    if (Get-NetUDPEndpoint -OwningProcess $app.Id -ErrorAction SilentlyContinue) {throw 'Панель открыла UDP'}
    foreach ($method in @('свернуть','закрыть','свернуть')) {
        if ($method -eq 'свернуть') {
            [void][NativePanelQA]::ShowWindowAsync($app.MainWindowHandle,6)
        } elseif (!$app.CloseMainWindow()) {throw 'Не удалось закрыть окно'}
        Wait-PanelState $false
        $another=Start-NativePanel
        if (!$another.WaitForExit(10000) -or $another.ExitCode) {throw 'Второй экземпляр'}
        Wait-PanelState $true
        Start-Sleep -Milliseconds 400
    }
    if ((Get-ChildItem -LiteralPath $dir.FullName -Force | Measure-Object).Count -ne 1) {throw 'Для первого запуска потребовались другие файлы'}
    [ordered]@{
        platform=(Get-CimInstance Win32_OperatingSystem).Caption
        sha256=(Get-FileHash $file).Hash
        blocked=[bool]$rule
        window=$app.MainWindowTitle
        cycles=3
        modules=$modules
    } | ConvertTo-Json -Depth 3 | Set-Content build/native-start.json -Encoding utf8
} finally {
    try {
        if ($app -and !$app.HasExited) {
            $stop=Start-NativePanel '--shutdown-ui'
            if (!$stop.WaitForExit(15000) -or !$app.WaitForExit(15000) -or $app.ExitCode) {throw 'Ошибка выхода'}
        }
    } finally {
        if ($rule) {Remove-NetFirewallRule -Name $rule.Name}
        if (!$app -or $app.HasExited) {
            Remove-Item -LiteralPath $file
            if (!(Get-ChildItem -LiteralPath $dir.FullName -Force)) {Remove-Item -LiteralPath $dir.FullName}
        }
    }
}
