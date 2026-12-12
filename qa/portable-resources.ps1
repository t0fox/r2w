# Сравнение двух автономных панелей на одном рабочем столе без запуска драйвера.
param(
    [Parameter(Mandatory)][string]$Previous,
    [Parameter(Mandatory)][string]$Current,
    [int]$Seconds = 15,
    [string]$Report = 'build/portable-resources.json'
)
$ErrorActionPreference = 'Stop'
if ($Seconds -lt 5) { throw 'Минимальный интервал замера составляет 5 секунд' }
if (Get-Process -Name 'R2W','R2W-Engine','r2w-desktop' -ErrorAction SilentlyContinue) {
    throw 'Для замера нужен отдельный сеанс без запущенного R2W'
}
$base = Join-Path (Split-Path $PSScriptRoot) ("build\panels-" + [Guid]::NewGuid().ToString('N'))
$versions = @{previous=(Resolve-Path $Previous).Path;current=(Resolve-Path $Current).Path}
$cores = [Environment]::ProcessorCount
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class R2WMeasure {
    [DllImport("user32.dll")]public static extern IntPtr FindWindowW(IntPtr cls,[MarshalAs(UnmanagedType.LPWStr)]string title);
    [DllImport("user32.dll")]public static extern uint GetWindowThreadProcessId(IntPtr h,out uint id);
    [DllImport("user32.dll")]public static extern bool GetClientRect(IntPtr h,[Out] int[] r);
    [DllImport("user32.dll")]public static extern bool GetWindowRect(IntPtr h,[Out] int[] r);
    [DllImport("user32.dll")]public static extern bool SetWindowPos(IntPtr h,IntPtr after,int x,int y,int cx,int cy,int flags);
    [DllImport("user32.dll")]public static extern bool PostMessageW(IntPtr h,uint msg,IntPtr wp,IntPtr lp);
    [DllImport("user32.dll")]public static extern bool IsWindowVisible(IntPtr h);
}
"@ -ErrorAction SilentlyContinue
function Get-PanelHandle([int]$Owner) {
    $win=[R2WMeasure]::FindWindowW(0,'R2W Portable')
    [uint32]$id=0
    [void][R2WMeasure]::GetWindowThreadProcessId($win,[ref]$id)
    if ($id -eq $Owner -and [R2WMeasure]::IsWindowVisible($win)) {return $win}
    return [IntPtr]::Zero
}
function Read-PanelProcesses([int]$Owner) {
    $rows = Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" -Property ProcessId,ParentProcessId
    $ids = [Collections.Generic.HashSet[int]]::new()
    [void]$ids.Add($Owner)
    do {
        $size = $ids.Count
        foreach ($row in $rows) {
            if ($ids.Contains($row.ParentProcessId)) { [void]$ids.Add($row.ProcessId) }
        }
    } while ($ids.Count -gt $size)
    $items = @(Get-Process -Id ([int[]]$ids) -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{key="$($_.Id)-$($_.StartTime.Ticks)";web=$_.Id -ne $Owner;
            ws=$_.WorkingSet64;private=$_.PrivateMemorySize64;cpu=$_.TotalProcessorTime.TotalSeconds}
    })
    $web = @($items | Where-Object web)
    [pscustomobject]@{
        items=$items;web_count=$web.Count
        working_set=($items | Measure-Object ws -Sum).Sum
        private_bytes=($items | Measure-Object private -Sum).Sum
        web_working_set=($web | Measure-Object ws -Sum).Sum
    }
}
function Measure-Panel([string]$Version, [int]$Index) {
    $dir = New-Item (Join-Path $base $Index) -ItemType Directory -Force
    $exe = Join-Path $dir.FullName 'R2W.exe'
    Copy-Item $versions[$Version] $exe
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $app = Start-Process -FilePath $exe -PassThru -WindowStyle Hidden
    try {
        do {
            Start-Sleep -Milliseconds 50
            $app.Refresh()
            if ($app.HasExited -or $timer.Elapsed.TotalSeconds -gt 20) { throw 'Окно portable не открылось' }
        } while ((Get-PanelHandle $app.Id) -eq 0)
        $start = $timer.ElapsedMilliseconds
        $win=Get-PanelHandle $app.Id
        $frame=[int[]]::new(4)
        $client=[int[]]::new(4)
        [void][R2WMeasure]::GetWindowRect($win,$frame)
        [void][R2WMeasure]::GetClientRect($win,$client)
        $width=1080+$frame[2]-$frame[0]-$client[2]
        $height=720+$frame[3]-$frame[1]-$client[3]
        if (![R2WMeasure]::SetWindowPos($win,0,0,0,$width,$height,22)) {throw 'Ошибка размера окна'}
        Start-Sleep -Seconds 6
        [void][R2WMeasure]::GetClientRect($win,$client)
        if ($client[2] -ne 1080 -or $client[3] -ne 720) {throw "Размер окна $client"}
        $first = Read-PanelProcesses $app.Id
        if (($Version -eq "previous") -ne [bool]$first.web_count -or (Get-PanelHandle $app.Id) -eq 0) { throw 'Неожиданное дерево процессов или окно' }
        $timer.Restart()
        Start-Sleep -Seconds $Seconds
        $last = Read-PanelProcesses $app.Id
        $elapsed = $timer.Elapsed.TotalSeconds
        $cpu = 0.0
        $common = 0
        foreach ($proc in $last.items) {
            $before = $first.items | Where-Object key -EQ $proc.key
            if ($before) { $cpu += $proc.cpu - $before.cpu; $common++ }
        }
        $app.Refresh()
        if (($Version -eq "previous") -ne [bool]$last.web_count -or (Get-PanelHandle $app.Id) -eq 0) {
            throw "Панель закрыта во время замера. Интервал исключён. $Version, $($last.web_count), $($app.MainWindowTitle)"
        }
        if (![R2WMeasure]::PostMessageW($win,16,0,0)) {throw 'Не удалось закрыть окно в трей'}
        Start-Sleep -Seconds 5
        $app.Refresh()
        # У служебного окна трея тоже может быть дескриптор.
        if ($app.HasExited -or (Get-PanelHandle $app.Id) -ne 0) {
            throw 'Переход в трей не выполнен'
        }
        $tray = Read-PanelProcesses $app.Id
        $afterFive = $tray.web_count
        $delay = 5
        while ($tray.web_count -and $delay -lt 20) {
            Start-Sleep 1
            $delay++
            $tray = Read-PanelProcesses $app.Id
        }
        $trayStart = (Get-Process -Id $app.Id).TotalProcessorTime.TotalSeconds
        $timer.Restart()
        Start-Sleep 5
        $trayCpu = 100*((Get-Process -Id $app.Id).TotalProcessorTime.TotalSeconds - $trayStart)/($cores*$timer.Elapsed.TotalSeconds)
        $timer.Restart()
        $reopen = Start-Process -FilePath $exe -PassThru -WindowStyle Hidden
        if (!$reopen.WaitForExit(15000)) {throw 'Второй экземпляр не завершился'}
        do {
            Start-Sleep -Milliseconds 100
            if ($timer.Elapsed.TotalSeconds -gt 15) {throw 'Не удалось вернуть окно из трея'}
        } while ((Get-PanelHandle $app.Id) -eq 0)
        [ordered]@{
            width=$client[2];height=$client[3];reopen_ms=$timer.ElapsedMilliseconds;tray_cpu_percent=$trayCpu
            version=$Version;bytes=(Get-Item $exe).Length;sha256=(Get-FileHash $exe).Hash
            window_ms=$start;seconds=$elapsed;cpu_s=$cpu;cpu_percent=100*$cpu/($elapsed*$cores)
            same_processes=($common -eq $last.items.Count -and $common -eq $first.items.Count)
            working_set=$last.working_set;web_working_set=$last.web_working_set
            private_bytes=$last.private_bytes;web_processes=$last.web_count
            tray_working_set=$tray.working_set;tray_web_processes=$tray.web_count
            tray_after_five=$afterFive;tray_wait_seconds=$delay
        }
    } finally {
        if (!$app.HasExited) {
            $stop = Start-Process -FilePath $exe -ArgumentList '--shutdown-ui' -PassThru -WindowStyle Hidden
            if (!$stop.WaitForExit(15000) -or !$app.WaitForExit(15000)) { throw 'Завершение portable заняло больше 15 секунд' }
        }
        $app.Dispose()
    }
}
$runs = @()
foreach ($key in 'previous','current','current','previous') {
    $runs += Measure-Panel $key $runs.Count
    Write-Host $key $runs[-1].web_processes $runs[-1].tray_web_processes
    [ordered]@{os=[Environment]::OSVersion.Version.ToString();logical_processors=$cores;runs=$runs} |
        ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 $Report
    Start-Sleep 2
}
