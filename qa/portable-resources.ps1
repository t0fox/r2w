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
        } while ($app.MainWindowTitle -ne 'R2W Portable')
        $start = $timer.ElapsedMilliseconds
        Start-Sleep -Seconds 6
        $first = Read-PanelProcesses $app.Id
        if (!$first.web_count) { throw 'Нет процессов WebView2' }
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
        if (!$app.CloseMainWindow()) {throw 'Не удалось закрыть окно в трей'}
        Start-Sleep -Seconds 5
        $app.Refresh()
        if ($app.HasExited -or $app.MainWindowHandle -ne 0) {throw 'Переход в трей не выполнен'}
        $tray = Read-PanelProcesses $app.Id
        [ordered]@{
            version=$Version;bytes=(Get-Item $exe).Length;sha256=(Get-FileHash $exe).Hash
            window_ms=$start;seconds=$elapsed;cpu_s=$cpu;cpu_percent=100*$cpu/($elapsed*$cores)
            same_processes=($common -eq $last.items.Count -and $common -eq $first.items.Count)
            working_set=$last.working_set;web_working_set=$last.web_working_set
            private_bytes=$last.private_bytes;web_processes=$last.web_count
            tray_working_set=$tray.working_set;tray_web_processes=$tray.web_count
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
    [ordered]@{os=[Environment]::OSVersion.Version.ToString();logical_processors=$cores;runs=$runs} |
        ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 $Report
    Start-Sleep 2
}
