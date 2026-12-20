# Отправляем нажатия только собственному тестовому окну. Обработка сети остаётся выключенной.
param([string]$Source='build/portable/R2W.exe', [switch]$MeasureMotion)
$ErrorActionPreference='Stop'
if (Get-Process R2W,R2W-Engine,r2w-desktop -ErrorAction SilentlyContinue) {throw 'Нужен отдельный экземпляр R2W'}
$dir=New-Item -ItemType Directory -Path "build/actions-$([guid]::NewGuid().ToString('N'))"
$exe=Join-Path $dir.FullName 'R2W.exe'
Copy-Item -LiteralPath $Source -Destination $exe
$data=New-Item -ItemType Directory -Path "$dir\R2W.data"
$state=Join-Path $data.FullName 'state.json'
$settings=Join-Path $data.FullName 'panel.json'
$target=@{host='demo.invalid';endpoint='192.0.2.1:443';network='test';interface=7;transport=6;shape=1;profile=1;backend=1;prefix=$false}
$binding=@{target=$target;recipe='Middle';evidence='Protocol';at=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();ms=32}
@{enabled=$false;catalog=@{rows=@($binding)};meta_enabled=$false;telegram=$false} |
    ConvertTo-Json -Depth 7 | Set-Content -LiteralPath $state -Encoding utf8NoBOM
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SlintActions {
    [DllImport("user32.dll")]public static extern bool PostMessageW(IntPtr w,uint msg,IntPtr wp,IntPtr lp);
    [DllImport("user32.dll")]public static extern bool PrintWindow(IntPtr w,IntPtr dc,uint flags);
    [DllImport("user32.dll")]public static extern uint GetDpiForWindow(IntPtr w);
    [DllImport("user32.dll")]public static extern bool GetClientRect(IntPtr w,[Out] int[] r);
}
'@ -ErrorAction SilentlyContinue
function Invoke-PanelClick([int]$X,[int]$Y) {
    $app.Refresh()
    if ($app.HasExited -or $app.MainWindowTitle -ne 'R2W Portable') {throw 'Тестовое окно закрыто'}
    $h=$app.MainWindowHandle
    $k=[SlintActions]::GetDpiForWindow($h)/96.0
    $rect=[int[]]::new(4)
    if (![SlintActions]::GetClientRect($h,$rect) -or [Math]::Abs($rect[2]/$k-1180) -gt 2 -or [Math]::Abs($rect[3]/$k-780) -gt 2) {
        throw 'Для этого теста требуется окно 1180×780 в логических пикселях'
    }
    $p=[int]($X*$k)+([int]($Y*$k) -shl 16)
    foreach ($m in 512,513,512,514) {
        if (![SlintActions]::PostMessageW($h,$m,[int]($m -eq 513),$p)) {throw 'Не удалось нажать кнопку'}
    }
    Start-Sleep -Milliseconds 380
}
function Save-PanelRegion([string]$Name,[int]$Left,[int]$Top,[int]$Width,[int]$Height) {
    $app.Refresh()
    $h=$app.MainWindowHandle
    $k=[SlintActions]::GetDpiForWindow($h)/96.0
    $frame=[System.Drawing.Bitmap]::new([int](1180*$k),[int](780*$k))
    try {
        $graphics=[System.Drawing.Graphics]::FromImage($frame)
        $dc=$graphics.GetHdc()
        try {
            if (![SlintActions]::PrintWindow($h,$dc,3)) {throw 'Не удалось прочитать окно R2W'}
        } finally {
            $graphics.ReleaseHdc($dc)
            $graphics.Dispose()
        }
        $frame.Save("$dir\$Name.png",[System.Drawing.Imaging.ImageFormat]::Png)
        $rect=[System.Drawing.Rectangle]::new([int]($Left*$k),[int]($Top*$k),[int]($Width*$k),[int]($Height*$k))
        $sample=$frame.Clone($rect,$frame.PixelFormat)
        $buffer=[IO.MemoryStream]::new()
        try {
            $sample.Save($buffer,[System.Drawing.Imaging.ImageFormat]::Png)
            return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($buffer.ToArray()))
        } finally {
            $buffer.Dispose()
            $sample.Dispose()
        }
    } finally { $frame.Dispose() }
}
function Start-PanelWindow {
    $options=@{}
    if ($MeasureMotion) {
        @{
            version='test';enabled=$true;running=$true;desired=$true;network='test'
            error='';probe='';cpu=0;memory=0;stats=@{};catalog=@();log=@()
            telegram=$false;telegram_status=''
        } | ConvertTo-Json |
            Set-Content -LiteralPath "$dir\wave.json" -Encoding utf8NoBOM
        $options.ArgumentList=@('--ui-test','frames','wave.json','wave')
    }
    $p=Start-Process $exe -WorkingDirectory $dir.FullName -WindowStyle Hidden -PassThru -RedirectStandardError "$dir\panel.err" @options
    for ($i=0;$i -lt 100;$i++) {
        $p.Refresh()
        if ($p.MainWindowTitle -eq 'R2W Portable') {break}
        if ($p.HasExited) {throw 'Панель не запустилась'}
        Start-Sleep -Milliseconds 100
    }
    Start-Sleep -Milliseconds 1200
    return $p
}
function Stop-PanelWindow {
    if (!$app.HasExited) {
        if ($MeasureMotion) {
            if (!$app.CloseMainWindow() -or !$app.WaitForExit(15000) -or $app.ExitCode) {throw 'Ошибка выхода из замера волны'}
            return
        }
        $stop=Start-Process $exe -WindowStyle Hidden -PassThru -ArgumentList --shutdown-ui
        if (!$stop.WaitForExit(15000) -or !$app.WaitForExit(15000) -or $app.ExitCode) {throw 'Ошибка выхода'}
    }
}
if ($MeasureMotion) {
    $app=Start-PanelWindow
    $cores=[Environment]::ProcessorCount
    $report=[ordered]@{
        sha256=(Get-FileHash $exe).Hash
        logical_processors=$cores
        width=1180
        height=780
        runs=@()
    }
    try {
        $active=$true
        foreach ($animated in $true,$false,$false,$true) {
            if ($animated -ne $active) {
                Invoke-PanelClick 1113 134
                $active=$animated
                if (Test-Path -LiteralPath $settings) {throw 'Пауза волны изменила настройки панели'}
            }
            Start-Sleep 2
            # Снимки меняют нагрузку. Сверяем только область волны до замера CPU.
            $a=Save-PanelRegion wave1 808 155 284 127
            Start-Sleep -Milliseconds 330
            $b=Save-PanelRegion wave2 808 155 284 127
            if (($a -ne $b) -ne $animated) {throw "Изменение кадра не соответствует режиму анимации $animated"}
            $app.Refresh()
            $before=$app.TotalProcessorTime
            $timer=[Diagnostics.Stopwatch]::StartNew()
            Start-Sleep 12
            $app.Refresh()
            $cpu=($app.TotalProcessorTime-$before).TotalSeconds
            $elapsed=$timer.Elapsed.TotalSeconds
            if ($app.HasExited -or $app.MainWindowTitle -ne 'R2W Portable') {throw 'Нет видимого окна'}
            $report.runs+=[ordered]@{
                motion=$animated
                changed=($a -ne $b)
                seconds=$elapsed
                cpu_s=$cpu
                cpu_percent=100*$cpu/($elapsed*$cores)
                working_set=$app.WorkingSet64
            }
            Write-Output $report.runs[-1]
        }
        $report | ConvertTo-Json -Depth 4 | Set-Content build/motion.json -Encoding utf8NoBOM
    } finally {Stop-PanelWindow}
    return
}
foreach ($first in $true,$false) {
    $app=Start-PanelWindow
    try {
        if ($first) {
            # Выбор с клавиатуры должен оставаться видимым при переходе через конец списка.
            Invoke-PanelClick 105 717
            $initial=Save-PanelRegion search 340 350 470 240
            $h=$app.MainWindowHandle
            [void][SlintActions]::PostMessageW($h,256,38,0x01480001)
            [void][SlintActions]::PostMessageW($h,257,38,0xc1480001)
            Start-Sleep -Milliseconds 400
            if ($initial -eq (Save-PanelRegion last 340 350 470 240)) {throw 'Последняя команда вне окна поиска'}
            [void][SlintActions]::PostMessageW($h,256,40,0x01500001)
            [void][SlintActions]::PostMessageW($h,257,40,0xc1500001)
            Start-Sleep -Milliseconds 400
            if ($initial -ne (Save-PanelRegion first 340 350 470 240)) {throw 'Список не вернулся к первой команде'}
            Invoke-PanelClick 837 183
            # Проверяем изменения в независимых областях под строками нажатия.
            Invoke-PanelClick 98 239
            Invoke-PanelClick 533 181
            $closed=Save-PanelRegion boxes 580 220 475 290
            Invoke-PanelClick 435 427
            $opened=Save-PanelRegion box 580 220 475 290
            if ($closed -eq $opened) {throw 'Не открылась коробка'}
            $left=Save-PanelRegion initial 280 450 227 155
            Invoke-PanelClick 387 361
            if ($left -eq (Save-PanelRegion plan 280 450 227 155)) {throw 'Нет описания плана'}
            $right=Save-PanelRegion table 580 335 475 104
            Invoke-PanelClick 665 292
            if ($right -eq (Save-PanelRegion target 580 335 475 104)) {throw 'Не раскрылась цель'}
            Invoke-PanelClick 377 141
            if ($closed -ne (Save-PanelRegion back 580 220 475 290)) {throw 'Не восстановилась вкладка коробок'}
        }
        Invoke-PanelClick 1128 39
        if (!(Get-Content $settings -Raw | ConvertFrom-Json).light) {throw 'Светлая тема'}
        Invoke-PanelClick 98 321
        Invoke-PanelClick 1100 142
        $c=Get-Content $state -Raw | ConvertFrom-Json
        if ($c.telegram -ne $first -or $c.enabled) {throw "Telegram · $($c.telegram)"}
        Invoke-PanelClick 98 419
        Invoke-PanelClick 1100 142
        $c=Get-Content $state -Raw | ConvertFrom-Json
        if ($c.meta_enabled -ne $first -or $c.enabled) {throw "Meta · $($c.meta_enabled)"}
        if ($c.catalog.rows.Count -ne 1 -or $c.catalog.rows[0].target.host -ne 'demo.invalid') {throw 'Изменился каталог'}
        Invoke-PanelClick 98 650
        Invoke-PanelClick 1080 185
        if ((Get-Content $settings -Raw | ConvertFrom-Json).light) {throw 'Тёмная тема'}
        if (Get-Process R2W-Engine -ErrorAction SilentlyContinue) {throw 'Неожиданный запуск движка'}
    } finally {Stop-PanelWindow}
}
Write-Output "Проверены прокрутка поиска, коробка, план, цель, настройки, каталог, Telegram и Meta в двух запусках · $dir"
