# Первый проход холодный только с пустым каталогом. Системные кеши сохраняются.
$ErrorActionPreference = 'Stop'
$homeDir = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\R2WDesktop').InstallLocation
if (!$homeDir) { $homeDir = "$env:ProgramFiles\R2W Desktop" }
$svc = "$homeDir\app\r2w-service.exe"
$save = Join-Path (Split-Path $PSScriptRoot) 'build'
New-Item $save -ItemType Directory -Force | Out-Null
$initial = & $svc --status | ConvertFrom-Json
if (!$initial.enabled) { throw 'Enable R2W before measuring' }
$hostsToTest = 'youtube.com','discord.com','x.com','rutracker.org','rutor.info','nnmclub.to'
$start = (Get-Process r2w-service).CPU
$timer = [Diagnostics.Stopwatch]::StartNew()
$rows = foreach ($pass in 'first','repeat','repeat2') {
    foreach ($domain in $hostsToTest) {
        $profile = & curl.exe -q -sS -o NUL --connect-timeout 5 --max-time 10 --write-out '%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}' "https://$domain/"
        $exit = $LASTEXITCODE
        $data = "$profile".Split(' ')
        [ordered]@{pass=$pass;domain=$domain;curl=$exit;http=$data[0];dns=$data[1];tcp=$data[2];tls=$data[3];ttfb=$data[4];total=$data[5]}
    }
}
$process = Get-Process r2w-service
$cpu = 100 * ($process.CPU - $start) / ($timer.Elapsed.TotalSeconds * [Environment]::ProcessorCount)
$final = & $svc --status | ConvertFrom-Json
[ordered]@{initialCount=$initial.catalog.Count; finalCount=$final.catalog.Count; seconds=$rows; serviceCPU=$cpu; serviceWorkingSet=$process.WorkingSet64; stats=$final.stats} | ConvertTo-Json -Depth 6 | Tee-Object -FilePath "$save\network.json"
