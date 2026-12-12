$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
New-Item -ItemType Directory -Force build,dist | Out-Null
$zip = 'build/WinDivert.zip'
Invoke-WebRequest 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip' -OutFile $zip
if ((Get-FileHash $zip).Hash -ne '63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15') { throw 'WinDivert hash' }
Expand-Archive -Path $zip -DestinationPath build -Force
$wd = 'build/WinDivert-2.2.2-A'
Copy-Item "$wd/x64/WinDivert.dll","$wd/x64/WinDivert64.sys" build
Copy-Item "$wd/LICENSE" build/WinDivert-LICENSE.txt
$tool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" | Sort-Object FullName | Select-Object -Last 1
if (!$tool) { throw 'Install Windows SDK signing tools' }
# 2.2.2-A is dual-signed. Index 1 is the Microsoft WHCP kernel signature.
# /kp does not support selecting a secondary signature. Pin the verified SYS,
# check WHCP Authenticode, then exercise the OS kernel policy in smoke.ps1.
if ((Get-FileHash build/WinDivert64.sys).Hash -ne '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2') {throw 'WinDivert64.sys hash'}
& $tool.FullName verify /v /pa /ds 1 build/WinDivert64.sys
if ($LASTEXITCODE) { throw 'Invalid kernel signature' }
Invoke-WebRequest 'https://go.microsoft.com/fwlink/p/?LinkId=2124703' -OutFile build/MicrosoftEdgeWebview2Setup.exe
$auth = Get-AuthenticodeSignature build/MicrosoftEdgeWebview2Setup.exe
if ($auth.Status -ne 'Valid' -or $auth.SignerCertificate.Subject -notlike '*Microsoft Corporation*') { throw 'WebView2 signature' }
cargo build --workspace --locked --release --target x86_64-pc-windows-msvc
if ($LASTEXITCODE) { throw 'cargo build failed' }
$compiler = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
if (!(Test-Path $compiler)) {
    choco install nsis -y --no-progress
    if ($LASTEXITCODE) { throw 'Install NSIS 3' }
}
& $compiler /V3 packaging/setup.nsi
if ($LASTEXITCODE) { throw 'NSIS failed' }
$hash = (Get-FileHash dist/R2W-Desktop-x64.exe).Hash.ToLowerInvariant()
$version = (Get-Content desktop/tauri.conf.json -Raw | ConvertFrom-Json).version
$manifest = [ordered]@{product='io.github.t0fox.r2w'; target='x86_64-pc-windows-msvc'; version=$version; sha256=$hash}
[IO.File]::WriteAllText((Join-Path $PWD 'dist/r2w.json'), ($manifest | ConvertTo-Json -Compress))

if ($env:GITHUB_ACTIONS -eq 'true') {
    $metadata = [ordered]@{
        sha=$env:GITHUB_SHA
        run_id=[long]$env:GITHUB_RUN_ID
        run_number=[int]$env:GITHUB_RUN_NUMBER
        attempt=[int]$env:GITHUB_RUN_ATTEMPT
        repo=$env:GITHUB_REPOSITORY
        feed=$env:R2W_FEED
        version=$version
        sha256=$hash
    }
    [IO.File]::WriteAllText((Join-Path $PWD 'dist/build-info.json'), ($metadata | ConvertTo-Json -Compress))
}

# Link the verified worker and its dependencies as read-only data, after the
# installer has consumed the normal service-based binary.
$release = 'target/x86_64-pc-windows-msvc/release'
Copy-Item "$release/r2w-service.exe" build/r2w-engine.exe -Force
cargo build --locked --release --target x86_64-pc-windows-msvc -p r2w-desktop --bin r2w-desktop --features portable
if ($LASTEXITCODE) {throw 'Portable build failed'}
New-Item -ItemType Directory -Force build/portable | Out-Null
Copy-Item "$release/r2w-desktop.exe" build/portable/R2W.exe -Force
# Keep subsequent NSIS rollback tests on the installed edition.
cargo build --locked --release --target x86_64-pc-windows-msvc -p r2w-desktop --bin r2w-desktop
if ($LASTEXITCODE) {throw 'Could not restore the installed desktop binary'}
Get-FileHash build/portable/R2W.exe
