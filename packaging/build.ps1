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
& $tool.FullName verify /v /kp /ds 1 build/WinDivert64.sys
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
$hash = (Get-FileHash dist/R2O-Desktop-x64.exe).Hash.ToLowerInvariant()
$version = (Get-Content desktop/tauri.conf.json -Raw | ConvertFrom-Json).version
$manifest = [ordered]@{product='io.github.t0fox.r2w'; target='x86_64-pc-windows-msvc'; version=$version; sha256=$hash}
[IO.File]::WriteAllText((Join-Path $PWD 'dist/r2w.json'), ($manifest | ConvertTo-Json -Compress))
