# Only for the disposable hosted Windows test machine, after installation.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This check requires an ephemeral GitHub-hosted Windows runner'
}
$base = "$env:ProgramFiles\R2W Desktop\app"
$svc = "$base\r2w-service.exe"
$name = 'r2w' + [Guid]::NewGuid().ToString('N').Substring(0,10)
$pw = ConvertTo-SecureString (('Aa1!')+[Guid]::NewGuid().ToString('N')) -AsPlainText -Force
$account = New-LocalUser -Name $name -Password $pw -AccountExpires (Get-Date).AddHours(1)
try {
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if ($account.SID -notin (Get-LocalGroupMember $users).SID) {
        Add-LocalGroupMember -Group $users -Member $account
    }
    $identity = [pscredential]::new("$env:COMPUTERNAME\$name",$pw)
    $out = Join-Path $env:RUNNER_TEMP "$name.out"
    $err = Join-Path $env:RUNNER_TEMP "$name.err"
    function Invoke-OrdinaryUser([string]$File, [string]$Arg) {
        $p = Start-Process -FilePath $File -ArgumentList $Arg -WorkingDirectory $base -Credential $identity -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
        if (!$p.WaitForExit(20000)) {throw "Timeout $Arg"}
        $p.WaitForExit()
        if ($p.ExitCode -ne 0) {throw "$Arg failed ($($p.ExitCode)) $(Get-Content $err -Raw)"}
        return Get-Content $out -Raw
    }
    $groups = Invoke-OrdinaryUser "$env:SystemRoot\System32\whoami.exe" '/groups'
    if ($groups -notmatch 'S-1-5-4\b' -or $groups -match 'S-1-5-32-544\b') {throw 'Expected an interactive non-administrator'}
    Write-Host 'Confirmed standard interactive account without Administrators membership'
    foreach ($arg in '--status','--enable','--disable') {
        $s = (Invoke-OrdinaryUser $svc $arg) | ConvertFrom-Json
        if (!$s.running -or $s.enabled -ne ($arg -eq '--enable')) {throw "Service state after $arg"}
        Write-Host "Standard user $arg passed"
    }
} finally {
    Remove-LocalUser -SID $account.SID
    $pw.Dispose()
}
