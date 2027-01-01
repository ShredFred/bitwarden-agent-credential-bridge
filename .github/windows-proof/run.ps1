# Windows PowerShell 5.1 only. One demand-start fixture on a disposable VM.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($args.Count -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    -not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'hosted_windows_runner_required'
}
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
& "$root\scripts\build-windows-actions.ps1"
$name = 'BridgeProof' + [Guid]::NewGuid().ToString('N')
$sc = "$env:SystemRoot\System32\sc.exe"
# The SCM derives the virtual account SID from the fresh service name.
$match = (& $sc showsid $name | Out-String) -match 'S-1-5-80-(?:\d+-){4}\d+'
if (-not $match) { throw 'service_identity_unavailable' }
$peer = [Security.Principal.SecurityIdentifier]::new($Matches[0])
$owner = $identity.User
$dir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $name
if ($dir -notmatch '^[A-Za-z]:\\ProgramData\\BridgeProof[a-f0-9]{32}$' -or (Test-Path -LiteralPath $dir)) {
    throw 'unsafe_stage'
}
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($peer, 'ReadAndExecute', 'Allow'))
$created = $false
$started = $false
$process = [Diagnostics.Process]::new()
$exe = Join-Path $dir 'client.exe'
$files = @("$dir\sample.dat", "$dir\policy.dat")
[void][IO.Directory]::CreateDirectory($dir, $acl)
try {
    $compiler = "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    & $compiler /nologo /warnaserror+ /platform:x64 /main:ProofClient /r:System.ServiceProcess.dll /r:System.Web.Extensions.dll "/out:$exe" "$root\native\WindowsActionPipe.cs" "$PSScriptRoot\ProofClient.cs"
    if ($LASTEXITCODE) { throw 'fixture_compile_failed' }
    $access = Get-Acl -LiteralPath $exe
    $access.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($peer, 'ReadAndExecute', 'Allow'))
    Set-Acl -LiteralPath $exe -AclObject $access
    foreach ($file in $files) { [IO.File]::WriteAllText($file, 'synthetic') }

    $process.StartInfo.FileName = (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
    $process.StartInfo.Arguments = '"'+ $root + '\scripts\windows-actions.mjs" ' + $peer.Value
    $process.StartInfo.UseShellExecute = $false
    $process.StartInfo.CreateNoWindow = $true
    $process.StartInfo.RedirectStandardError = $true
    $process.StartInfo.EnvironmentVariables.Clear()
    $process.StartInfo.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $started = $process.Start()
    if (-not $started) { throw 'owner_start_failed' }
    $line = $process.StandardError.ReadLineAsync()
    if (-not $line.Wait(10000) -or -not $line.Result) { throw 'owner_timeout' }
    $server = [uint32](($line.Result | ConvertFrom-Json).pipe_pid)
    if (-not $server) { throw 'owner_unavailable' }

    $binary = "$exe $name $peer $owner $server $($process.Id)"
    Write-Output "owner_ready"
    & $sc create $name binPath= $binary start= demand obj= "NT SERVICE\$name" | Out-Null
    if ($LASTEXITCODE) { throw 'fixture_create_failed' }
    $created = $true
    & $sc sidtype $name unrestricted | Out-Null
    if ($LASTEXITCODE) { throw 'service_sid_failed' }
    Write-Output "starting_client"
    & $sc start $name | Out-Null
    if ($LASTEXITCODE) { throw "fixture_start_failed_$LASTEXITCODE" }
    $service = Get-Service -Name $name
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(35))
    $service.Dispose()
    $result = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($result.ExitCode -ne 0) { throw "proof_failed_stage_$($result.ExitCode)" }
    if (-not $process.WaitForExit(5000) -or $process.ExitCode -ne 0) { throw 'owner_exit_failed' }
    foreach ($file in $files) {
        if ([IO.File]::ReadAllText($file) -cne 'synthetic') { throw 'fixture_changed' }
    }
} finally {
    if ($started -and -not $process.HasExited) { $process.Kill() }
    $process.Dispose()
    if ($created) {
        $service = Get-Service -Name $name
        if ($service.Status -ne 'Stopped') { $service.Stop(); $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10)) }
        $service.Dispose()
        & $sc delete $name | Out-Null
        if ($LASTEXITCODE) { throw 'fixture_delete_failed' }
        if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'service_retained' }
    }
    foreach ($file in ($files + $exe)) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($dir, $false)
    if (Test-Path -LiteralPath $dir) { throw 'stage_retained' }
}
Write-Output '{"distinct_principal":true,"fixture_read_denied":true,"fixture_write_denied":true,"process_access_denied":true,"projected_action":true,"cleanup_complete":true,"authorization_ready":false}'
