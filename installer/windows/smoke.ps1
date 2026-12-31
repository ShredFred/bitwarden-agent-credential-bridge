param([string]$Previous, [string]$Package, [string]$Version)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'disposable_ci_runner_required'
}
$App = Join-Path $env:RUNNER_TEMP 'Bridge native smoke'
if (Test-Path -LiteralPath $App) { throw 'installation_conflict' }
$Scratch = Join-Path $env:RUNNER_TEMP 'Bridge clean cwd'
New-Item -ItemType Directory -Path $Scratch | Out-Null
Set-Location -LiteralPath $Scratch
$env:Path = "$App;$env:Path"
function Invoke-Installer([string]$File, [string]$Extra) {
    $Process = Start-Process -FilePath $File -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- $Extra" -WindowStyle Hidden -PassThru
    if (-not $Process.WaitForExit(120000) -or $Process.ExitCode -ne 0) { throw 'installer_failed' }
}
function Test-Installation([string]$File, [string]$Expected) {
    Invoke-Installer $File "/DIR=""$App"""
    if ((Get-Content -Raw -LiteralPath (Join-Path $App 'package.json') | ConvertFrom-Json).version -ne $Expected) {
        throw 'wrong_package_version'
    }
    node (Join-Path $App 'scripts\installed-sdk.mjs') --install --offline
    if ($LASTEXITCODE -ne 0) { throw 'sdk_failed' }
    $Result = bw-sm presets | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $Result.ok -or $Result.agent_secret_visible -ne $false) { throw 'presets_failed' }
    $Result = node (Join-Path $App 'scripts\run-sm-wizard.mjs') --self-test | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $Result.setup_complete -or -not $Result.cleanup_complete) { throw 'self_test_failed' }
}
Test-Installation $Previous '0.0.0'
node (Join-Path $App 'scripts\installed-sdk.mjs') --remove
if ($LASTEXITCODE -ne 0) { throw 'sdk_cleanup_failed' }
Test-Installation $Package $Version
Invoke-Installer (Join-Path $App 'unins000.exe') ''
for ($Attempt = 0; $Attempt -lt 30 -and (Test-Path -LiteralPath $App); $Attempt++) { Start-Sleep -Seconds 1 }
if (Test-Path -LiteralPath $App) { throw 'uninstall_incomplete' }
