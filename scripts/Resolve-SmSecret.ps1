<#
.SYNOPSIS
  Invoke an approved Bridge action or resolve one secret for legacy HQ scripts.

.DESCRIPTION
  -Action returns a limited result and never invokes the legacy resolver.
  -Project and -Key invoke resolve-sm-secret.mjs and return the plaintext
  value to the pipeline only. Never Write-Host / log the value.
#>
[CmdletBinding(DefaultParameterSetName='Legacy')]
param(
  [Parameter(Mandatory = $true, ParameterSetName = 'Action')]
  [ValidateSet('service_status')]
  [string]$Action,

  [Parameter(Mandatory = $true, ParameterSetName = 'Legacy')]
  [ValidatePattern('^[a-z][a-z0-9_-]{1,31}$')]
  [string]$Project,

  [Parameter(Mandatory = $true, ParameterSetName = 'Legacy')]
  [ValidatePattern('^[a-zA-Z][a-zA-Z0-9_.-]{0,127}$')]
  [string]$Key,

  [Parameter(ParameterSetName = 'Legacy')]
  [ValidateRange(1000,600000)]
  [int]$TimeoutMs = 90000,

  [Parameter(ParameterSetName = 'Legacy')]
  [string]$BridgeRoot = $env:BITWARDEN_AGENT_BRIDGE_ROOT
)

$ErrorActionPreference = 'Stop'
if ($PSCmdlet.ParameterSetName -eq 'Action') {
  return (& (Join-Path $PSScriptRoot 'Invoke-BridgeAction.ps1') -Action $Action)
}
$deadline = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() + $TimeoutMs

function Resolve-BridgeRoot {
  param([string]$Hint)
  if (-not [string]::IsNullOrWhiteSpace($Hint) -and (Test-Path -LiteralPath (Join-Path $Hint 'scripts\resolve-sm-secret.mjs'))) {
    return $Hint
  }
  $here = $PSScriptRoot
  if (Test-Path -LiteralPath (Join-Path $here 'resolve-sm-secret.mjs')) {
    return (Split-Path -Parent $here)
  }
  $candidates = @(
    'F:\Github Repos\bitwarden-agent-credential-bridge',
    (Join-Path $env:USERPROFILE 'Github Repos\bitwarden-agent-credential-bridge')
  )
  foreach ($c in $candidates) {
    if (Test-Path -LiteralPath (Join-Path $c 'scripts\resolve-sm-secret.mjs')) { return $c }
  }
  throw 'bridge_root_absent'
}

$BridgeRoot = Resolve-BridgeRoot -Hint $BridgeRoot
$resolver = Join-Path $BridgeRoot 'scripts\resolve-sm-secret.mjs'
$node = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $node) { throw 'node_absent' }

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $node.Source
$psi.Arguments = "`"$resolver`" --i-approve-secrets-manager-machine-resolve --project $Project --key $Key --deadline-ms $($deadline - 100)"
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$proc = [Diagnostics.Process]::Start($psi)
try {
  $readOut = $proc.StandardOutput.ReadToEndAsync()
  $readErr = $proc.StandardError.ReadToEndAsync()
  $remaining = [Math]::Max(1, [int]($deadline - [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()))
  if (-not $proc.WaitForExit($remaining)) {
    $proc.Kill()
    throw 'operation_timeout'
  }
  $stdout = $readOut.GetAwaiter().GetResult()
  $stderr = $readErr.GetAwaiter().GetResult().Trim()
  if ($proc.ExitCode -ne 0) {
    if ($stderr -cmatch '^[a-z][a-z0-9_]{0,63}$') { throw $stderr }
    throw 'resolve_failed'
  }
  if ([string]::IsNullOrEmpty($stdout)) { throw 'value_empty' }
  return $stdout
} finally {
  $proc.Dispose()
}
