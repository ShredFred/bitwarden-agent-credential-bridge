<#
.SYNOPSIS
  Run a reviewed simulation by action name. Never returns a credential.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('service_status')]
  [string]$Action
)
$ErrorActionPreference = 'Stop'
if ($Action -cne 'service_status') { throw 'action_denied' }
$entry = Join-Path (Split-Path -Parent $PSScriptRoot) 'bin\bridge-actions.mjs'
$node = Get-Command node -CommandType Application -ErrorAction Stop | Select-Object -First 1
try {
  $line = & $node.Source $entry call service_status 2>$null
  if ($LASTEXITCODE -ne 0 -or $line -isnot [string] -or $line.Length -gt 1024) { throw 'action_failed' }
  $reply = ConvertFrom-Json -InputObject $line
  if ($reply.ok -isnot [bool] -or !$reply.ok -or $reply.value.ok -isnot [bool] -or
      $reply.value.service -isnot [string] -or $reply.value.service -cne 'fake-sample-api' -or
      $reply.value.target_mode -isnot [string] -or $reply.value.target_mode -cne 'simulation') {
    throw 'invalid_action_result'
  }
  [pscustomobject]@{
    ok = $reply.value.ok
    service = 'fake-sample-api'
    target_mode = 'simulation'
  }
} catch {
  throw 'bridge_action_failed'
}
