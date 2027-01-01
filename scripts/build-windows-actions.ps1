# Run in a trusted, owner-controlled checkout.
$ErrorActionPreference = 'Stop'
if ($args.Count -ne 0 -or -not [Environment]::Is64BitProcess) { throw 'unsupported_build' }
$compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$root = Split-Path -Parent $PSScriptRoot
$target = Join-Path $root 'dist\windows-actions'
[void][IO.Directory]::CreateDirectory($target)
& $compiler /nologo /warnaserror+ /platform:x64 /optimize+ "/out:$target\WindowsActionPipe.exe" "$root\native\WindowsActionPipe.cs"
if ($LASTEXITCODE -ne 0) { throw 'build_failed' }
