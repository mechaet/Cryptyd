#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "dist\windows\cryptyd.exe"
if (-not (Test-Path $exe)) {
  $exe = Join-Path $PSScriptRoot "..\cryptyd.exe"
}
& $exe install
& $exe start
& $exe status
Write-Host "Cryptyd service installed. Open the GUI with cryptyd-gui.exe or: cryptyd.exe gui"
