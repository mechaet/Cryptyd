#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "dist\windows\certpilot.exe"
if (-not (Test-Path $exe)) {
  $exe = Join-Path $PSScriptRoot "..\certpilot.exe"
}
& $exe install
& $exe start
& $exe status
Write-Host "CertPilot service installed. Open the GUI with certpilot-gui.exe or: certpilot.exe gui"
