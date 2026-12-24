#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
"$ROOT/scripts/build-windows.sh"
cd "$ROOT/installer"
makensis certpilot.nsi
mkdir -p "$ROOT/dist/windows"
mv -f CertPilotSetup.exe "$ROOT/dist/windows/CertPilotSetup.exe"
echo "Built $ROOT/dist/windows/CertPilotSetup.exe"
