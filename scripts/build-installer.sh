#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
"$ROOT/scripts/build-windows.sh"
cd "$ROOT/installer"
makensis cryptyd.nsi
mkdir -p "$ROOT/dist/windows"
mv -f CryptydSetup.exe "$ROOT/dist/windows/CryptydSetup.exe"
echo "Built $ROOT/dist/windows/CryptydSetup.exe"
