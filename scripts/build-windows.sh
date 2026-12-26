#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist/windows"
mkdir -p "$OUT"
cd "$ROOT/cmd/cryptyd"
x86_64-w64-mingw32-windres -i cryptyd.rc -o rsrc_windows_amd64.syso -O coff
cd "$ROOT"
export CGO_ENABLED=0
export GOOS=windows
export GOARCH=amd64
go build -trimpath -ldflags "-s -w" -o "$OUT/cryptyd.exe" ./cmd/cryptyd
cd "$ROOT/cmd/cryptyd"
x86_64-w64-mingw32-windres -i cryptyd-gui.rc -o rsrc_windows_amd64.syso -O coff
cd "$ROOT"
go build -trimpath -ldflags "-H windowsgui -s -w" -o "$OUT/cryptyd-gui.exe" ./cmd/cryptyd
cd "$ROOT/cmd/cryptyd"
x86_64-w64-mingw32-windres -i cryptyd.rc -o rsrc_windows_amd64.syso -O coff
echo "Built $OUT/cryptyd.exe and $OUT/cryptyd-gui.exe"
