#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist/windows"
mkdir -p "$OUT"
export CGO_ENABLED=0
export GOOS=windows
export GOARCH=amd64
cd "$ROOT"
go build -trimpath -ldflags "-s -w" -o "$OUT/cryptyd.exe" ./cmd/cryptyd
cp "$OUT/cryptyd.exe" "$OUT/cryptyd-gui.exe"
echo "Built $OUT/cryptyd.exe and $OUT/cryptyd-gui.exe"
