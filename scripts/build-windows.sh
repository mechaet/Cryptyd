#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist/windows"
mkdir -p "$OUT"
export CGO_ENABLED=0
export GOOS=windows
export GOARCH=amd64
cd "$ROOT"
go build -trimpath -ldflags "-s -w" -o "$OUT/certpilot.exe" ./cmd/certpilot
cp "$OUT/certpilot.exe" "$OUT/certpilot-gui.exe"
echo "Built $OUT/certpilot.exe and $OUT/certpilot-gui.exe"
