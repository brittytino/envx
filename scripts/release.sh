#!/usr/bin/env bash
# Builds static binaries for every supported platform into ./dist
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p dist
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os="${target%/*}"; arch="${target#*/}"; ext=""
  if [ "$os" = "windows" ]; then ext=".exe"; fi
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "dist/envx-${os}-${arch}${ext}" .
done
ls -lh dist
