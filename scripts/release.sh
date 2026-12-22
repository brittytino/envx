#!/usr/bin/env bash
# Builds static binaries for every supported platform into ./dist
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist && mkdir -p dist
VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"; VERSION="${VERSION#v}"
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os="${target%/*}"; arch="${target#*/}"; ext=""
  if [ "$os" = "windows" ]; then ext=".exe"; fi
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w -X github.com/brittytino/envx/internal/brand.Version=${VERSION}" -o "dist/envx-${os}-${arch}${ext}" .
done
(cd dist && sha256sum envx-* > SHA256SUMS)
ls -lh dist
