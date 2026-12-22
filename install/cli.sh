#!/bin/sh
# Installs the envx command-line tool on macOS or Linux.   curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/cli.sh | sh
# Set ENVX_INSTALL_DIR to choose the folder, ENVX_VERSION (v0.1.0) to choose the version.
set -eu
main() {
  case "$(uname -s)" in Linux) os=linux;; Darwin) os=darwin;; *) echo "envx: unsupported system $(uname -s)" >&2; exit 1;; esac
  case "$(uname -m)" in x86_64|amd64) arch=amd64;; arm64|aarch64) arch=arm64;; *) echo "envx: unsupported processor $(uname -m)" >&2; exit 1;; esac
  file="envx-$os-$arch"
  base="https://github.com/brittytino/envx/releases"
  if [ -n "${ENVX_VERSION:-}" ]; then base="$base/download/$ENVX_VERSION"; else base="$base/latest/download"; fi
  dir="${ENVX_INSTALL_DIR:-$HOME/.local/bin}"
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  echo "Downloading $file"
  curl -fsSL --retry 3 -o "$tmp/$file" "$base/$file"
  curl -fsSL --retry 3 -o "$tmp/SHA256SUMS" "$base/SHA256SUMS"
  want=$(grep " $file\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)
  if command -v sha256sum >/dev/null; then got=$(sha256sum "$tmp/$file" | cut -d' ' -f1); else got=$(shasum -a 256 "$tmp/$file" | cut -d' ' -f1); fi
  if [ -z "$want" ] || [ "$want" != "$got" ]; then echo "envx: the download is damaged (checksum mismatch)" >&2; exit 1; fi
  mkdir -p "$dir"; chmod 755 "$tmp/$file"; mv "$tmp/$file" "$dir/envx"
  echo "Installed $("$dir/envx" version) in $dir"
  case ":$PATH:" in *":$dir:"*) ;; *) echo "Add it to your PATH:  export PATH=\"$dir:\$PATH\"";; esac
  echo "Next, sign in:  envx login"
}
main
