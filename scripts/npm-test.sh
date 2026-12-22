#!/usr/bin/env bash
# Installs the packed npm packages into an empty project and uses them like a customer would.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"; work="$(mktemp -d)"; cd "$work"
plat="$(node -p 'process.platform+"-"+process.arch')"
npm pack --silent "$root/dist/npm/envx" "$root/dist/npm/envx-$plat" >/dev/null
echo '{"name":"t","version":"1.0.0","scripts":{"v":"envx version"}}' > package.json
# the other platforms' packages aren't published yet, so they are left out as npm would leave them out
npm install --silent --no-audit --no-fund --omit=optional ./brittytino-envx-[0-9]*.tgz
npm install --silent --no-audit --no-fund --omit=optional --no-save --force ./brittytino-envx-"$plat"-*.tgz ./brittytino-envx-[0-9]*.tgz
npm run --silent v | grep -q '^envx ' && echo "ok   runs from an npm script"
set +e
npx envx nonsense >/dev/null 2>&1; [ $? -eq 2 ] || { echo "FAIL exit code is lost"; exit 1; }; echo "ok   exit codes pass through"
mv node_modules/@brittytino/envx-"$plat" hidden
msg=$(npx envx version 2>&1); [[ $msg == *'is not installed'* ]] || { echo "FAIL no helpful message"; exit 1; }; echo "ok   clear message when the binary is missing"
