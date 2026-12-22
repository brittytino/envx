#!/usr/bin/env bash
# Uses a built image the way a real server would: hardened flags, a real account, a restart, a real call to GitHub.
#   ./scripts/smoke.sh envx:ci
set -euo pipefail
IMG="$1"; N="envx-smoke-$$"; PORT="${PORT:-18099}"; U="http://127.0.0.1:$PORT"
cleanup() { docker rm -f "$N" >/dev/null 2>&1 || true; docker volume rm "$N" >/dev/null 2>&1 || true; }
trap cleanup EXIT
start() {
  docker run -d --name "$N" --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
    -e ENVX_SETUP_CODE=letmein -v "$N:/data" -p "127.0.0.1:$PORT:8080" "$IMG" >/dev/null
  for _ in $(seq 1 30); do docker exec "$N" /envx healthcheck 2>/dev/null && return; sleep 1; done
  docker logs "$N"; echo "FAIL: never became healthy"; exit 1
}
req() { curl -sS -X "$1" "$U$2" -H "Authorization: Bearer ${TOKEN:-}" -H 'Content-Type: application/json' ${3:+-d "$3"}; }
want() { case "$2" in *"$1"*) echo "ok   $3";; *) echo "FAIL $3: $2"; exit 1;; esac; }

start
want 'setup code' "$(req POST /api/auth/signup '{"email":"x@x.io","password":"smoke-password-1","client":"cli"}')" "a stranger cannot claim the server"
OUT=$(req POST /api/auth/signup '{"email":"a@x.io","password":"smoke-password-1","client":"cli","invite":"letmein"}')
want '"token"' "$OUT" "setup code creates the administrator"
TOKEN=$(printf %s "$OUT" | sed -E 's/.*"token": *"([^"]+)".*/\1/')
ORG=$(req GET /api/me | sed -E 's/.*"orgs":\[[^]]*"slug":"([^"]+)".*/\1/'); P="/api/orgs/$ORG/projects"
want '"slug"' "$(req POST "$P" '{"name":"shop"}')" "create project"
want 'created' "$(req PUT "$P/shop/secrets" '{"env":"development","set":{"HOST":"db","URL":"pg://${HOST}/x"}}')" "write variables"
want 'pg://db/x' "$(req GET "$P/shop/secrets/export?env=development&format=json")" "references expand"
GH=$(req PUT "$P/shop/github" '{"repo":"acme/shop","token":"github_pat_invalid"}')
case "$GH" in *x509*|*certificate*|*"no such host"*) echo "FAIL HTTPS to GitHub: $GH"; exit 1;; *error*) echo "ok   reaches GitHub over HTTPS ($GH)";; *) echo "FAIL $GH"; exit 1;; esac
want 'copied' "$(docker exec "$N" /envx admin backup /data/backup.db)" "online backup"
docker rm -f "$N" >/dev/null; start
want 'pg://db/x' "$(req GET "$P/shop/secrets/export?env=development&format=json")" "data survives replacing the container"
echo "smoke test passed"
