#!/bin/sh
# Runs envx on any computer or server with Docker, or updates it. With a domain you get HTTPS automatically:
#   curl -fsSL https://raw.githubusercontent.com/brittytino/envx/main/install/server.sh | sh -s -- env.example.com
# Without a domain it only listens on this machine, at http://localhost:8080. Optional: ENVX_PORT, ENVX_PUBLIC_URL (behind your own proxy), ENVX_HOME, ENVX_IMAGE.
set -eu
main() {
  die() { echo "envx: $*" >&2; exit 1; }
  command -v docker >/dev/null || die "Docker is missing. Install it from https://docs.docker.com/engine/install/ and run this again."
  docker info >/dev/null 2>&1 || die "can't talk to Docker. Is it running? On Linux you may need: sudo sh"
  home="${ENVX_HOME:-$HOME/.envx-server}"; image="${ENVX_IMAGE:-ghcr.io/brittytino/envx:latest}"; caddy="${ENVX_CADDY_IMAGE:-public.ecr.aws/docker/library/caddy:2-alpine}"
  for c in envx envx-caddy; do
    if docker container inspect "$c" >/dev/null 2>&1 && [ "$(docker container inspect -f '{{index .Config.Labels "envx.installer"}}' "$c")" != 1 ]; then
      die "a container named \"$c\" is already here and was not made by this script, so it is left alone. Rename or remove it first."
    fi
  done
  umask 077; mkdir -p "$home"
  domain="${1:-$(cat "$home/domain" 2>/dev/null || true)}"
  case "$domain" in *[!A-Za-z0-9.-]*) die "\"$domain\" is not a domain name. Leave out https:// and slashes.";; esac
  port="${ENVX_PORT:-8080}"; [ -n "$domain" ] && url="https://$domain" || url="${ENVX_PUBLIC_URL:-http://localhost:$port}"
  [ -s "$home/setup-code" ] || od -An -N8 -tx1 /dev/urandom | tr -d ' \n' > "$home/setup-code"
  code=$(cat "$home/setup-code")

  # get everything first, so an update that can't download changes nothing
  for i in "$image" ${domain:+"$caddy"}; do docker pull -q "$i" >/dev/null || docker image inspect "$i" >/dev/null 2>&1 || die "could not download $i"; done
  docker network inspect envx >/dev/null 2>&1 || docker network create envx >/dev/null
  docker rm -f envx envx-caddy >/dev/null 2>&1 || true   # the data lives in the envx-data volume and stays
  set -- -d --name envx --label envx.installer=1 --restart unless-stopped --network envx --log-opt max-size=10m --log-opt max-file=3 \
    --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges -v envx-data:/data -e "ENVX_PUBLIC_URL=$url" -e "ENVX_SETUP_CODE=$code"
  [ ! -f "$home/env" ] || set -- "$@" --env-file "$home/env"   # GitHub login, e-mail: see docs
  if [ -n "$domain" ]; then set -- "$@" -e ENVX_TRUST_PROXY=1; else set -- "$@" -p "127.0.0.1:$port:8080"; fi
  docker run "$@" "$image" >/dev/null || die "could not start. If port $port is taken, choose another: ENVX_PORT=8090"
  if [ -n "$domain" ]; then
    printf '%s {\n  encode gzip\n  reverse_proxy envx:8080\n}\n' "$domain" > "$home/Caddyfile"
    docker run -d --name envx-caddy --label envx.installer=1 --restart unless-stopped --network envx --log-opt max-size=10m --log-opt max-file=3 \
      -p 80:80 -p 443:443 -v "$home/Caddyfile:/etc/caddy/Caddyfile:ro" -v envx-caddy:/data "$caddy" >/dev/null \
      || { docker rm -f envx-caddy >/dev/null 2>&1 || true; die "ports 80 and 443 have to be free for a domain. Already running a web server? Run this without a domain and point that server at http://127.0.0.1:$port"; }
  fi
  n=0; until docker exec envx /envx healthcheck >/dev/null 2>&1; do n=$((n + 1)); [ $n -lt 30 ] || { docker logs --tail 20 envx >&2; die "envx did not start"; }; sleep 1; done
  printf '%s' "$domain" > "$home/domain"
  echo "envx is running at $url"
  [ -z "$domain" ] || echo "Point an A record for $domain at this server. HTTPS turns on by itself once that works."
  echo "First time? Create the administrator account with this private link:"; echo "  $url/#/signup?code=$code"
  echo "To update later, run the same command again."
}
main "$@"
