#!/bin/sh
# Run on owner's own Linux/WSL2 with Docker Compose v2 >=2.24.4.
# No external provision, provider call, public port or credential collection.
set -eu
umask 077
cd "$(dirname "$0")"
: "${SMARTON_SECRET_DIR:?private external directory required}"
: "${SMARTON_PROXY_IMAGE:?approved immutable nginx image digest required}"
export SMARTON_OIDC_ENABLE=1
export SMARTON_BIND_ADDRESS=127.0.0.1
export SMARTON_RUNTIME_PROFILE=local
export SMARTON_GA4_ENABLE=0
export SMARTON_GA4_READONLY_AUTHORIZED=0
# All secrets must be prepared locally and remain under the operator's ownership.
# Never read/display their values, create a dummy identity or use a cloud token.
sudo --preserve-env=SMARTON_SECRET_DIR,SMARTON_PROXY_IMAGE,SMARTON_BIND_ADDRESS,SMARTON_OIDC_ENABLE,SMARTON_RUNTIME_PROFILE,SMARTON_GA4_ENABLE,SMARTON_GA4_READONLY_AUTHORIZED python3 preflight.py
compose() { docker compose -p smarton-local -f compose.yaml -f compose.local.yaml "$@"; }
compose config --quiet
# Explicit fresh one-time bootstrap; never silently rerun on existing data.
case "${1:-start}" in
  init)
    compose up -d smarton-db
    compose --profile bootstrap run --rm bootstrap
    ;;
  start) ;;
  *) printf '%s\n' 'Use init once on a new database; start for subsequent launches.' >&2; exit 2;;
esac
compose run --rm migrate
compose up -d customer
# This waits on actual identity + schema readiness; no fixture or alternate route.
compose --profile release up -d proxy
printf '%s\n' 'Local service configured at https://smarton.localhost/; verify TLS and approved real account login.'
printf '%s\n' 'GPT inactive unless separate official eligible path and owner authorization are verified.'
