#!/bin/sh
# Full owner-PC HTTPS at https://smarton.localhost with a real approved IdP.
# Run with sudo. Loopback only; no provider, GA4, delivery key or spend.
# Needs SMARTON_SECRET_DIR, SMARTON_PROXY_IMAGE (reviewed digest),
# SMARTON_LOCAL_EDGE_CIDR and SMARTON_LOCAL_DB_CIDR (both unused).
#   prepare  create secrets once; then add the four real identity files
#   init     first start, once        start  later starts
#   check    verify HTTPS             stop   stop; the database volume is kept
set -eu
umask 077
cd "$(dirname "$0")"
: "${SMARTON_SECRET_DIR:?private external directory required}"
: "${SMARTON_PROXY_IMAGE:?approved immutable nginx image digest required}"
: "${SMARTON_LOCAL_EDGE_CIDR:?unused private CIDR required}"
: "${SMARTON_LOCAL_DB_CIDR:?unused private CIDR required}"
[ "$(id -u)" = 0 ] || { printf '%s\n' 'Run with sudo.' >&2; exit 2; }
addresses="$(python3 local_network.py addresses)"
export SMARTON_LOCAL_PROXY_IP="${addresses% *}" SMARTON_LOCAL_CUSTOMER_IP="${addresses#* }"
export SMARTON_SECRET_DIR SMARTON_PROXY_IMAGE SMARTON_LOCAL_EDGE_CIDR SMARTON_LOCAL_DB_CIDR
export SMARTON_OIDC_ENABLE=1 SMARTON_BIND_ADDRESS=127.0.0.1 SMARTON_RUNTIME_PROFILE=local
export SMARTON_GA4_ENABLE=0 SMARTON_GA4_READONLY_AUTHORIZED=0
compose() { docker compose -p smarton-local -f compose.yaml -f compose.local.yaml -f compose.local-network.yaml "$@"; }

case "${1:-}" in
  prepare)
    python3 local-prepare.py "$SMARTON_SECRET_DIR"
    python3 local_network.py prepare
    ;;
  init|start)
    python3 preflight.py
    python3 local_network.py check
    compose config --quiet
    compose build --quiet migrate customer
    compose up -d --wait smarton-db
    [ "$1" = start ] || { compose --profile bootstrap build --quiet bootstrap; compose --profile bootstrap run --rm bootstrap; }
    # Proxy starts only after the customer reports real identity readiness.
    compose --profile release up -d --wait customer proxy
    ;;
  check)
    code() { curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --noproxy '*' --cacert "$SMARTON_SECRET_DIR/local-ca-cert.pem" --resolve smarton.localhost:443:127.0.0.1 "$@"; }
    shell="$(code https://smarton.localhost/customer/)"
    ready="$(code https://smarton.localhost/ready)"
    other="$(code -H 'Host: other.invalid' https://smarton.localhost/customer/)"
    ports="$(docker port "$(compose ps -q proxy)")"
    printf 'https_shell=%s public_ready=%s wrong_host=%s ports=%s\n' "$shell" "$ready" "$other" "$ports"
    [ "$shell $ready $other" = '200 404 421' ] && [ "$ports" = '8443/tcp -> 127.0.0.1:443' ]
    ;;
  stop) compose --profile release down ;;
  *) printf '%s\n' 'Use prepare, init, start, check or stop.' >&2; exit 2 ;;
esac
