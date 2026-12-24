#!/bin/sh
# Closed local infrastructure check (OIDC=0): shell 200, ready 503. Run with sudo
# on the owner's PC. No login, proxy, public or loopback port, provider or spend.
# Needs SMARTON_SECRET_DIR (new absolute path) and SMARTON_CLOSED_DB_CIDR (unused).
#   prepare  create secrets once     init   first start, once
#   start    later starts            check  verify the running service
#   stop     stop; the database volume is kept
set -eu
umask 077
cd "$(dirname "$0")"
: "${SMARTON_SECRET_DIR:?new private absolute directory required}"
: "${SMARTON_CLOSED_DB_CIDR:?unused private CIDR required}"
export SMARTON_SECRET_DIR SMARTON_CLOSED_DB_CIDR
export SMARTON_OIDC_ENABLE=0
# Required only to parse compose.yaml; the proxy service is removed, never pulled.
export SMARTON_PROXY_IMAGE=closed-profile-no-proxy@sha256:0000000000000000000000000000000000000000000000000000000000000000
compose() { docker compose -p smarton-closed-patched -f compose.yaml -f compose.closed.yaml "$@"; }
[ "$(id -u)" = 0 ] || { printf '%s\n' 'Run with sudo.' >&2; exit 2; }

wait_health() {
  i=0
  until compose exec -T customer /usr/bin/python3 -c "import urllib.request; assert urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=2).status==200" 2>/dev/null; do
    i=$((i+1)); [ "$i" -lt 45 ] || { printf '%s\n' 'Customer service did not become healthy.' >&2; exit 1; }
    sleep 2
  done
}

case "${1:-}" in
  prepare)
    python3 local-prepare.py "$SMARTON_SECRET_DIR"
    python3 closed_preflight.py prepare
    ;;
  init|start)
    python3 closed_preflight.py check
    compose config --quiet
    compose build --quiet smarton-db migrate customer
    compose up -d --wait smarton-db
    [ "$1" = start ] || { compose --profile bootstrap build --quiet bootstrap; compose --profile bootstrap run --rm bootstrap; }
    compose up -d customer
    wait_health
    ;;
  check)
    wait_health
    compose exec -T customer /usr/bin/python3 - <<'PY'
import os, urllib.error, urllib.request
base = "http://127.0.0.1:8080"
assert urllib.request.urlopen(base + "/customer/", timeout=5).status == 200
try:
    urllib.request.urlopen(base + "/ready", timeout=5)
except urllib.error.HTTPError as error:
    assert error.code == 503
else:
    raise AssertionError("closed profile must not become ready")
assert os.listdir("/run/secrets") == ["smarton-db-ca.pem"]
print("shell=200 ready=503 identity_secrets=0")
PY
    for id in $(compose ps -q); do
      [ -z "$(docker port "$id")" ] || { printf '%s\n' 'Unexpected published port.' >&2; exit 1; }
    done
    printf 'published_ports=0 database='
    compose exec -T smarton-db psql -XAt -U smarton_admin -d smarton -c "SELECT (SELECT system_identifier FROM pg_control_system()) || ' tables=' || (SELECT count(*) FROM pg_tables WHERE schemaname !~ '^(pg_|information_schema)') || ' roles=' || (SELECT count(*) FROM pg_roles WHERE rolname !~ '^pg_')"
    ;;
  stop) compose down ;;
  *) printf '%s\n' 'Use prepare, init, start, check or stop.' >&2; exit 2 ;;
esac
