#!/bin/sh
# No automatic canonical adoption, provider access or production deployment.
set -eu
umask 077
cd "$(dirname "$0")"
: "${SMARTON_LOCAL_075_ROOT:?absolute private root required}"
: "${SMARTON_PROXY_IMAGE:?explicit immutable nginx image digest required}"
case "$SMARTON_LOCAL_075_ROOT" in /*) ;; *) exit 2;; esac
[ "$SMARTON_LOCAL_075_ROOT" != / ] && [ -d "$SMARTON_LOCAL_075_ROOT" ] && [ ! -L "$SMARTON_LOCAL_075_ROOT" ]
[ "$SMARTON_PROXY_IMAGE" = 'docker.io/library/nginx@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce' ] || { printf '%s\n' 'Proxy pin differs from exact reviewed CI candidate; HOLD.' >&2; exit 2; }
# The official pinned candidate is authorized only for disposable CI. Owner
# local launch needs explicit separate review before TLS key mount.
[ "${SMARTON_075_CI_DISPOSABLE:-}" = yes ] || [ "${SMARTON_LOCAL_075_PROXY_REVIEWED:-}" = yes ] || { printf '%s\n' 'Owner-local proxy review required; HOLD.' >&2; exit 2; }
# Only default local Unix-socket engine; never target a remote Docker context.
[ -z "${DOCKER_HOST:-}" ] && [ -z "${DOCKER_CONTEXT:-}" ]
[ -z "${COMPOSE_FILE:-}" ] && [ -z "${COMPOSE_PROJECT_NAME:-}" ]
case "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" in unix://*) ;; *) exit 2;; esac
compose() { docker compose -p smarton-owner-local-075 -f compose.owner-local-075.yaml "$@"; }
compose config --quiet
proxy_image() {
    actual="$(docker image inspect smarton-owner-local-075-proxy --format '{{.Id}}')"
    printf '%s' "$actual" | grep -Eq '^sha256:[a-f0-9]{64}$'
    [ "$actual" = "${SMARTON_LOCAL_075_PROXY_BUILT_ID:?reviewed exact built proxy image ID required}" ]
    printf '%s' "$actual"
}
case "${1:-}" in
  db)
    [ "${SMARTON_LOCAL_075_EMPTY_DB_CONFIRMED:-}" = yes ] || exit 2
    # Existing volume is never initialized or removed. Existing subnet/port
    # conflicts stop Docker, never stop someone else's project.
    if [ -n "$(docker ps -aq --filter label=com.docker.compose.project=smarton-owner-local-075)" ] ||
       [ -n "$(docker network ls -q --filter label=com.docker.compose.project=smarton-owner-local-075)" ] ||
       [ -n "$(docker volume ls -q --filter label=com.docker.compose.project=smarton-owner-local-075)" ] ||
       docker volume inspect smarton-owner-local-075_local-db-data >/dev/null 2>&1; then
       printf '%s\n' 'Existing local project resources: HOLD; not initializing.' >&2; exit 2
    fi
    compose up -d --wait smarton-owner-local-074-db
    printf '%s\n' 'Local DB started; independently confirm container identity and prepare protected marker before bootstrap.'
    ;;
  cluster-id)
    compose exec -T smarton-owner-local-074-db psql -U smarton_local_074_admin -d smarton_owner_local_074 -At -v ON_ERROR_STOP=1 -c 'SELECT system_identifier::text FROM pg_control_system()'
    ;;
  bootstrap)
    [ "${SMARTON_LOCAL_075_EMPTY_DB_CONFIRMED:-}" = yes ] || exit 2
    compose --profile operator run --rm --no-deps operator bootstrap
    ;;
  fresh)
    [ "${SMARTON_LOCAL_075_EMPTY_DB_CONFIRMED:-}" = yes ] || exit 2
    compose --profile operator run --rm --no-deps operator fresh
    ;;
  start)
    # Distinct independent operator must verify the exact current DB first.
    compose --profile operator run --rm --no-deps operator verify
    compose up -d --wait --no-deps customer
    proxy_image >/dev/null
    compose --profile release up -d --no-deps --no-build proxy
    printf '%s\n' 'Proxy internal only; explicitly launch relay in foreground, then check in another terminal.'
    ;;
  relay)
    # Verify this exact Compose proxy (not any process at the static IP).
    proxy="$(compose --profile release ps -q proxy)"
    [ -n "$proxy" ]
    image="$(proxy_image)"
    edge="$(docker network inspect smarton-owner-local-075_edge | python3 -c 'import json,sys; d=json.load(sys.stdin)[0]; assert d["Internal"] is True and d["Name"]=="smarton-owner-local-075_edge" and d["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075"; print(d["Id"])')"
    docker inspect "$proxy" | python3 -c 'import json,sys; d=json.load(sys.stdin)[0]; assert d["State"]["Running"] is True and d["Config"]["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075" and d["Config"]["Labels"]["com.docker.compose.service"]=="proxy"; networks=d["NetworkSettings"]["Networks"]; assert set(networks)=={"smarton-owner-local-075_edge"} and networks["smarton-owner-local-075_edge"]["IPAddress"]=="172.29.241.2" and networks["smarton-owner-local-075_edge"]["NetworkID"]==sys.argv[1]; assert d["Image"]==sys.argv[2] and not d["HostConfig"]["PortBindings"] and not any((d["NetworkSettings"].get("Ports") or {}).values())' "$edge" "$image"
    # Root only for fixed privileged port bind; foreground, never auto-service.
    # Disposable hosted relay cannot outlive its explicit bounded test.
    # Owner foreground mode has no automatic lifetime or daemon service.
    if [ "${SMARTON_075_CI_DISPOSABLE:-}" = yes ]; then
        exec sudo -n timeout --signal=TERM --kill-after=5s 75s python3 -I "$(pwd)/local-loopback-075.py"
    fi
    exec sudo python3 -I "$(pwd)/local-loopback-075.py"
    ;;
  check)
    ca="$SMARTON_LOCAL_075_ROOT/web-client-ca.pem"
    [ -f "$ca" ] && [ ! -L "$ca" ]
    request() { curl -q --noproxy '*' -sS --max-time 10 --cacert "$ca" --resolve smarton.localhost:443:127.0.0.1 -o /dev/null -w '%{http_code}' "https://smarton.localhost$1"; }
    [ "$(request /customer/)" = 200 ]
    [ "$(request /ready)" = 404 ]
    [ "$(request /health)" = 404 ]
    [ "$(request /v1/customer/strategy/approved-draft)" = 401 ]
    [ "$(request /v1/customer/connections/status)" = 401 ]
    printf '%s\n' 'HTTPS shell, private endpoints and anonymous denial passed; actual owner login NOT verified.'
    ;;
  *) printf '%s\n' 'Use db, cluster-id, bootstrap, fresh, start, relay, or check explicitly.' >&2; exit 2;;
esac
