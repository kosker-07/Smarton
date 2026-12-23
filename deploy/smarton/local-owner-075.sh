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
private_idp="${SMARTON_PRIVATE_IDP_ROUTE_ENABLE:-0}"
case "$private_idp" in
  0) ;;
  1) [ "${SMARTON_LOCAL_077_ISSUER_REVIEWED:-}" = yes ] &&
     [ "${SMARTON_075_CI_DISPOSABLE:-}" != yes ] || { printf '%s\n' 'Private owner issuer review required; HOLD.' >&2; exit 2; };;
  *) exit 2;;
esac
compose() {
  if [ "$private_idp" = 1 ]; then
    docker compose -p smarton-owner-local-075 -f compose.owner-local-075.yaml -f compose.owner-private-idp-077.yaml "$@"
  else
    docker compose -p smarton-owner-local-075 -f compose.owner-local-075.yaml "$@"
  fi
}
verify_identity_network() {
  docker network inspect smarton-owner-local-075_edge | python3 -I -c 'import json,sys; d=json.load(sys.stdin)[0]; assert d["Internal"] is True and d["Name"]=="smarton-owner-local-075_edge" and d["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075" and [x["Subnet"] for x in d["IPAM"]["Config"]]==["172.29.241.0/29"]'
}
verify_private_issuer() {
  id="${SMARTON_LOCAL_077_ISSUER_CONTAINER_ID:?approved private issuer container ID required}"
  image="${SMARTON_LOCAL_077_ISSUER_IMAGE_ID:?approved exact private issuer image ID required}"
  printf '%s\n' "$id" | grep -Eq '^[a-f0-9]{64}$'
  printf '%s\n' "$image" | grep -Eq '^sha256:[a-f0-9]{64}$'
  verify_identity_network
  docker container inspect "$id" | python3 -I -c 'import json,sys; d=json.load(sys.stdin)[0]; n=d["NetworkSettings"]["Networks"]; assert d["Id"]==sys.argv[1] and d["Image"]==sys.argv[2] and d["State"]["Running"] is True and set(n)=={"smarton-owner-local-075_edge"} and n["smarton-owner-local-075_edge"]["IPAddress"]=="172.29.241.4" and not d["HostConfig"]["PortBindings"] and d["HostConfig"]["NetworkMode"]!="host" and not d["HostConfig"]["Privileged"]; h=d["HostConfig"]; assert not h.get("CapAdd") and "ALL" in (h.get("CapDrop") or []) and not h.get("Devices") and h.get("PidMode")!="host" and h.get("IpcMode")!="host" and h.get("ReadonlyRootfs") is True and any(x.startswith("no-new-privileges") for x in (h.get("SecurityOpt") or [])); bad=lambda x: x in ("/","/var","/var/run","/run") or any(x==v or x.startswith(v+"/") for v in ("/proc","/sys","/dev","/run/user","/var/run")) or any(v in x for v in ("docker.sock","containerd.sock")); assert all(not bad(str(m.get(k,""))) for k in ("Source","Destination") for m in d.get("Mounts",[]))' "$id" "$image"
}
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
  identity-network)
    [ "$private_idp" = 1 ] || exit 2
    # Dedicated stopped customer creation establishes the exact private edge.
    # No issuer container is built or started; owner must supply reviewed source.
    compose --profile operator run --rm --no-deps operator verify
    [ -z "$(compose ps -a -q customer)" ] && [ -z "$(compose --profile release ps -a -q proxy)" ] || exit 2
    compose up --no-start --no-deps --no-build customer
    verify_identity_network
    printf '%s\n' 'Private edge exists. Owner issuer/browser route must be independently approved before start.'
    ;;
  start)
    # Distinct independent operator must verify the exact current DB first.
    compose --profile operator run --rm --no-deps operator verify
    if [ "$private_idp" = 1 ]; then
        [ "${SMARTON_LOCAL_077_BROWSER_ROUTE_REVIEWED:-}" = yes ] || { printf '%s\n' 'Approved private issuer browser authorization route required; HOLD.' >&2; exit 2; }
        verify_private_issuer
    fi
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
  *) printf '%s\n' 'Use db, cluster-id, bootstrap, fresh, identity-network, start, relay, or check explicitly.' >&2; exit 2;;
esac
