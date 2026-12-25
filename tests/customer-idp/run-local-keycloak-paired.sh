#!/bin/bash
set -euo pipefail
umask 077
[[ "${SMARTON_CUSTOMER_IDP_CI_DISPOSABLE:-}" == yes && "${GITHUB_REPOSITORY:-}" == kosker-07/Smarton && -n "${RUNNER_TEMP:-}" ]]
D="$RUNNER_TEMP/smarton-customer-idp-fixture"
NET=smarton-customer-idp-review-ci; FRONTNET=smarton-customer-idp-review-front-ci; DB=smarton-customer-idp-review-pg; IDP=smarton-customer-idp-review-issuer; IMG=smarton-customer-idp-review:exact
EDGE=smarton-customer-idp-review-edge; FRONT=smarton-customer-idp-review-front; BAD=smarton-customer-idp-review-bad-trust; EDGEIMG=smarton-customer-idp-edge-review:exact
NGINXIMG=docker.io/library/nginx@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
[[ ! -e "$D" && ! -L "$D" ]]
for n in "$DB" "$IDP" "$EDGE" "$FRONT" "$BAD"; do ! docker inspect "$n" >/dev/null 2>&1; done
! docker network inspect "$NET" >/dev/null 2>&1
! docker network inspect "$FRONTNET" >/dev/null 2>&1
cleanup(){ docker rm -f -v "$BAD" "$FRONT" "$EDGE" "$IDP" "$DB" >/dev/null 2>&1 || true; docker network rm "$NET" "$FRONTNET" >/dev/null 2>&1 || true; sudo -n rm -rf -- "$D"; }
trap cleanup EXIT
python tests/customer-idp/prepare.py "$D"
python tests/customer-idp/prepare-paired.py "$D"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=identity.smarton.4you-tech.com -addext subjectAltName=DNS:identity.smarton.4you-tech.com -keyout "$D/issuer.key" -out "$D/issuer.pem" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=identity.smarton.4you-tech.com -addext subjectAltName=DNS:identity.smarton.4you-tech.com -keyout "$D/front.key" -out "$D/front.pem" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=smarton-customer-idp-db.railway.internal -addext subjectAltName=DNS:smarton-customer-idp-db.railway.internal -keyout "$D/db.key" -out "$D/db.pem" >/dev/null 2>&1
sudo install -d -o 0 -g 0 -m 0750 "$D/runtime"
for item in 'identity-db-password:db-password' 'identity-db-ca.pem:db.pem' 'issuer-tls-cert.pem:issuer.pem' 'issuer-tls-key.pem:issuer.key'; do sudo install -m 0440 -o 0 -g 0 "$D/${item#*:}" "$D/runtime/${item%%:*}"; done
sudo install -m 0440 -o 0 -g 0 deploy/smarton/customer-idp/activation-scope.txt "$D/runtime/activation-scope.txt"
sudo install -m 0440 -o 0 -g 0 "$D/fixture-realm.json" "$D/runtime/fixture-realm.json"
SCOPE_SHA=$(sha256sum deploy/smarton/customer-idp/activation-scope.txt); SCOPE_SHA=${SCOPE_SHA%% *}
sudo install -d -o 0 -g 101 -m 0750 "$D/edge" "$D/bad-edge" "$D/front"
for e in edge bad-edge; do sudo install -m 0440 -o 0 -g 101 deploy/smarton/customer-idp-edge/activation-scope.txt "$D/$e/activation-scope.txt"; done
sudo install -m 0440 -o 0 -g 101 "$D/issuer.pem" "$D/edge/issuer-ca.pem"
sudo install -m 0440 -o 0 -g 101 "$D/front.pem" "$D/bad-edge/issuer-ca.pem"
for f in front.pem front.key; do sudo install -m 0440 -o 0 -g 101 "$D/$f" "$D/front/$f"; done
EDGE_SHA=$(sha256sum deploy/smarton/customer-idp-edge/activation-scope.txt); EDGE_SHA=${EDGE_SHA%% *}
# Fixture-only sealed variables, in 0600 files. Do not print values.
{
  printf 'SMARTON_CUSTOMER_IDP_SECRET_SOURCE=railway-env\n'
  for pair in 'SMARTON_CUSTOMER_IDP_SCOPE_B64:deploy/smarton/customer-idp/activation-scope.txt' "SMARTON_CUSTOMER_IDP_DB_PASSWORD_B64:$D/db-password" "SMARTON_CUSTOMER_IDP_DB_CA_B64:$D/db.pem" "SMARTON_CUSTOMER_IDP_TLS_CERT_B64:$D/issuer.pem" "SMARTON_CUSTOMER_IDP_TLS_KEY_B64:$D/issuer.key"; do
    printf '%s=%s\n' "${pair%%:*}" "$(base64 -w0 "${pair#*:}")"
  done
} > "$D/idp.env"
{
  printf 'SMARTON_CUSTOMER_IDP_EDGE_SECRET_SOURCE=railway-env\n'
  printf 'SMARTON_CUSTOMER_IDP_EDGE_SCOPE_B64=%s\n' "$(base64 -w0 deploy/smarton/customer-idp-edge/activation-scope.txt)"
  printf 'SMARTON_CUSTOMER_IDP_EDGE_ISSUER_CA_B64=%s\n' "$(base64 -w0 "$D/issuer.pem")"
} > "$D/edge.env"

docker build -q --file deploy/smarton/customer-idp-edge/Dockerfile --tag "$EDGEIMG" deploy/smarton/customer-idp-edge
[[ "$(docker image inspect "$EDGEIMG" --format '{{.Config.User}}')" == 101:101 ]]

docker build -q --file deploy/smarton/customer-idp/Dockerfile --tag "$IMG" deploy/smarton/customer-idp
[[ "$(docker image inspect "$IMG" --format '{{.Config.User}}')" == 1000:0 ]]
held(){ local code=0; docker run --rm --network none "$@" >/dev/null 2>&1 || code=$?; [[ "$code" == 78 ]]; }
held "$EDGEIMG"
held --user 0:0 -e SMARTON_CUSTOMER_IDP_EDGE_ENABLE=1 "$EDGEIMG"
held -e SMARTON_CUSTOMER_IDP_EDGE_ENABLE=1 -e SMARTON_CUSTOMER_IDP_EDGE_APPROVAL_SHA256="$EDGE_SHA" "$EDGEIMG"
held -e SMARTON_CUSTOMER_IDP_EDGE_ENABLE=1 -e SMARTON_CUSTOMER_IDP_EDGE_APPROVAL_SHA256="$EDGE_SHA" -e SMARTON_CUSTOMER_IDP_EDGE_SECRET_SOURCE=railway-env "$EDGEIMG"
held -e SMARTON_CUSTOMER_IDP_EDGE_ENABLE=1 -e SMARTON_CUSTOMER_IDP_EDGE_APPROVAL_SHA256="$EDGE_SHA" -e SMARTON_CUSTOMER_IDP_EDGE_SCOPE_B64=AAAA --mount "type=bind,source=$D/edge,target=/run/smarton-customer-idp-edge,readonly" "$EDGEIMG"

held "$IMG"
held -e SMARTON_CUSTOMER_IDP_ENABLE=1 -e SMARTON_CUSTOMER_IDP_APPROVAL_SHA256="$SCOPE_SHA" -e SMARTON_CUSTOMER_IDP_SECRET_SOURCE=railway-env "$IMG"
held -e SMARTON_CUSTOMER_IDP_ENABLE=1 -e SMARTON_CUSTOMER_IDP_APPROVAL_SHA256="$SCOPE_SHA" -e SMARTON_CUSTOMER_IDP_SCOPE_B64=AAAA --mount "type=bind,source=$D/runtime,target=/run/smarton-customer-idp,readonly" "$IMG"
held --user 0:0 -e SMARTON_CUSTOMER_IDP_ENABLE=1 "$IMG"
held -e SMARTON_CUSTOMER_IDP_ENABLE=1 -e SMARTON_CUSTOMER_IDP_APPROVAL_SHA256="$SCOPE_SHA" "$IMG"
held -e SMARTON_CUSTOMER_IDP_ENABLE=1 -e SMARTON_CUSTOMER_IDP_APPROVAL_SHA256="$(printf '0%.0s' {1..64})" --mount "type=bind,source=$D/runtime,target=/run/smarton-customer-idp,readonly" "$IMG"
printf '%s\n' 'customer IdP exact image default-off, root, missing secure mount, wrong scope denied'
# All identity protocol traffic stays in the fixture. Public name strictly loopback.
printf '%s\n' '127.0.0.1 identity.smarton.4you-tech.com' | sudo tee -a /etc/hosts >/dev/null
getent ahostsv4 identity.smarton.4you-tech.com | awk '{print $1}' | sort -u | grep -Fx 127.0.0.1 >/dev/null
docker network create --internal "$NET" >/dev/null
docker network create "$FRONTNET" >/dev/null
pg_ready(){ for _ in $(seq 1 30); do docker exec "$DB" pg_isready -h 127.0.0.1 -U smarton_idp_ci_admin >/dev/null 2>&1 && return; sleep 1; done; return 1; }
new_pg(){
  docker run -d --name "$DB" --network "$NET" --network-alias smarton-customer-idp-db.railway.internal -e POSTGRES_USER=smarton_idp_ci_admin -e POSTGRES_DB=postgres -e "POSTGRES_PASSWORD=$(openssl rand -hex 32)" postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93 >/dev/null
  pg_ready
  docker exec -i -u postgres "$DB" psql -U smarton_idp_ci_admin -d postgres -v ON_ERROR_STOP=1 -v "role_pw=$(cat "$D/db-password")" <<'SQL'
CREATE ROLE smarton_identity LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD :'role_pw';
CREATE DATABASE smarton_customer_identity OWNER smarton_identity;
SQL
  docker cp "$D/db.key" "$DB:/tmp/db.key"; docker cp "$D/db.pem" "$DB:/tmp/db.pem"
  docker exec -u root "$DB" sh -ec 'chown postgres:postgres /tmp/db.key /tmp/db.pem; chmod 600 /tmp/db.key'
  for s in "ssl_cert_file='/tmp/db.pem'" "ssl_key_file='/tmp/db.key'" "ssl=on"; do docker exec -u postgres "$DB" psql -U smarton_idp_ci_admin -d postgres -v ON_ERROR_STOP=1 -qc "ALTER SYSTEM SET $s"; done
  docker restart "$DB" >/dev/null; pg_ready
}
start_idp(){
  local source="$1"; shift; local config=()
  case "$source" in
    protected-mount) config=(--mount "type=bind,source=$D/runtime,target=/run/smarton-customer-idp,readonly");;
    railway-env) config=(--env-file "$D/idp.env");;
    *) return 1;;
  esac
  docker run -d --name "$IDP" --network "$NET" --cap-drop ALL --security-opt no-new-privileges --network-alias smarton-customer-idp.railway.internal \
    -e SMARTON_CUSTOMER_IDP_ENABLE=1 -e SMARTON_CUSTOMER_IDP_APPROVAL_SHA256="$SCOPE_SHA" \
    "${config[@]}" "$@" "$IMG" >/dev/null
}
start_edge(){
  local source="$1"; local config=()
  case "$source" in
    protected-mount) config=(--read-only --mount "type=bind,source=$D/edge,target=/run/smarton-customer-idp-edge,readonly");;
    railway-env) config=(--read-only --tmpfs /run/smarton-customer-idp-edge:mode=0700,uid=101,gid=101 --env-file "$D/edge.env");;
    *) return 1;;
  esac
  docker run -d --name "$EDGE" --network "$NET" --network-alias smarton-customer-idp-edge.fixture --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges \
    -e SMARTON_CUSTOMER_IDP_EDGE_ENABLE=1 -e SMARTON_CUSTOMER_IDP_EDGE_APPROVAL_SHA256="$EDGE_SHA" \
    "${config[@]}" "$EDGEIMG" >/dev/null
  # CI-only front connects to a normal network for the published loopback
  # port, and to the isolated backend. Actual issuer/DB never join front net.
  docker create --name "$FRONT" --network "$FRONTNET" --user 101:101 --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:mode=1777 \
    --mount "type=bind,source=$D/front,target=/run/fixture-front,readonly" \
    --mount "type=bind,source=$PWD/tests/customer-idp/fixture-front-paired.conf,target=/etc/nginx/nginx.conf,readonly" \
    --sysctl net.ipv4.ip_unprivileged_port_start=443 --publish 127.0.0.1:443:443 --entrypoint /usr/sbin/nginx "$NGINXIMG" -g 'daemon off;' >/dev/null
  docker network connect "$NET" "$FRONT"
  docker start "$FRONT" >/dev/null
}
database_flags(){
  docker exec -u postgres "$DB" psql -U smarton_idp_ci_admin -d smarton_customer_identity -At -v ON_ERROR_STOP=1 -c "SELECT r.enabled,c.enabled FROM realm r JOIN client c ON c.realm_id=r.id WHERE r.name='smarton-customers' AND c.client_id='smarton-customer-panel'"
}
wait_flags(){
  local want="$1" got
  for _ in $(seq 1 75); do
    [[ "$(docker inspect "$IDP" --format '{{.State.Running}}')" == true ]] || { docker logs --tail 35 "$IDP"; return 1; }
    got=$(database_flags 2>/dev/null || true)
    [[ "$got" == "$want" ]] && return
    sleep 2
  done
  docker logs --tail 35 "$IDP"; return 1
}
wait_status(){
  local wanted="$1" code=''
  for _ in $(seq 1 50); do
    for n in "$IDP" "$EDGE" "$FRONT"; do
      [[ "$(docker inspect "$n" --format '{{.State.Running}}')" == true ]] || { docker logs --tail 20 "$n"; return 1; }
    done
    code=$(curl -q --noproxy '*' --resolve identity.smarton.4you-tech.com:443:127.0.0.1 --cacert "$D/front.pem" --max-time 3 -s -o /dev/null -w '%{http_code}' https://identity.smarton.4you-tech.com/realms/smarton-customers/.well-known/openid-configuration || true)
    [[ "$code" == "$wanted" ]] && return
    sleep 2
  done
  echo "fixture metadata status not reached, last=$code" >&2
  for n in "$IDP" "$EDGE" "$FRONT"; do docker logs --tail 20 "$n"; done
  return 1
}
new_pg
start_idp protected-mount
wait_flags 'f|f'
start_edge protected-mount
# DB facts, not discovery availability, prove initial realm and client off.
# Auth with the exact fixed client is additionally denied (no password form).
disabled_code=''
for _ in $(seq 1 20); do
  disabled_code=$(curl -q --noproxy '*' --resolve identity.smarton.4you-tech.com:443:127.0.0.1 --cacert "$D/front.pem" --max-time 10 -s -D "$D/disabled-headers" -o "$D/disabled-body" -w '%{http_code}' 'https://identity.smarton.4you-tech.com/realms/smarton-customers/protocol/openid-connect/auth?client_id=smarton-customer-panel&redirect_uri=https%3A%2F%2Fsmarton.4you-tech.com%2Foidc%2Fcallback&response_type=code&scope=openid&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256' || true)
  [[ "$disabled_code" =~ ^(000|502|503)$ ]] || break
  sleep 1
done
[[ "$disabled_code" =~ ^(400|401|403|404)$ ]] || { echo "disabled auth unexpected status $disabled_code"; exit 1; }
! grep -Eqi 'name="password"|^location: .*code=' "$D/disabled-body" "$D/disabled-headers"
printf '%s\n' 'actual Keycloak package starts on isolated PG16, base realm and client disabled, actual auth denied'
docker rm -f -v "$FRONT" "$EDGE" "$IDP" "$DB" >/dev/null
new_pg
# Separate fresh identity database with synthetic account and credentials only.
start_idp railway-env --mount "type=bind,source=$D/runtime/fixture-realm.json,target=/opt/keycloak/data/import/smarton-customers-realm.json,readonly"
wait_flags 't|t'
[[ "$(docker inspect "$IDP" --format '{{json .HostConfig.PortBindings}}')" =~ ^(null|\{\})$ ]]
start_edge railway-env
wait_status 200
for f in activation-scope.txt identity-db-password identity-db-ca.pem issuer-tls-cert.pem issuer-tls-key.pem; do
  [[ "$(docker exec "$IDP" stat -c '%u:%g:%a:%h' "/run/smarton-customer-idp/$f")" == 1000:0:400:1 ]]
done
for f in activation-scope.txt issuer-ca.pem; do
  [[ "$(docker exec "$EDGE" stat -c '%u:%g:%a:%h' "/run/smarton-customer-idp-edge/$f")" == 101:101:400:1 ]]
done
printf '%s\n' '{"actualRailwayStyleIdpAndEdgeSecretMaterialization":true,"actualIndependentPrivateFileInventory":true,"actualManagedService":false}'
edge_status(){ curl -q --noproxy '*' --resolve identity.smarton.4you-tech.com:443:127.0.0.1 --cacert "$D/front.pem" -s --max-time 8 -o /dev/null -w '%{http_code}' "$@"; }
public=https://identity.smarton.4you-tech.com
[[ "$(edge_status "$public/admin/")" == 404 ]]
[[ "$(edge_status "$public/realms/master/.well-known/openid-configuration")" == 404 ]]
[[ "$(edge_status "$public/realms/smarton-customers/account/")" == 404 ]]
[[ "$(edge_status "$public/realms/smarton-customers/protocol/openid-connect/auth?client_id=account-console")" == 403 ]]
[[ "$(edge_status -H 'Host: owner.example.invalid' "$public/realms/smarton-customers/protocol/openid-connect/certs")" == 421 ]]
# New dedicated edge with an incorrect trust root fails TLS closed before
# HTTP disclosure. CI-only loopback port, never enabled in production.
docker create --name "$BAD" --network "$FRONTNET" --publish 127.0.0.1:18080:8080 --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges \
  -e SMARTON_CUSTOMER_IDP_EDGE_ENABLE=1 -e SMARTON_CUSTOMER_IDP_EDGE_APPROVAL_SHA256="$EDGE_SHA" \
  --mount "type=bind,source=$D/bad-edge,target=/run/smarton-customer-idp-edge,readonly" "$EDGEIMG" >/dev/null
docker network connect "$NET" "$BAD"
docker start "$BAD" >/dev/null
bad_status=''
for _ in $(seq 1 15); do bad_status=$(curl -q --noproxy '*' -s --max-time 5 -H 'Host: identity.smarton.4you-tech.com' -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/realms/smarton-customers/protocol/openid-connect/certs || true); [[ "$bad_status" == 502 ]] && break; sleep 1; done
[[ "$bad_status" == 502 ]]
docker rm -f "$BAD" >/dev/null
printf '%s\n' '{"actualIsolatedIdentityEdge":true,"issuerPrivateTLS":true,"adminMasterAccountDenied":true,"wrongClientAndHostDenied":true,"wrongPrivateTrustDenied":true,"managedRailwayIngress":false}'
# Actual JDBC uses TLS and a separate database; no plaintext connections from the issuer.
docker exec -u postgres "$DB" psql -U smarton_idp_ci_admin -d postgres -At -v ON_ERROR_STOP=1 -c "SELECT count(*)>0 AND bool_and(s.ssl) FROM pg_stat_activity a JOIN pg_stat_ssl s USING(pid) WHERE a.datname='smarton_customer_identity' AND a.client_addr IS NOT NULL" | grep -Fx t
if [[ "${SMARTON_NATIVE_GA4_COMBINED_CI:-}" == yes ]]; then
  SMARTON_CUSTOMER_NATIVE_GA4_PAIR_DISPOSABLE_ONLY=1 PYTHONPATH=. python -B tests/deploy/railway_customer_native_ga4_pair_ci.py smarton-customer-vault-db-test smarton-customer-vault-app-test smarton-customer-vault-key-test "$D" "$FRONT"
else
  SMARTON_CUSTOMER_NATIVE_PAIR_DISPOSABLE_ONLY=1 PYTHONPATH=. python -B tests/deploy/railway_customer_native_pair_ci.py smarton-customer-vault-db-test smarton-customer-vault-app-test smarton-customer-vault-key-test "$D" "$FRONT"
fi
printf '%s\n' '{"separateIdentityDatabase":true,"actualIdentityDatabaseTLS":true,"defaultDisabledRealm":true,"actualProductionDeployment":false,"externalProviderCalls":0}'
