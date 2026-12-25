#!/bin/bash
set -euo pipefail
umask 077
[[ "${SMARTON_CUSTOMER_IDP_CI_DISPOSABLE:-}" == yes && "${GITHUB_REPOSITORY:-}" == kosker-07/Smarton && -n "${RUNNER_TEMP:-}" ]]
D="$RUNNER_TEMP/smarton-customer-idp-fixture"
NET=smarton-customer-idp-review-ci; DB=smarton-customer-idp-review-pg; IDP=smarton-customer-idp-review-issuer; IMG=smarton-customer-idp-review:exact
[[ ! -e "$D" && ! -L "$D" ]]
for n in "$DB" "$IDP"; do ! docker inspect "$n" >/dev/null 2>&1; done
! docker network inspect "$NET" >/dev/null 2>&1
cleanup(){ docker rm -f -v "$IDP" "$DB" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; sudo -n rm -rf -- "$D"; }
trap cleanup EXIT
python tests/customer-idp/prepare.py "$D"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=identity.smarton.4you-tech.com -addext subjectAltName=DNS:identity.smarton.4you-tech.com -keyout "$D/issuer.key" -out "$D/issuer.pem" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=smarton-customer-idp-db.railway.internal -addext subjectAltName=DNS:smarton-customer-idp-db.railway.internal -keyout "$D/db.key" -out "$D/db.pem" >/dev/null 2>&1
sudo install -d -o 0 -g 0 -m 0750 "$D/runtime"
for item in 'identity-db-password:db-password' 'identity-db-ca.pem:db.pem' 'issuer-tls-cert.pem:issuer.pem' 'issuer-tls-key.pem:issuer.key'; do sudo install -m 0440 -o 0 -g 0 "$D/${item#*:}" "$D/runtime/${item%%:*}"; done
sudo install -m 0440 -o 0 -g 0 deploy/smarton/customer-idp/activation-scope.txt "$D/runtime/activation-scope.txt"
sudo install -m 0440 -o 0 -g 0 "$D/fixture-realm.json" "$D/runtime/fixture-realm.json"
SCOPE_SHA=$(sha256sum deploy/smarton/customer-idp/activation-scope.txt); SCOPE_SHA=${SCOPE_SHA%% *}
docker build -q --file deploy/smarton/customer-idp/Dockerfile --tag "$IMG" deploy/smarton/customer-idp
[[ "$(docker image inspect "$IMG" --format '{{.Config.User}}')" == 1000:0 ]]
held(){ local code=0; docker run --rm --network none "$@" >/dev/null 2>&1 || code=$?; [[ "$code" == 78 ]]; }
held "$IMG"
held --user 0:0 -e SMARTON_CUSTOMER_IDP_ENABLE=1 "$IMG"
held -e SMARTON_CUSTOMER_IDP_ENABLE=1 -e SMARTON_CUSTOMER_IDP_APPROVAL_SHA256="$SCOPE_SHA" "$IMG"
held -e SMARTON_CUSTOMER_IDP_ENABLE=1 -e SMARTON_CUSTOMER_IDP_APPROVAL_SHA256="$(printf '0%.0s' {1..64})" --mount "type=bind,source=$D/runtime,target=/run/smarton-customer-idp,readonly" "$IMG"
printf '%s\n' 'customer IdP exact image default-off, root, missing secure mount, wrong scope denied'
# All identity protocol traffic stays in the fixture. Public name strictly loopback.
printf '%s\n' '127.0.0.1 identity.smarton.4you-tech.com' | sudo tee -a /etc/hosts >/dev/null
getent ahostsv4 identity.smarton.4you-tech.com | awk '{print $1}' | sort -u | grep -Fx 127.0.0.1 >/dev/null
docker network create --internal "$NET" >/dev/null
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
  docker run -d --name "$IDP" --network "$NET" --cap-drop ALL --security-opt no-new-privileges --publish 127.0.0.1:443:8443 \
    -e SMARTON_CUSTOMER_IDP_ENABLE=1 -e SMARTON_CUSTOMER_IDP_APPROVAL_SHA256="$SCOPE_SHA" \
    --mount "type=bind,source=$D/runtime,target=/run/smarton-customer-idp,readonly" "$@" "$IMG" >/dev/null
}
wait_status(){
  local wanted="$1" code
  for _ in $(seq 1 90); do
    [[ "$(docker inspect "$IDP" --format '{{.State.Running}}')" == true ]] || { docker logs --tail 35 "$IDP"; return 1; }
    code=$(curl -q --noproxy '*' --resolve identity.smarton.4you-tech.com:443:127.0.0.1 --cacert "$D/issuer.pem" --max-time 3 -s -o /dev/null -w '%{http_code}' https://identity.smarton.4you-tech.com/realms/smarton-customers/.well-known/openid-configuration || true)
    if [[ "$wanted" == disabled && "$code" =~ ^(400|404)$ ]]; then
      curl -q --noproxy '*' --resolve identity.smarton.4you-tech.com:443:127.0.0.1 --cacert "$D/issuer.pem" --max-time 3 -s https://identity.smarton.4you-tech.com/realms/smarton-customers/.well-known/openid-configuration | grep -qi 'realm.*not enabled' && return
    elif [[ "$code" == "$wanted" ]]; then return
    fi
    sleep 2
  done
  docker logs --tail 35 "$IDP"; return 1
}
new_pg
start_idp
# Built-in production realm is disabled, only fixture startup evidence.
wait_status disabled
printf '%s\n' 'actual Keycloak package starts on isolated PG16, base realm disabled'
docker rm -f -v "$IDP" "$DB" >/dev/null
new_pg
# A second fresh throwaway identity database uses the exact same realm config,
# plus only synthetic account + secret + enablement. Not mounted in real runtime.
start_idp --mount "type=bind,source=$D/runtime/fixture-realm.json,target=/opt/keycloak/data/import/smarton-customers-realm.json,readonly"
wait_status 200
# Actual JDBC uses TLS and a separate database; no plaintext connections from the issuer.
docker exec -u postgres "$DB" psql -U smarton_idp_ci_admin -d postgres -At -v ON_ERROR_STOP=1 -c "SELECT count(*)>0 AND bool_and(s.ssl) FROM pg_stat_activity a JOIN pg_stat_ssl s USING(pid) WHERE a.datname='smarton_customer_identity' AND a.client_addr IS NOT NULL" | grep -Fx t
PYTHONPATH=. python tests/customer-idp/protocol.py "$D"
printf '%s\n' '{"separateIdentityDatabase":true,"actualIdentityDatabaseTLS":true,"defaultDisabledRealm":true,"actualProductionDeployment":false,"externalProviderCalls":0}'
