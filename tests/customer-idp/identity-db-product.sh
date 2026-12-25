#!/bin/bash
# Actual independent identity DB image plus unchanged native Keycloak package.
set -euo pipefail
set +x
umask 077
[[ "${SMARTON_IDENTITY_DB_CI_DISPOSABLE:-}" == yes && "${GITHUB_REPOSITORY:-}" == kosker-07/Smarton && -n "${RUNNER_TEMP:-}" ]]
root="$RUNNER_TEMP/smarton-identity-db-product"
[[ ! -e "$root" && ! -L "$root" ]]
mkdir -m 0700 "$root"
net=smarton-idp-db-product-net; db=smarton-idp-db-product-db; client=smarton-idp-db-product-client; idp=smarton-idp-db-product-issuer
volume=smarton-idp-db-product-vol; old=smarton-idp-db-product-old
img=smarton-idp-db-product:exact; idpimg=smarton-idp-product:exact
pg=postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
host=smarton-customer-idp-db.railway.internal
for n in "$db" "$client" "$idp"; do ! docker inspect "$n" >/dev/null 2>&1; done
! docker network inspect "$net" >/dev/null 2>&1
for v in "$volume" "$old"; do ! docker volume inspect "$v" >/dev/null 2>&1; done
cleanup(){ docker rm -f "$idp" "$client" "$db" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; docker volume rm "$volume" "$old" >/dev/null 2>&1 || true; sudo -n rm -rf -- "$root"; }
trap cleanup EXIT
check(){ printf 'IDP_DB_CHECK %s\n' "$1"; }
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=fixture-identity-db-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$root/ca.key" -out "$root/ca.pem" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=fixture-wrong-ca -addext basicConstraints=critical,CA:TRUE -keyout "$root/wrong.key" -out "$root/wrong.pem" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -subj "/CN=$host" -keyout "$root/server.key" -out "$root/server.csr" >/dev/null 2>&1
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'extendedKeyUsage=serverAuth' "subjectAltName=DNS:$host" > "$root/server.ext"
openssl x509 -req -in "$root/server.csr" -CA "$root/ca.pem" -CAkey "$root/ca.key" -CAcreateserial -days 1 -extfile "$root/server.ext" -out "$root/server.crt" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=identity.smarton.4you-tech.com -addext subjectAltName=DNS:identity.smarton.4you-tech.com -keyout "$root/issuer.key" -out "$root/issuer.pem" >/dev/null 2>&1
pw=$(openssl rand -hex 32); printf '%s\n' "$pw" > "$root/identity-password"
mkdir -m 0700 "$root/client"
cp "$root/ca.pem" "$root/wrong.pem" "$root/client/"
printf '*:5432:*:smarton_identity:%s\n*:5432:*:smarton_identity_admin:%s\n' "$pw" "$pw" > "$root/client/passfile"
printf '*:5432:*:smarton_identity:%s\n' "$(openssl rand -hex 32)" > "$root/client/invalidpass"
for phase in bootstrap runtime; do
 { printf 'SMARTON_IDENTITY_DB_ENABLE=1\nSMARTON_IDENTITY_DB_FRESH_CLUSTER=1\nSMARTON_IDENTITY_DB_HOST=%s\nSMARTON_IDENTITY_DB_PHASE=%s\n' "$host" "$phase"
   printf 'SMARTON_IDENTITY_DB_SERVER_CA_B64=%s\n' "$(base64 -w0 "$root/ca.pem")"
   printf 'SMARTON_IDENTITY_DB_SERVER_CERT_B64=%s\n' "$(base64 -w0 "$root/server.crt")"
   printf 'SMARTON_IDENTITY_DB_SERVER_KEY_B64=%s\n' "$(base64 -w0 "$root/server.key")"
   if [[ "$phase" == bootstrap ]]; then printf 'SMARTON_IDENTITY_DB_PASSWORD=%s\n' "$pw"; else printf 'SMARTON_IDENTITY_DB_RUNTIME_APPROVED=1\n'; fi
 } > "$root/$phase.env"
done
unset pw
sudo install -d -o 0 -g 0 -m 0750 "$root/idp"
for pair in 'identity-db-password:identity-password' 'identity-db-ca.pem:ca.pem' 'issuer-tls-cert.pem:issuer.pem' 'issuer-tls-key.pem:issuer.key'; do sudo install -o 0 -g 0 -m 0440 "$root/${pair#*:}" "$root/idp/${pair%%:*}"; done
sudo install -o 0 -g 0 -m 0440 deploy/smarton/customer-idp/activation-scope.txt "$root/idp/activation-scope.txt"
scope=$(sha256sum deploy/smarton/customer-idp/activation-scope.txt); scope=${scope%% *}
docker build -q -f deploy/smarton/Dockerfile.railway-postgres-customer-idp -t "$img" .
docker build -q -f deploy/smarton/customer-idp/Dockerfile -t "$idpimg" deploy/smarton/customer-idp
check actual_two_images_built
held(){ local code=0; docker run --rm --network none "$@" >/dev/null 2>&1 || code=$?; [[ "$code" == 78 ]]; }
held "$img"; check default_off
held --user 65534:65534 --env-file "$root/bootstrap.env" "$img"; check nonroot_entry_denied
held --env-file "$root/bootstrap.env" -e SMARTON_IDENTITY_DB_HOST=smarton-db.railway.internal "$img"; check wrong_host_denied
held --env-file "$root/runtime.env" -e SMARTON_IDENTITY_DB_RUNTIME_APPROVED=0 "$img"; check runtime_approval_required
docker volume create "$old" >/dev/null
docker run --rm --network none -v "$old":/v --entrypoint /bin/sh "$pg" -c 'printf 5 >/v/.smarton-mtls-phase; chmod 400 /v/.smarton-mtls-phase'
held --env-file "$root/bootstrap.env" -v "$old":/var/lib/postgresql/data "$img"
docker run --rm --network none -v "$old":/v:ro --entrypoint /bin/sh "$pg" -c 'test "$(cat /v/.smarton-mtls-phase)" = 5; test ! -e /v/.smarton-customer-idp-db-phase'
check owner_volume_denied_unchanged
docker network create --internal "$net" >/dev/null; docker volume create "$volume" >/dev/null
docker run -d --name "$client" --network "$net" --mount "type=bind,source=$root/client,target=/fixtures,readonly" --entrypoint sleep "$pg" infinity >/dev/null
start_db(){ docker run -d --name "$db" --network "$net" --network-alias "$host" --env-file "$root/$1.env" -v "$volume":/var/lib/postgresql/data "$img" >/dev/null; }
wait_boot(){ for _ in $(seq 1 90); do
 [[ "$(docker inspect "$db" --format '{{.State.Running}}')" == true ]] || { docker logs --tail 6 "$db"; return 1; }
 if docker exec "$db" sh -ec 'test "$(cat /proc/1/comm)" = postgres && pg_isready -h /run/smarton-customer-idp-db/socket -U smarton_identity_admin -d postgres' >/dev/null 2>&1; then return; fi; sleep 1; done; return 1; }
local_admin(){ docker exec -u postgres "$db" psql -XAtw -h /run/smarton-customer-idp-db/socket -U smarton_identity_admin -d postgres -v ON_ERROR_STOP=1 -c "$1"; }
query(){ local role="$1" database="$2" ssl="$3" ca="$4" pass="$5" sql="$6" target="${7:-$host}"
 docker exec -e PGPASSFILE="/fixtures/$pass" "$client" psql -XAtw -v ON_ERROR_STOP=1 "host=$target port=5432 dbname=$database user=$role sslmode=$ssl sslrootcert=/fixtures/$ca connect_timeout=3" -c "$sql"; }
deny(){ if "$@" >/dev/null 2>&1; then return 1; fi; }
start_db bootstrap; wait_boot
deny docker exec "$client" pg_isready -h "$host" -t 2; check bootstrap_tcp_closed
[[ "$(local_admin 'SELECT current_user,inet_client_addr() IS NULL')" == 'smarton_identity_admin|t' ]]; check bootstrap_exact_local_peer
deny docker exec -u root "$db" psql -XAtw -h /run/smarton-customer-idp-db/socket -U smarton_identity_admin -d postgres -c 'SELECT 1'; check root_peer_denied
[[ "$(local_admin "SELECT current_setting('server_version_num')::int/10000=16 AND rolpassword IS NULL FROM pg_authid WHERE rolname='smarton_identity_admin'")" == t ]]; check admin_password_retired
docker rm -f "$db" >/dev/null
start_db runtime
for _ in $(seq 1 90); do
 [[ "$(docker inspect "$db" --format '{{.State.Running}}')" == true ]] || { docker logs --tail 6 "$db"; exit 1; }
 if [[ "$(query smarton_identity smarton_customer_identity verify-full ca.pem passfile 'SELECT current_user' 2>/dev/null || true)" == smarton_identity ]]; then break; fi; sleep 1
done
[[ "$(query smarton_identity smarton_customer_identity verify-full ca.pem passfile "SELECT current_user,current_database(),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()")" == 'smarton_identity|smarton_customer_identity|t' ]]; check runtime_verified_identity_tls
[[ "$(docker inspect "$db" --format '{{json .HostConfig.PortBindings}}')" =~ ^(null|\{\})$ ]]; check no_public_database_port
deny local_admin 'SELECT 1'; check runtime_local_admin_denied
deny query smarton_identity_admin smarton_customer_identity verify-full ca.pem passfile 'SELECT 1'; check network_admin_denied
deny query smarton_identity postgres verify-full ca.pem passfile 'SELECT 1'; check identity_other_db_denied
deny query smarton_identity smarton_customer_identity disable ca.pem passfile 'SELECT 1'; check plaintext_denied
deny query smarton_identity smarton_customer_identity verify-full wrong.pem passfile 'SELECT 1'; check wrong_ca_denied
deny query smarton_identity smarton_customer_identity verify-full ca.pem invalidpass 'SELECT 1'; check wrong_password_denied
deny query smarton_identity smarton_customer_identity verify-full ca.pem passfile 'SELECT 1' "$db"; check wrong_hostname_denied
[[ "$(query smarton_identity smarton_customer_identity verify-full ca.pem passfile "SELECT NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication OR rolinherit) FROM pg_roles WHERE rolname=current_user")" == t ]]; check identity_no_cluster_privilege
start_idp(){ docker run -d --name "$idp" --network "$net" --cap-drop ALL --security-opt no-new-privileges -e SMARTON_CUSTOMER_IDP_ENABLE=1 -e SMARTON_CUSTOMER_IDP_APPROVAL_SHA256="$scope" --mount "type=bind,source=$root/idp,target=/run/smarton-customer-idp,readonly" "$idpimg" >/dev/null; }
realm(){ query smarton_identity smarton_customer_identity verify-full ca.pem passfile "SELECT r.id,r.enabled,c.enabled FROM realm r JOIN client c ON c.realm_id=r.id WHERE r.name='smarton-customers' AND c.client_id='smarton-customer-panel'"; }
wait_realm(){ local result=''; for _ in $(seq 1 100); do
 [[ "$(docker inspect "$idp" --format '{{.State.Running}}')" == true ]] || return 1
 result=$(realm 2>/dev/null || true); [[ "$result" == *'|f|f' ]] && { printf '%s' "$result"; return; }; sleep 2
done; return 1; }
start_idp
first=$(wait_realm); [[ -n "$first" ]]; check actual_keycloak_disabled_realm_import
[[ "$(query smarton_identity smarton_customer_identity verify-full ca.pem passfile "SELECT count(*)>1 AND bool_and(s.ssl) FROM pg_stat_activity a JOIN pg_stat_ssl s USING(pid) WHERE a.datname=current_database() AND a.usename=current_user AND a.client_addr IS NOT NULL")" == t ]]; check actual_jdbc_verified_tls
[[ "$(docker inspect "$idp" --format '{{json .HostConfig.PortBindings}}')" =~ ^(null|\{\})$ ]]; check no_public_issuer_port
docker rm -f "$idp" "$db" >/dev/null
held --env-file "$root/bootstrap.env" -v "$volume":/var/lib/postgresql/data "$img"; check runtime_downgrade_refused
start_db runtime
for _ in $(seq 1 90); do
 [[ "$(docker inspect "$db" --format '{{.State.Running}}')" == true ]] || { docker logs --tail 6 "$db"; exit 1; }
 [[ "$(query smarton_identity smarton_customer_identity verify-full ca.pem passfile 'SELECT current_user' 2>/dev/null || true)" == smarton_identity ]] && break; sleep 1
done
[[ "$(realm)" == "$first" ]]; check identity_database_restart_persisted
start_idp; [[ "$(wait_realm)" == "$first" ]]; check actual_keycloak_restart_same_realm
printf '%s\n' '{"actual_identity_db_product":true,"actual_keycloak_product":true,"verified_tls":true,"real_customer_login":false,"production":false,"external_calls":0}'
