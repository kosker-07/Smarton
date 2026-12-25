#!/bin/sh
# Customer-only fresh cluster; no owner-volume adoption, remote migration or worker credentials.
set -eu
set +x
set -o pipefail
umask 077
fail(){ printf '%s [stage=%s]\n' 'SMARTon separate customer PostgreSQL configuration rejected' "$1" >&2; exit 1; }
phase=${SMARTON_CUSTOMER_PG_PHASE:-}
case "$phase" in
 bootstrap) roles=''; phase_id=1; listener='' ;;
 migrate) roles=''; phase_id=2; listener='' ;;
 runtime) roles='a13_customer_reader browser_session_runtime connector_audit connector_reader customer_budget_reader customer_strategy_requester ga4_customer_reader ga4_report_reader gm_customer_draft_reader gm_final_status_reader gm_readiness_reader oidc_challenge_runtime profile_reader queue_reviewer queue_runtime session_issuer session_resolver session_revoker snapshot_reader'; phase_id=3; listener='*' ;;
 *) fail phase ;;
esac
[ "${SMARTON_CUSTOMER_PG_ENABLE:-}" = 1 ] && [ "${SMARTON_CUSTOMER_PG_FRESH_CLUSTER:-}" = 1 ] || fail enable-fresh-cluster
[ "${SMARTON_CUSTOMER_DB_HOST:-}" = smarton-customer-db.railway.internal ] || fail private-host
# Read NUL-delimited environment with the previously CI-verified ash builtin.
# No external process parses or inherits the secret values during scanning.
seen="|"; required_names=0
exec 3</proc/$$/environ || fail env-open
while :; do
 item=''
 if IFS= read -r -d '' item <&3; then
  [ -n "$item" ] || fail env-empty-entry
 else
  [ -z "$item" ] || fail env-unterminated
  break
 fi
 case "$item" in *=*) name=${item%%=*} ;; *) fail env-missing-equals ;; esac
 case "$name" in ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) fail env-name-shape ;; esac
 case "$seen" in *"|$name|"*) fail env-duplicate ;; esac
 seen="$seen$name|"
 case "$name" in
 PGDATA|PG_VERSION|PG_MAJOR|PG_SHA256) ;;
 PG*|POSTGRES_*|DATABASE_*|OPENAI_*|DEEPSEEK_*|HIGGSFIELD_*|LD_PRELOAD|LD_LIBRARY_PATH|BASH_ENV|ENV) fail env-forbidden-prefix ;;
 SMARTON_CUSTOMER_DB_ADMIN_PASSWORD)
  [ "$phase" = bootstrap ] || fail env-admin-retired
  required_names=$((required_names+1)) ;;
 SMARTON_CUSTOMER_PG_RUNTIME_APPROVED)
  [ "$phase" = runtime ] && [ "${SMARTON_CUSTOMER_PG_RUNTIME_APPROVED:-}" = 1 ] || fail runtime-approval
  required_names=$((required_names+1)) ;;
 SMARTON_CUSTOMER_PG_ENABLE|SMARTON_CUSTOMER_PG_FRESH_CLUSTER|SMARTON_CUSTOMER_PG_PHASE|SMARTON_CUSTOMER_DB_HOST|SMARTON_CUSTOMER_DB_SERVER_CA_B64|SMARTON_CUSTOMER_DB_SERVER_CERT_B64|SMARTON_CUSTOMER_DB_SERVER_KEY_B64|SMARTON_CUSTOMER_DB_CLIENT_CA_B64|SMARTON_CUSTOMER_DB_CLIENT_CRL_B64) required_names=$((required_names+1)) ;;
 SMARTON_*) fail env-unexpected-smarton ;;
 esac
 unset item
done
exec 3<&-
unset item name seen
case "$phase" in
 bootstrap|runtime) [ "$required_names" -eq 10 ] || fail env-phase-count ;;
 migrate) [ "$required_names" -eq 9 ] || fail env-phase-count ;;
esac
# Direct checks also reject empty overrides, independent of the inventory.
[ "${POSTGRES_PASSWORD+x}" != x ] && [ "${POSTGRES_PASSWORD_FILE+x}" != x ] && [ "${POSTGRES_HOST_AUTH_METHOD+x}" != x ] && [ "${POSTGRES_INITDB_WALDIR+x}" != x ] && [ "${PGPORT+x}" != x ] && [ "${PGOPTIONS+x}" != x ] || fail env-explicit-overrides
case "${PGDATA:-/var/lib/postgresql/data}" in /var/lib/postgresql/data|/var/lib/postgresql/data/pgdata) ;; *) fail image-pgdata ;; esac
[ "${PG_MAJOR:-16}" = 16 ] && [ "${PG_VERSION:-16.16}" = 16.16 ] || fail image-version
[ "${PG_SHA256+x}" != x ] || printf '%s\n' "$PG_SHA256" | grep -Eq '^[a-f0-9]{64}$' || fail image-sha-shape
unset pw cert key sca cca crl
pw=""
[ "$phase" != bootstrap ] || pw=${SMARTON_CUSTOMER_DB_ADMIN_PASSWORD:-}
cert=${SMARTON_CUSTOMER_DB_SERVER_CERT_B64:-}
key=${SMARTON_CUSTOMER_DB_SERVER_KEY_B64:-}
sca=${SMARTON_CUSTOMER_DB_SERVER_CA_B64:-}
cca=${SMARTON_CUSTOMER_DB_CLIENT_CA_B64:-}
crl=${SMARTON_CUSTOMER_DB_CLIENT_CRL_B64:-}
unset SMARTON_CUSTOMER_DB_ADMIN_PASSWORD SMARTON_CUSTOMER_DB_SERVER_CERT_B64 SMARTON_CUSTOMER_DB_SERVER_KEY_B64 SMARTON_CUSTOMER_DB_SERVER_CA_B64 SMARTON_CUSTOMER_DB_CLIENT_CA_B64 SMARTON_CUSTOMER_DB_CLIENT_CRL_B64
if [ "$phase" = bootstrap ]; then
 case "$pw" in *[!A-Za-z0-9]*) fail password-shape ;; esac
 [ "${#pw}" -ge 32 ] && [ "${#pw}" -le 128 ] || fail password-length
fi
for value in "$cert" "$key" "$sca" "$cca" "$crl"; do
 [ "${#value}" -ge 12 ] && [ "${#value}" -le 65536 ] || fail pki-b64-length
 case "$value" in *[!A-Za-z0-9+/=]*) fail pki-b64-shape ;; esac
done
unset value
[ -d /run ] && [ ! -L /run ] || fail run-dir
# Immutable container restart accepts only exact same phase inputs; no rotation
# or file overwrite in-place. Redeploy the container for a reviewed rotation.
root=/run/smarton-customer-mtls
if [ "$phase" != bootstrap ]; then
 for residue in "$root/admin-password" /run/secrets/db-admin-password; do
  [ ! -e "$residue" ] && [ ! -L "$residue" ] || fail admin-residue
 done
fi
if [ -e "$root" ] || [ -L "$root" ]; then
 [ -d "$root" ] && [ ! -L "$root" ] && [ "$(stat -c '%u:%a' "$root")" = 0:711 ] || fail run-root-restart-permissions
 existing=1
else install -d -m 0700 "$root"; existing=0; fi
put(){
 out="$root/$1"
 if [ "$existing" = 1 ]; then
  [ -f "$out" ] && [ ! -L "$out" ] || fail run-existing-file
  printf '%s' "$2" | base64 -d | cmp -s - "$out" || fail run-existing-file-mismatch
 else printf '%s' "$2" | base64 -d >"$out" || fail run-file-base64-decode; fi
}
put server.crt "$cert"; put server.key "$key"; put server-ca.pem "$sca"; put client-ca.pem "$cca"; put client-crl.pem "$crl"
unset cert key sca cca crl
# Single certificate per CA, no mixed trust bundles. SHA comparison over DER,
# not textual PEM. CRL signature+freshness enforced by openssl/PG handshake.
for ca in server-ca.pem client-ca.pem server.crt; do
 [ "$(grep -c '^-----BEGIN CERTIFICATE-----$' "$root/$ca")" = 1 ] || fail cert-pem-begin
 [ "$(grep -c '^-----END CERTIFICATE-----$' "$root/$ca")" = 1 ] || fail cert-pem-end
 openssl x509 -in "$root/$ca" -checkend 0 -noout >/dev/null 2>&1 || fail cert-validity
 ! grep -q 'PRIVATE KEY' "$root/$ca" || fail cert-embedded-key
 if [ "$ca" != server.crt ]; then openssl x509 -in "$root/$ca" -noout -ext basicConstraints | grep -q 'CA:TRUE' || fail ca-basic-constraints; fi
done
server_fp=$(openssl x509 -in "$root/server-ca.pem" -outform DER | sha256sum | cut -d ' ' -f1) || fail server-ca-der
client_fp=$(openssl x509 -in "$root/client-ca.pem" -outform DER | sha256sum | cut -d ' ' -f1) || fail client-ca-der
[ "$server_fp" != "$client_fp" ] || fail distinct-ca-der
server_spki=$(openssl x509 -in "$root/server-ca.pem" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d ' ' -f1) || fail server-ca-spki
client_spki=$(openssl x509 -in "$root/client-ca.pem" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d ' ' -f1) || fail client-ca-spki
[ "$server_spki" != "$client_spki" ] || fail distinct-ca-spki
openssl verify -purpose sslserver -CAfile "$root/server-ca.pem" -verify_hostname smarton-customer-db.railway.internal "$root/server.crt" >/dev/null 2>&1 || fail server-chain-hostname
san=$(openssl x509 -in "$root/server.crt" -noout -ext subjectAltName | tail -n +2 | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//') || fail server-san-read
[ "$san" = 'DNS:smarton-customer-db.railway.internal' ] || fail server-san-exact
eku=$(openssl x509 -in "$root/server.crt" -noout -ext extendedKeyUsage | tail -n +2 | sed 's/^[[:space:]]*//;s/[[:space:]]*$//') || fail server-eku-read
[ "$eku" = 'TLS Web Server Authentication' ] || fail server-eku-exact
openssl x509 -in "$root/server.crt" -noout -ext basicConstraints | grep -q 'CA:FALSE' || fail server-basic-constraints
[ "$(grep -c '^-----BEGIN X509 CRL-----$' "$root/client-crl.pem")" = 1 ] && [ "$(grep -c '^-----END X509 CRL-----$' "$root/client-crl.pem")" = 1 ] || fail crl-pem-boundary
! grep -q 'PRIVATE KEY' "$root/client-crl.pem" || fail crl-embedded-key
openssl crl -in "$root/client-crl.pem" -verify -CAfile "$root/client-ca.pem" -noout >/dev/null 2>&1 || fail crl-signature
next=$(openssl crl -in "$root/client-crl.pem" -nextupdate -dateopt iso_8601 -noout | sed 's/^nextUpdate=//;s/Z$//') || fail crl-next-read
last=$(openssl crl -in "$root/client-crl.pem" -lastupdate -dateopt iso_8601 -noout | sed 's/^lastUpdate=//;s/Z$//') || fail crl-last-read
next_epoch=$(date -u -d "$next" +%s) || fail crl-next-parse
last_epoch=$(date -u -d "$last" +%s) || fail crl-last-parse
now_epoch=$(date -u +%s)
[ "$last_epoch" -le "$now_epoch" ] && [ "$next_epoch" -gt "$now_epoch" ] || fail crl-freshness
cert_pub=$(openssl x509 -in "$root/server.crt" -pubkey -noout | sha256sum) || fail server-public-key-read
key_pub=$(openssl pkey -in "$root/server.key" -pubout | sha256sum) || fail server-private-key-read
[ "$cert_pub" = "$key_pub" ] || fail server-key-pair
if [ "$phase" = bootstrap ]; then
 if [ "$existing" = 1 ]; then
  [ -f "$root/admin-password" ] && [ ! -L "$root/admin-password" ] || fail admin-existing-file
  printf '%s' "$pw" | cmp -s - "$root/admin-password" || fail admin-existing-file-mismatch
 else printf '%s' "$pw" >"$root/admin-password"; fi
 chown postgres:postgres "$root/admin-password"; chmod 0400 "$root/admin-password"
 export POSTGRES_PASSWORD_FILE="$root/admin-password"
fi
unset pw
# ACL is exact phase role + client cert identity + SCRAM and private transport
# class. Private mesh isolation/no public DB domain or TCP proxy separately
# verified by deploy operator; address alone is NOT authorization.
{
 case "$phase" in
  bootstrap) printf '%s\n' 'local all smarton_admin peer map=customer_bootstrap' ;;
  migrate) printf '%s\n' 'local smarton snapshot_owner peer map=customer_migration' ;;
 esac
 printf '%s\n' 'local all all reject' 'hostnossl all all 0.0.0.0/0 reject' 'hostnossl all all ::/0 reject'
 for role in $roles; do
  for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7; do
   printf 'hostssl smarton %s %s scram-sha-256 clientcert=verify-full clientname=CN\n' "$role" "$net"
  done
 done
 printf '%s\n' 'host all all 0.0.0.0/0 reject' 'host all all ::/0 reject'
} >"$root/hba.generated"
case "$phase" in
 bootstrap) printf '%s\n' 'customer_bootstrap postgres smarton_admin' ;;
 migrate) printf '%s\n' 'customer_migration postgres snapshot_owner' ;;
 runtime) : ;;
esac >"$root/ident.generated"
for file in pg_hba pg_ident; do
 case "$file" in pg_hba) generated=hba ;; pg_ident) generated=ident ;; esac
 if [ "$existing" = 1 ]; then
  [ -f "$root/$file.conf" ] && [ ! -L "$root/$file.conf" ] && cmp -s "$root/$generated.generated" "$root/$file.conf" || fail auth-existing-file-mismatch
  rm "$root/$generated.generated"
 else mv "$root/$generated.generated" "$root/$file.conf"; fi
done
chown postgres:postgres "$root/server.key"; chmod 0600 "$root/server.key"
chmod 0444 "$root/server.crt" "$root/server-ca.pem" "$root/client-ca.pem" "$root/client-crl.pem" "$root/pg_hba.conf" "$root/pg_ident.conf"; chmod 0711 "$root"
# Dedicated persisted subdirectory. Never delete or use a different mount.
volume=/var/lib/postgresql/data
data="$volume/pgdata"; marker="$volume/.smarton-customer-mtls-phase"
[ -d "$volume" ] && [ ! -L "$volume" ] && [ ! -L "$data" ] && [ ! -L "$marker" ] || fail volume-path-type
# Reject old root PGDATA or any unexpected item before touching ownership
# or making a new pgdata directory. lost+found is filesystem-owned metadata.
for item in "$volume"/* "$volume"/.[!.]* "$volume"/..?*; do
 [ -e "$item" ] || [ -L "$item" ] || continue
 case "$item" in
 "$data") [ -d "$item" ] && [ ! -L "$item" ] || fail volume-data-type ;;
 "$marker") [ -f "$item" ] && [ ! -L "$item" ] || fail volume-marker-type ;;
 "$volume/lost+found") [ -d "$item" ] && [ ! -L "$item" ] || fail volume-lost-found-type; owner=$(stat -c %u "$item") || fail volume-lost-found-type; case "$owner" in 0|"$(id -u postgres)") ;; *) case "$owner" in ""|*[!0-9]*) fail volume-lost-found-type ;; esac; printf "SMARTon volume metadata numeric UID: %s\n" "$owner" >&2; fail volume-lost-found-type ;; esac; unset owner ;;
 *) fail volume-unexpected-item ;;
 esac
done
unset item
# Fresh volume only; never adopt any pre-existing or owner cluster.
if [ ! -e "$marker" ] && [ "$phase" = bootstrap ]; then
 [ ! -e "$data/PG_VERSION" ] && [ ! -L "$data/PG_VERSION" ] || fail fresh-no-pg-version
 if [ -e "$data" ]; then [ -z "$(ls -A "$data")" ] || fail fresh-pgdata-empty; fi
 chown root:root "$volume"; chmod 0711 "$volume"
fi
[ "$(stat -c %u "$volume")" = 0 ] || fail volume-parent-owner
case "$(stat -c %a "$volume")" in 700|711|755) ;; *) fail volume-parent-mode ;; esac
if [ ! -e "$data" ]; then [ "$phase" = bootstrap ] || fail volume-create-phase; install -d -o postgres -g postgres -m 0700 "$data"; fi
[ -d "$data" ] && [ "$(stat -c '%u:%a' "$data")" = "$(id -u postgres):700" ] || fail pgdata-owner-mode
if [ -e "$marker" ]; then
 [ -f "$marker" ] && [ "$(stat -c '%u:%a' "$marker")" = 0:400 ] || fail marker-owner-mode
 old=$(cat "$marker")
 case "$old" in 1|2|3) ;; *) fail marker-value ;; esac
 [ "$phase_id" -eq "$old" ] || [ "$phase_id" -eq "$((old+1))" ] || fail marker-transition
else
 [ "$phase" = bootstrap ] || fail marker-missing-phase
 [ ! -e "$data/PG_VERSION" ] && [ -z "$(ls -A "$data")" ] || fail marker-missing-fresh
fi
if [ "$phase" != bootstrap ] || [ -e "$data/PG_VERSION" ]; then
 [ -f "$data/PG_VERSION" ] && [ ! -L "$data/PG_VERSION" ] && [ "$(cat "$data/PG_VERSION")" = 16 ] || fail pg-version-file
fi
# Before admitting any network principal, inspect only the actual local
# cluster catalog over a temporary postgres-UID-only peer socket. The
# temporary server has no TCP listener and stops before the public phase.
# No passwords or catalog rows are emitted. Schema and service release
# approval remain separate gates; this is the transport role boundary.
if [ "$phase" = runtime ]; then
 check_dir=$(mktemp -d "$root/check.XXXXXX") || fail runtime-check-dir
 chmod 0700 "$check_dir"; chown postgres:postgres "$check_dir"
 printf '%s\n' 'local smarton smarton_admin peer map=customer_preflight' 'local all all reject' 'host all all 0.0.0.0/0 reject' 'host all all ::/0 reject' >"$check_dir/hba"
 printf '%s\n' 'customer_preflight postgres smarton_admin' >"$check_dir/ident"
 chmod 0444 "$check_dir/hba" "$check_dir/ident"
 if command -v gosu >/dev/null; then runas=gosu; elif command -v su-exec >/dev/null; then runas=su-exec; else fail runtime-runas; fi
 stop_check() { "$runas" postgres pg_ctl -D "$data" -w -t 20 -m fast stop >/dev/null 2>&1 || true; }
 trap stop_check EXIT
 if ! "$runas" postgres pg_ctl -D "$data" -l "$check_dir/log" -w -t 20 -o "-c listen_addresses='' -c unix_socket_directories='$check_dir' -c unix_socket_permissions=0700 -c hba_file='$check_dir/hba' -c ident_file='$check_dir/ident' -c ssl=off -c statement_timeout=5000 -c log_statement=none -c log_min_error_statement=panic -c log_parameter_max_length=0 -c log_parameter_max_length_on_error=0" start >/dev/null 2>&1; then fail runtime-check-start; fi
 # Role names are source constants, not interpolated configuration.
 names=''
 for role in $roles; do names="${names}${names:+,}'$role'"; done
 query="SELECT current_setting('server_version_num')::int/10000=16 AND count(*)=19 AND count(DISTINCT rolpassword)=19 AND bool_and(rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND rolpassword IS NOT NULL AND rolpassword LIKE 'SCRAM-SHA-256\$%' AND (rolvaliduntil IS NULL OR rolvaliduntil>clock_timestamp()) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.roleid=r.oid OR m.member=r.oid) AND has_database_privilege(r.oid,'smarton','CONNECT')) AND NOT EXISTS(SELECT 1 FROM pg_database d CROSS JOIN LATERAL aclexplode(COALESCE(d.datacl,acldefault('d',d.datdba))) a WHERE d.datname='smarton' AND a.grantee=0 AND a.privilege_type='CONNECT') FROM pg_authid r WHERE rolname IN ($names)"
 result=$("$runas" postgres psql -XAtw -v ON_ERROR_STOP=1 -h "$check_dir" -d smarton -U smarton_admin -c "$query" 2>/dev/null) || fail runtime-check-query
 [ "$result" = t ] || fail runtime-check-role-inventory
 "$runas" postgres pg_ctl -D "$data" -w -t 20 -m fast stop >/dev/null 2>&1 || fail runtime-check-stop
 trap - EXIT
 # Only the newly-created private check directory, never persisted data.
 rm -rf "$check_dir"
 unset check_dir role names query result runas
fi
# Monotonic phase marker written before enabling credentials; failed transition
# can only be retried at same phase, never silently re-enable earlier privilege.
tmp=$(mktemp "$volume/.smarton-customer-mtls-phase.XXXXXX") || fail marker-temp-create
printf '%s\n' "$phase_id" >"$tmp"; chmod 0400 "$tmp"; mv -f "$tmp" "$marker"
export POSTGRES_USER=smarton_admin POSTGRES_DB=smarton POSTGRES_INITDB_ARGS='--auth-host=scram-sha-256' PGDATA="$data"
export PATH=/deployment/bin:"$PATH"
exec /usr/local/bin/docker-entrypoint.sh postgres \
 -c ssl=on -c ssl_cert_file="$root/server.crt" -c ssl_key_file="$root/server.key" \
 -c ssl_ca_file="$root/client-ca.pem" -c ssl_crl_file="$root/client-crl.pem" -c ssl_min_protocol_version=TLSv1.2 \
 -c listen_addresses="$listener" -c hba_file="$root/pg_hba.conf" -c ident_file="$root/pg_ident.conf" -c password_encryption=scram-sha-256 \
 -c log_statement=none -c log_min_error_statement=panic -c log_parameter_max_length=0 -c log_parameter_max_length_on_error=0
