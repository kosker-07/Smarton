#!/bin/sh
# Separate Railway candidate, no raw HBA input, no network exposure provisioning.
set -eu
set +x
set -o pipefail
umask 077
fail(){ printf '%s [stage=%s]\n' 'SMARTon private mTLS PostgreSQL configuration rejected' "$1" >&2; exit 1; }
phase=${SMARTON_RAILWAY_PG_PHASE:-}
case "$phase" in
 bootstrap) roles='smarton_admin'; phase_id=1 ;;
 migrate) roles='snapshot_owner'; phase_id=2 ;;
 runtime) roles='snapshot_reader queue_runtime queue_reviewer session_resolver session_issuer session_revoker connector_reader connector_audit'; phase_id=3 ;;
 identity-runtime) roles='snapshot_reader queue_runtime queue_reviewer session_resolver session_issuer session_revoker connector_reader connector_audit oidc_challenge_runtime browser_session_runtime'; phase_id=4 ;;
 owner-runtime) roles='snapshot_reader queue_runtime queue_reviewer session_resolver session_issuer session_revoker connector_reader connector_audit owner_password_runtime'; phase_id=5 ;;
 *) fail phase ;;
esac
[ "${SMARTON_RAILWAY_PG_ENABLE:-}" = 1 ] && [ "${SMARTON_RAILWAY_PG_FRESH_OR_REVIEWED:-}" = 1 ] || fail enable-reviewed
[ "${SMARTON_RAILWAY_DB_HOST:-}" = smarton-db.railway.internal ] || fail private-host
# Read NUL-delimited environment with the previously CI-verified ash builtin.
# No external process parses or inherits the secret values during scanning.
seen="|"; required_names=0; legacy_names=0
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
 PG*|POSTGRES_*|DATABASE_*|OPENAI_*|HIGGSFIELD_*) fail env-forbidden-prefix ;;
 SMARTON_RAILWAY_DB_ADMIN_PASSWORD)
  if [ "$phase" = bootstrap ]; then required_names=$((required_names+1)); else [ "${SMARTON_RAILWAY_DB_ADMIN_PASSWORD:-}" = RETIRED_BY_MTLS_V1 ] || fail env-admin-retired; fi ;;
 SMARTON_RAILWAY_PG_DENY_ONLY|SMARTON_RAILWAY_PG_HBA_B64|SMARTON_RAILWAY_PG_HBA_SHA256) legacy_names=$((legacy_names+1)) ;;
 SMARTON_RAILWAY_PG_ADOPT_DENY_ONLY) ;;
 SMARTON_RAILWAY_PG_ENABLE|SMARTON_RAILWAY_PG_FRESH_OR_REVIEWED|SMARTON_RAILWAY_PG_PHASE|SMARTON_RAILWAY_DB_HOST|SMARTON_RAILWAY_DB_SERVER_CA_B64|SMARTON_RAILWAY_DB_SERVER_CERT_B64|SMARTON_RAILWAY_DB_SERVER_KEY_B64|SMARTON_RAILWAY_DB_CLIENT_CA_B64|SMARTON_RAILWAY_DB_CLIENT_CRL_B64) required_names=$((required_names+1)) ;;
 SMARTON_*) fail env-unexpected-smarton ;;
 esac
 unset item
done
exec 3<&-
unset item name seen
if [ "$phase" = bootstrap ]; then [ "$required_names" -eq 10 ] || fail env-bootstrap-count
else
 [ "$required_names" -eq 9 ] || fail env-other-phase-count
 [ "${SMARTON_RAILWAY_DB_ADMIN_PASSWORD+x}" != x ] || [ "${SMARTON_RAILWAY_DB_ADMIN_PASSWORD:-}" = RETIRED_BY_MTLS_V1 ] || fail env-admin-sentinel
fi
# Provider cannot delete existing variable keys. All-or-none exact tombstones
# are a migration compatibility input, never interpreted as HBA or credentials.
case "$legacy_names" in
 0) [ "${SMARTON_RAILWAY_PG_DENY_ONLY+x}" != x ] && [ "${SMARTON_RAILWAY_PG_HBA_B64+x}" != x ] && [ "${SMARTON_RAILWAY_PG_HBA_SHA256+x}" != x ] || fail legacy-inventory-absent ;;
 3) [ "${SMARTON_RAILWAY_PG_DENY_ONLY:-}" = RETIRED_BY_MTLS_V1 ] && [ "${SMARTON_RAILWAY_PG_HBA_B64:-}" = RETIRED_BY_MTLS_V1 ] && [ "${SMARTON_RAILWAY_PG_HBA_SHA256:-}" = RETIRED_BY_MTLS_V1 ] || fail legacy-tombstone-value ;;
 *) fail legacy-tombstone-count ;;
esac
unset SMARTON_RAILWAY_PG_DENY_ONLY SMARTON_RAILWAY_PG_HBA_B64 SMARTON_RAILWAY_PG_HBA_SHA256 legacy_names
# Direct checks also reject empty overrides, independent of the inventory.
[ "${POSTGRES_PASSWORD+x}" != x ] && [ "${POSTGRES_PASSWORD_FILE+x}" != x ] && [ "${POSTGRES_HOST_AUTH_METHOD+x}" != x ] && [ "${POSTGRES_INITDB_WALDIR+x}" != x ] && [ "${PGPORT+x}" != x ] && [ "${PGOPTIONS+x}" != x ] || fail env-explicit-overrides
case "${PGDATA:-/var/lib/postgresql/data}" in /var/lib/postgresql/data|/var/lib/postgresql/data/pgdata) ;; *) fail image-pgdata ;; esac
[ "${PG_MAJOR:-16}" = 16 ] && [ "${PG_VERSION:-16.16}" = 16.16 ] || fail image-version
[ "${PG_SHA256+x}" != x ] || printf '%s\n' "$PG_SHA256" | grep -Eq '^[a-f0-9]{64}$' || fail image-sha-shape
adopt=${SMARTON_RAILWAY_PG_ADOPT_DENY_ONLY:-0}
case "$adopt" in 0) ;; 1) [ "$phase" = bootstrap ] || fail adopt-phase-or-value ;; *) fail adopt-phase-or-value ;; esac
unset pw cert key sca cca crl
pw=""
[ "$phase" != bootstrap ] || pw=${SMARTON_RAILWAY_DB_ADMIN_PASSWORD:-}
cert=${SMARTON_RAILWAY_DB_SERVER_CERT_B64:-}
key=${SMARTON_RAILWAY_DB_SERVER_KEY_B64:-}
sca=${SMARTON_RAILWAY_DB_SERVER_CA_B64:-}
cca=${SMARTON_RAILWAY_DB_CLIENT_CA_B64:-}
crl=${SMARTON_RAILWAY_DB_CLIENT_CRL_B64:-}
unset SMARTON_RAILWAY_DB_ADMIN_PASSWORD SMARTON_RAILWAY_DB_SERVER_CERT_B64 SMARTON_RAILWAY_DB_SERVER_KEY_B64 SMARTON_RAILWAY_DB_SERVER_CA_B64 SMARTON_RAILWAY_DB_CLIENT_CA_B64 SMARTON_RAILWAY_DB_CLIENT_CRL_B64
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
root=/run/smarton-mtls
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
openssl verify -purpose sslserver -CAfile "$root/server-ca.pem" -verify_hostname smarton-db.railway.internal "$root/server.crt" >/dev/null 2>&1 || fail server-chain-hostname
san=$(openssl x509 -in "$root/server.crt" -noout -ext subjectAltName | tail -n +2 | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//') || fail server-san-read
[ "$san" = 'DNS:smarton-db.railway.internal' ] || fail server-san-exact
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
 [ "$phase" != bootstrap ] || printf '%s\n' 'local all smarton_admin trust'
 printf '%s\n' 'local all all reject' 'hostnossl all all 0.0.0.0/0 reject' 'hostnossl all all ::/0 reject'
 for role in $roles; do
  for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7; do
   printf 'hostssl smarton %s %s scram-sha-256 clientcert=verify-full clientname=CN\n' "$role" "$net"
  done
 done
 printf '%s\n' 'host all all 0.0.0.0/0 reject' 'host all all ::/0 reject'
} >"$root/hba.generated"
if [ "$existing" = 1 ]; then
 [ -f "$root/pg_hba.conf" ] && [ ! -L "$root/pg_hba.conf" ] && cmp -s "$root/hba.generated" "$root/pg_hba.conf" || fail hba-existing-file-mismatch
 rm "$root/hba.generated"
else mv "$root/hba.generated" "$root/pg_hba.conf"; fi
chown postgres:postgres "$root/server.key"; chmod 0600 "$root/server.key"
chmod 0444 "$root/server.crt" "$root/server-ca.pem" "$root/client-ca.pem" "$root/client-crl.pem" "$root/pg_hba.conf"; chmod 0711 "$root"
# Dedicated persisted subdirectory. Never delete or use a different mount.
volume=/var/lib/postgresql/data
data="$volume/pgdata"; marker="$volume/.smarton-mtls-phase"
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
# Adoption is explicit and only of an already initialized exact subdirectory.
if [ ! -e "$marker" ] && [ "$phase" = bootstrap ]; then
 if [ "$adopt" = 1 ]; then
  [ -f "$data/PG_VERSION" ] && [ ! -L "$data/PG_VERSION" ] && [ "$(cat "$data/PG_VERSION")" = 16 ] || fail adoption-pg-version
 else
  [ ! -e "$data/PG_VERSION" ] && [ ! -L "$data/PG_VERSION" ] || fail fresh-no-pg-version
  if [ -e "$data" ]; then [ -z "$(ls -A "$data")" ] || fail fresh-pgdata-empty; fi
 fi
fi
if [ ! -e "$marker" ] && [ "$phase" = bootstrap ]; then
 # Docker named volumes may inherit the base image directory ownership.
 # Only root owns the mount parent; postgres owns pgdata, never the marker.
 chown root:root "$volume"; chmod 0711 "$volume"
fi
[ "$(stat -c %u "$volume")" = 0 ] || fail volume-parent-owner
# Root-owned mount parent protects the phase marker from the postgres UID.
case "$(stat -c %a "$volume")" in 700|711|755) ;; *) fail volume-parent-mode ;; esac
if [ ! -e "$data" ]; then [ "$phase" = bootstrap ] || fail volume-create-phase; install -d -o postgres -g postgres -m 0700 "$data"; fi
[ -d "$data" ] && [ "$(stat -c '%u:%a' "$data")" = "$(id -u postgres):700" ] || fail pgdata-owner-mode
if [ -e "$marker" ]; then
 [ -f "$marker" ] && [ "$(stat -c '%u:%a' "$marker")" = 0:400 ] || fail marker-owner-mode
 old=$(cat "$marker")
 case "$old" in 1|2|3|4|5) ;; *) fail marker-value ;; esac
 [ "$phase_id" -eq "$old" ] || [ "$phase_id" -eq "$((old+1))" ] || fail marker-transition
 [ "$adopt" = 0 ] || { [ "$old" = 1 ] && [ "$phase" = bootstrap ] && [ -f "$data/PG_VERSION" ]; } || fail marker-adopt-repeat
else
 [ "$phase" = bootstrap ] || fail marker-missing-phase
 if [ -e "$data/PG_VERSION" ]; then [ "$adopt" = 1 ] || fail marker-missing-adopt
 else [ "$adopt" = 0 ] || fail marker-missing-fresh; [ -z "$(ls -A "$data")" ] || fail marker-missing-fresh; fi
fi
if [ "$phase" != bootstrap ] || [ -e "$data/PG_VERSION" ]; then
 [ -f "$data/PG_VERSION" ] && [ ! -L "$data/PG_VERSION" ] && [ "$(cat "$data/PG_VERSION")" = 16 ] || fail pg-version-file
fi
# Monotonic phase marker written before enabling credentials; failed transition
# can only be retried at same phase, never silently re-enable earlier privilege.
tmp=$(mktemp "$volume/.smarton-mtls-phase.XXXXXX") || fail marker-temp-create
printf '%s\n' "$phase_id" >"$tmp"; chmod 0400 "$tmp"; mv -f "$tmp" "$marker"
export POSTGRES_USER=smarton_admin POSTGRES_DB=smarton POSTGRES_INITDB_ARGS='--auth-host=scram-sha-256' PGDATA="$data"
export PATH=/deployment/bin:"$PATH"
exec /usr/local/bin/docker-entrypoint.sh postgres \
 -c ssl=on -c ssl_cert_file="$root/server.crt" -c ssl_key_file="$root/server.key" \
 -c ssl_ca_file="$root/client-ca.pem" -c ssl_crl_file="$root/client-crl.pem" -c ssl_min_protocol_version=TLSv1.2 \
 -c hba_file="$root/pg_hba.conf" -c password_encryption=scram-sha-256 \
 -c log_statement=none -c log_min_error_statement=panic -c log_parameter_max_length=0 -c log_parameter_max_length_on_error=0
