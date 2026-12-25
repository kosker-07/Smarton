#!/bin/sh
# Dedicated identity store, not a customer data database; no public or network admin.
set -eu
set +x
set -o pipefail
umask 077
hold(){ printf '%s [stage=%s]\n' 'SMARTon separate identity PostgreSQL HOLD' "$1" >&2; exit 78; }
[ "$(id -u)" = 0 ] && [ "$#" = 0 ] || hold root-entry
[ "${SMARTON_IDENTITY_DB_ENABLE:-}" = 1 ] && [ "${SMARTON_IDENTITY_DB_FRESH_CLUSTER:-}" = 1 ] || hold enable-fresh
[ "${SMARTON_IDENTITY_DB_HOST:-}" = smarton-customer-idp-db.railway.internal ] || hold fixed-host
phase=${SMARTON_IDENTITY_DB_PHASE:-}
case "$phase" in bootstrap|runtime) ;; *) hold phase ;; esac
case "${PGDATA:-/var/lib/postgresql/data}" in /var/lib/postgresql/data|/var/lib/postgresql/data/pgdata) ;; *) hold fixed-pgdata ;; esac
[ "${PG_MAJOR:-16}" = 16 ] && [ "${PG_VERSION:-16.16}" = 16.16 ] || hold pg-version
seen='|'; count=0
exec 3</proc/$$/environ || hold env-open
while :; do
 item=''
 if IFS= read -r -d '' item <&3; then [ -n "$item" ] || hold env-empty
 else [ -z "$item" ] || hold env-truncated; break; fi
 case "$item" in *=*) name=${item%%=*} ;; *) hold env-format ;; esac
 case "$name" in ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) hold env-name ;; esac
 case "$seen" in *"|$name|"*) hold env-duplicate ;; esac
 seen="$seen$name|"
 case "$name" in
  PGDATA|PG_VERSION|PG_MAJOR|PG_SHA256) ;;
  PG*|POSTGRES_*|DATABASE_*|OPENAI_*|DEEPSEEK_*|HIGGSFIELD_*|LD_PRELOAD|LD_LIBRARY_PATH|BASH_ENV|ENV) hold env-forbidden ;;
  SMARTON_IDENTITY_DB_PASSWORD) [ "$phase" = bootstrap ] || hold password-retired; count=$((count+1));;
  SMARTON_IDENTITY_DB_RUNTIME_APPROVED) [ "$phase" = runtime ] && [ "${SMARTON_IDENTITY_DB_RUNTIME_APPROVED:-}" = 1 ] || hold approval; count=$((count+1));;
  SMARTON_IDENTITY_DB_ENABLE|SMARTON_IDENTITY_DB_FRESH_CLUSTER|SMARTON_IDENTITY_DB_HOST|SMARTON_IDENTITY_DB_PHASE|SMARTON_IDENTITY_DB_SERVER_CA_B64|SMARTON_IDENTITY_DB_SERVER_CERT_B64|SMARTON_IDENTITY_DB_SERVER_KEY_B64) count=$((count+1));;
  SMARTON_*) hold env-unexpected-smarton ;;
 esac
 unset item
done
exec 3<&-
unset item name seen
[ "$count" = 8 ] || hold required-env
volume=/var/lib/postgresql/data
data="$volume/pgdata"
mark="$volume/.smarton-customer-idp-db-phase"
[ -d "$volume" ] && [ ! -L "$volume" ] && [ ! -L "$data" ] && [ ! -L "$mark" ] || hold volume-type
case "$phase" in
 bootstrap) [ -z "$(find "$volume" -mindepth 1 -maxdepth 1 -print -quit)" ] || hold fresh-volume-only ;;
 runtime)
  [ "$(stat -c '%u:%a' "$volume")" = 0:711 ] && [ -d "$data" ] && [ ! -L "$data" ] || hold runtime-volume
  [ -z "$(find "$volume" -mindepth 1 -maxdepth 1 ! -name pgdata ! -name .smarton-customer-idp-db-phase -print -quit)" ] || hold unrelated-volume-content
  [ -f "$mark" ] && [ ! -L "$mark" ] && [ "$(stat -c '%u:%a:%h' "$mark")" = 0:400:1 ] || hold exact-volume-marker
  [ "$(cat "$data/PG_VERSION")" = 16 ] || hold volume-version
  case "$(cat "$mark")" in identity-bootstrap-v1|identity-runtime-v1) ;; *) hold wrong-volume-marker ;; esac ;;
esac
# Never allow old mount adoption, guessed admin or bridge trust.
root=/run/smarton-customer-idp-db
if [ -e "$root" ] || [ -L "$root" ]; then
 [ -d "$root" ] && [ ! -L "$root" ] && [ "$(stat -c '%u:%a' "$root")" = 0:711 ] || hold runtime-dir
 [ "$phase" = runtime ] || hold bootstrap-dir-exists
 existing=1
else install -d -m 0711 "$root" || hold runtime-dir; existing=0; fi
pw=${SMARTON_IDENTITY_DB_PASSWORD:-}
cert=${SMARTON_IDENTITY_DB_SERVER_CERT_B64:-}
key=${SMARTON_IDENTITY_DB_SERVER_KEY_B64:-}
ca=${SMARTON_IDENTITY_DB_SERVER_CA_B64:-}
unset SMARTON_IDENTITY_DB_PASSWORD SMARTON_IDENTITY_DB_SERVER_CERT_B64 SMARTON_IDENTITY_DB_SERVER_KEY_B64 SMARTON_IDENTITY_DB_SERVER_CA_B64
if [ "$phase" = bootstrap ]; then
 case "$pw" in *[!A-Za-z0-9_-]*) hold password-shape ;; esac
 [ "${#pw}" -ge 43 ] && [ "${#pw}" -le 120 ] || hold password-length
fi
put(){
 out="$root/$1"; value="$2"
 case "$value" in ''|*[!A-Za-z0-9+/=]*) hold b64-shape ;; esac
 [ "${#value}" -le 65536 ] || hold b64-size
 if [ "$existing" = 1 ]; then
  [ -f "$out" ] && [ ! -L "$out" ] && [ "$(stat -c '%h' "$out")" = 1 ] || hold pki-residue
  printf '%s' "$value" | base64 -d | cmp -s - "$out" || hold pki-changed
 else printf '%s' "$value" | base64 -d > "$out" || hold pki-decode; fi
 [ "$(base64 -w0 "$out")" = "$value" ] || hold pki-noncanonical
 unset out value
}
put server.crt "$cert"; put server.key "$key"; put server-ca.pem "$ca"
unset cert key ca
for f in server.crt server-ca.pem; do
 [ "$(grep -c '^-----BEGIN CERTIFICATE-----$' "$root/$f")" = 1 ] && [ "$(grep -c '^-----END CERTIFICATE-----$' "$root/$f")" = 1 ] || hold single-cert
 ! grep -q 'PRIVATE KEY' "$root/$f" || hold embedded-key
 openssl x509 -in "$root/$f" -checkend 0 -noout >/dev/null 2>&1 || hold cert-expired
done
openssl x509 -in "$root/server-ca.pem" -noout -ext basicConstraints | grep -q 'CA:TRUE' || hold ca-constraints
openssl x509 -in "$root/server.crt" -noout -ext basicConstraints | grep -q 'CA:FALSE' || hold leaf-constraints
openssl verify -CAfile "$root/server-ca.pem" -purpose sslserver -verify_hostname smarton-customer-idp-db.railway.internal "$root/server.crt" >/dev/null 2>&1 || hold verify-server-cert
[ "$(openssl x509 -in "$root/server.crt" -noout -ext subjectAltName | tail -n 1 | tr -d '[:space:]')" = DNS:smarton-customer-idp-db.railway.internal ] || hold server-san
eku=$(openssl x509 -in "$root/server.crt" -noout -ext extendedKeyUsage | tail -n 1 | tr -d '[:space:]')
[ "$eku" = 'TLSWebServerAuthentication' ] || hold leaf-purpose
cert_pub=$(openssl x509 -in "$root/server.crt" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | cut -d ' ' -f1) || hold cert-public-key
key_pub=$(openssl pkey -in "$root/server.key" -passin pass: -pubout -outform DER | sha256sum | cut -d ' ' -f1) || hold private-public-key
[ "$cert_pub" = "$key_pub" ] || hold key-mismatch
unset cert_pub key_pub
unset eku
chown postgres:postgres "$root/server.key" "$root/server.crt"; chmod 0600 "$root/server.key"; chmod 0644 "$root/server.crt" "$root/server-ca.pem"
install -d -o postgres -g postgres -m 0700 "$root/socket"
for f in peer.hba runtime.hba ident; do
 [ ! -L "$root/$f" ] || hold hba-link
done
printf '%s\n' 'local all smarton_identity_admin peer map=identity_admin' 'local all all reject' 'host all all 0.0.0.0/0 reject' 'host all all ::/0 reject' > "$root/peer.hba"
printf '%s\n' 'identity_admin postgres smarton_identity_admin' > "$root/ident"
{
 printf '%s\n' 'local all all reject'
 for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7; do
  printf 'hostssl smarton_customer_identity smarton_identity %s scram-sha-256\n' "$net"
 done
 printf '%s\n' 'host all all 0.0.0.0/0 reject' 'host all all ::/0 reject'
} > "$root/runtime.hba"
chmod 0444 "$root/peer.hba" "$root/runtime.hba" "$root/ident"
if command -v gosu >/dev/null; then runas=gosu; elif command -v su-exec >/dev/null; then runas=su-exec; else hold runas; fi
as_pg(){ env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/var/lib/postgresql LC_ALL=C "$runas" postgres "$@"; }
local_start(){
 as_pg pg_ctl -D "$data" -w -t 60 -l "$root/socket/bootstrap.log" -o "-c listen_addresses='' -c unix_socket_directories=$root/socket -c unix_socket_permissions=0700 -c hba_file=$root/peer.hba -c ident_file=$root/ident -c password_encryption=scram-sha-256 -c log_statement=none -c log_min_error_statement=fatal -c log_parameter_max_length_on_error=0" start >/dev/null 2>&1 || hold local-start
 trap 'as_pg pg_ctl -D "$data" -m fast -w stop >/dev/null 2>&1 || true' EXIT
}
local_stop(){ as_pg pg_ctl -D "$data" -m fast -w -t 60 stop >/dev/null 2>&1 || hold local-stop; trap - EXIT; }
admin(){ as_pg psql -XAtw -h "$root/socket" -U smarton_identity_admin -d postgres -v ON_ERROR_STOP=1 "$@"; }
marker(){ tmp=$(mktemp "$volume/.identity-phase.XXXXXX") || hold marker-temp; printf '%s\n' "$1" > "$tmp"; chmod 0400 "$tmp"; mv -f "$tmp" "$mark"; }
if [ "$phase" = bootstrap ]; then
 chown root:root "$volume"; chmod 0711 "$volume"
 install -d -o postgres -g postgres -m 0700 "$data" || hold new-data-dir
 # Bootstrap administrative secret is generated locally and immediately retired.
 openssl rand -hex 32 > "$root/socket/init-password"; chown postgres:postgres "$root/socket/init-password"; chmod 0600 "$root/socket/init-password"
 as_pg initdb -D "$data" -U smarton_identity_admin --pwfile="$root/socket/init-password" --auth-local=peer --auth-host=scram-sha-256 --no-instructions >/dev/null 2>&1 || hold initdb
 rm -f "$root/socket/init-password"
 local_start
 { printf "CREATE ROLE smarton_identity LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD '%s';\n" "$pw";
   printf '%s\n' 'CREATE DATABASE smarton_customer_identity OWNER smarton_identity;' 'REVOKE CONNECT ON DATABASE postgres,template0,template1,smarton_customer_identity FROM PUBLIC;' 'GRANT CONNECT ON DATABASE smarton_customer_identity TO smarton_identity;' 'ALTER ROLE smarton_identity_admin PASSWORD NULL;';
 } | admin >/dev/null 2>&1 || hold bootstrap-db
 unset pw
 marker identity-bootstrap-v1
else local_start; fi
# Runtime admission: no other users/databases or cluster-wide privilege, exact
# SCRAM credential role, database owner and no PUBLIC CONNECT.
answer=$(admin -c "SELECT (SELECT count(*)=2 FROM pg_roles WHERE rolcanlogin), (SELECT count(*)=1 FROM pg_roles WHERE rolname='smarton_identity' AND rolcanlogin AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolinherit)), (SELECT count(*)=1 FROM pg_authid WHERE rolname='smarton_identity' AND rolpassword LIKE 'SCRAM-SHA-256%'), (SELECT rolpassword IS NULL FROM pg_authid WHERE rolname='smarton_identity_admin'), (SELECT count(*)=0 FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname='smarton_identity') OR roleid=(SELECT oid FROM pg_roles WHERE rolname='smarton_identity')), (SELECT count(*)=4 FROM pg_database), (SELECT count(*)=1 FROM pg_database WHERE datname='smarton_customer_identity' AND pg_get_userbyid(datdba)='smarton_identity'), (SELECT NOT EXISTS(SELECT 1 FROM pg_database d, LATERAL aclexplode(coalesce(d.datacl,acldefault('d',d.datdba))) a WHERE a.grantee=0 AND a.privilege_type='CONNECT')), (SELECT has_database_privilege('smarton_identity','smarton_customer_identity','CONNECT'));" 2>/dev/null) || hold catalog-query
[ "$answer" = 't|t|t|t|t|t|t|t|t' ] || hold catalog-mismatch
unset answer
local_stop
if [ "$phase" = bootstrap ]; then
 # A successful bootstrap is a deliberately TCP-closed operator-held process.
 hba="$root/peer.hba"; listener=''
else marker identity-runtime-v1; hba="$root/runtime.hba"; listener='*'; fi
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/var/lib/postgresql LC_ALL=C "$runas" postgres /usr/local/bin/postgres -D "$data" -c "listen_addresses=$listener" -c "unix_socket_directories=$root/socket" -c unix_socket_permissions=0700 -c "hba_file=$hba" -c "ident_file=$root/ident" -c ssl=on -c "ssl_cert_file=$root/server.crt" -c "ssl_key_file=$root/server.key" -c ssl_min_protocol_version=TLSv1.2 -c password_encryption=scram-sha-256 -c log_statement=none -c log_parameter_max_length_on_error=0 -c log_min_error_statement=fatal
