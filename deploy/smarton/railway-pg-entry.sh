#!/bin/sh
# Review-only explicit Railway PG startup adapter. No public TCP exposure.
set -eu
set +x
umask 077
fail() { printf '%s\n' 'SMARTon private PostgreSQL configuration rejected' >&2; exit 1; }
# Operator-provisioned Railway sealed variables. No password values in argv,
# output, or persistent PGDATA; no alternate legacy POSTGRES_PASSWORD.
[ "${SMARTON_RAILWAY_PG_ENABLE:-}" = 1 ] || fail
# Only image-default PGDATA and PG_VERSION are accepted; every other PG*,
# POSTGRES_*, DATABASE_*, provider or unrelated SMARTON_* name is rejected,
# including an empty variable. List names only; never dump environment values.
# Direct NUL-delimited ash built-in read; no external process parses or inherits
# credentials during the name scan. BusyBox awk interprets RS=\0 inconsistently.
# A partial/empty scan cannot pass: all seven explicit startup names are required.
seen="|"; required_names=0
exec 3</proc/$$/environ || fail
while :; do
    item=''
    if IFS= read -r -d '' item <&3; then
        [ -n "$item" ] || fail
    else
        [ -z "$item" ] || fail
        break
    fi
    case "$item" in *=*) name=${item%%=*} ;; *) fail ;; esac
    case "$name" in ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) fail ;; esac
    case "$seen" in *"|$name|"*) fail ;; esac
    seen="$seen$name|"
    case "$name" in
        PGDATA|PG_VERSION|PG_MAJOR|PG_SHA256) ;;
        PG*|POSTGRES_*|DATABASE_*|OPENAI_*|HIGGSFIELD_*) fail ;;
        SMARTON_RAILWAY_PG_ENABLE|SMARTON_RAILWAY_PG_FRESH_OR_REVIEWED|SMARTON_RAILWAY_DB_ADMIN_PASSWORD|SMARTON_RAILWAY_DB_SERVER_CERT_B64|SMARTON_RAILWAY_DB_SERVER_KEY_B64|SMARTON_RAILWAY_PG_HBA_B64|SMARTON_RAILWAY_PG_HBA_SHA256) required_names=$((required_names+1)) ;;
        SMARTON_*) fail ;;
    esac
    unset item
done
exec 3<&-
unset item name seen
[ "$required_names" -eq 7 ] || fail
# Defense in depth for security-relevant names even in unusual shell environments.
[ "${POSTGRES_PASSWORD+x}" != x ] && [ "${POSTGRES_PASSWORD_FILE+x}" != x ] && [ "${POSTGRES_HOST_AUTH_METHOD+x}" != x ] && [ "${POSTGRES_INITDB_WALDIR+x}" != x ] && [ "${PGPORT+x}" != x ] && [ "${PGOPTIONS+x}" != x ] || fail
case "${PGDATA:-/var/lib/postgresql/data}" in /var/lib/postgresql/data|/var/lib/postgresql/data/pgdata) ;; *) fail ;; esac
[ "${PG_MAJOR:-16}" = 16 ] || fail
[ "${PG_VERSION:-16.16}" = 16.16 ] || fail
[ "${PG_SHA256+x}" != x ] || printf "%s\n" "$PG_SHA256" | grep -Eq "^[a-f0-9]{64}$" || fail
set -o pipefail
[ "${SMARTON_RAILWAY_PG_FRESH_OR_REVIEWED:-}" = 1 ] || fail
[ "${SMARTON_RAILWAY_PG_HBA_SHA256:-}" != "" ] || fail
[ -n "${SMARTON_RAILWAY_DB_ADMIN_PASSWORD:-}" ] && [ -n "${SMARTON_RAILWAY_DB_SERVER_CERT_B64:-}" ] && [ -n "${SMARTON_RAILWAY_DB_SERVER_KEY_B64:-}" ] && [ -n "${SMARTON_RAILWAY_PG_HBA_B64:-}" ] || fail
# Restrict secret length/characters without echo; inherited variables are
# removed before executing the canonical entrypoint. Values are not exported
# to command-line arguments. printf must be shell builtin (BusyBox ash).
case "$SMARTON_RAILWAY_DB_ADMIN_PASSWORD" in *[!A-Za-z0-9]*) fail ;; esac
[ "${#SMARTON_RAILWAY_DB_ADMIN_PASSWORD}" -ge 32 ] && [ "${#SMARTON_RAILWAY_DB_ADMIN_PASSWORD}" -le 128 ] || fail
[ "${#SMARTON_RAILWAY_DB_SERVER_CERT_B64}" -le 32768 ] && [ "${#SMARTON_RAILWAY_DB_SERVER_KEY_B64}" -le 32768 ] && [ "${#SMARTON_RAILWAY_PG_HBA_B64}" -le 8192 ] || fail
# Copy to non-exported shell locals and remove Railway variable values before
# executing any external utility. They remain protected to this root process.
unset pw cert key hba hba_sha
pw=$SMARTON_RAILWAY_DB_ADMIN_PASSWORD
cert=$SMARTON_RAILWAY_DB_SERVER_CERT_B64
key=$SMARTON_RAILWAY_DB_SERVER_KEY_B64
hba=$SMARTON_RAILWAY_PG_HBA_B64
hba_sha=$SMARTON_RAILWAY_PG_HBA_SHA256
unset SMARTON_RAILWAY_DB_ADMIN_PASSWORD SMARTON_RAILWAY_DB_SERVER_CERT_B64 SMARTON_RAILWAY_DB_SERVER_KEY_B64 SMARTON_RAILWAY_PG_HBA_B64 SMARTON_RAILWAY_PG_HBA_SHA256
# /run is transient and must not point to the durable data mount. Existing
# mounts are not overwritten. Restart accepts only exact protected prior files.
[ -d /run ] && [ ! -L /run ] || fail
if [ -e /run/secrets ] || [ -L /run/secrets ] || [ -e /deployment/pg_hba.conf ] || [ -L /deployment/pg_hba.conf ]; then
    # Restart of same immutable image is safe only with exactly identical
    # protected inputs. Never replace a credential, partial file or symlink.
    [ -d /run/secrets ] && [ ! -L /run/secrets ] && [ "$(stat -c '%u:%a' /run/secrets)" = '0:711' ] || fail
    [ "$(find /run/secrets -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')" = 3 ] || fail
    for f in /run/secrets/db-admin-password /run/secrets/db-server-cert /run/secrets/db-server-key /deployment/pg_hba.conf; do
        [ -f "$f" ] && [ ! -L "$f" ] || fail
    done
    [ "$(stat -c '%u:%a' /run/secrets/db-admin-password)" = "$(id -u postgres):400" ] || fail
    [ "$(stat -c '%u:%a' /run/secrets/db-server-cert)" = '0:600' ] && [ "$(stat -c '%u:%a' /run/secrets/db-server-key)" = '0:600' ] || fail
    [ "$(stat -c '%u:%a' /deployment/pg_hba.conf)" = '0:444' ] || fail
    printf '%s' "$pw" | cmp -s - /run/secrets/db-admin-password || fail
    printf '%s' "$cert" | base64 -d | cmp -s - /run/secrets/db-server-cert || fail
    printf '%s' "$key" | base64 -d | cmp -s - /run/secrets/db-server-key || fail
    printf '%s' "$hba" | base64 -d | cmp -s - /deployment/pg_hba.conf || fail
else
    install -d -m 0700 /run/secrets
    printf '%s' "$pw" > /run/secrets/db-admin-password
    printf '%s' "$cert" | base64 -d > /run/secrets/db-server-cert || fail
    printf '%s' "$key" | base64 -d > /run/secrets/db-server-key || fail
    printf '%s' "$hba" | base64 -d > /deployment/pg_hba.conf || fail
fi
printf '%s\n' "$hba_sha" | grep -Eq '^[a-f0-9]{64}$' || fail
[ "$(sha256sum /deployment/pg_hba.conf | cut -d ' ' -f1)" = "$hba_sha" ] || fail
# Match the exact constrained renderer output, never accept arbitrary HBA
# directives. PostgreSQL additionally rejects invalid address syntax at start.
awk '
NR==1 {if ($0!="# Isolated database container only. Actual platform network independently verified.") exit 1; next}
NR==2 {if ($0!="local all all trust") exit 1; next}
NR==3 {if ($0!="hostnossl all all 0.0.0.0/0 reject") exit 1; next}
NR==4 {if ($0!="hostnossl all all ::/0 reject") exit 1; next}
$0=="host all all 0.0.0.0/0 reject" {if (state!=0 || hosts<1) exit 1; state=1; next}
$0=="host all all ::/0 reject" {if (state!=1) exit 1; state=2; next}
{
 if(state!=0 || NF!=5 || $1!="hostssl" || $2!="smarton" || $3!="all" || $5!="scram-sha-256" || hosts>=8) exit 1;
 split($4,a,"/"); if(length(a)!=2 || a[2]!~/^[0-9]+$/) exit 1;
 if(a[1]~/^[0-9.]+$/){if(a[2]<24 || a[2]>32)exit 1; split(a[1],v,"."); if(length(v)!=4)exit 1; for(i=1;i<=4;i++)if(v[i]!~/^[0-9]+$/ || v[i]>255)exit 1;
 if(!(v[1]==10 || (v[1]==172 && v[2]>=16 && v[2]<=31) || (v[1]==192 && v[2]==168)))exit 1;
 }else if(a[1]!~/^f[cd][0-9a-f:]+$/ || a[2]<64 || a[2]>128)exit 1;
 hosts++
}
END {if(state!=2 || hosts<1 || hosts>8) exit 1}
' /deployment/pg_hba.conf || fail
# Existing image canonical pg-entry copies TLS to /run/pg-tls. The official
# Postgres entrypoint reopens password file after dropping to postgres.
chown postgres:postgres /run/secrets/db-admin-password
chmod 0711 /run/secrets; chmod 0400 /run/secrets/db-admin-password
chmod 0444 /deployment/pg_hba.conf
unset pw cert key hba hba_sha
export POSTGRES_USER=smarton_admin POSTGRES_DB=smarton POSTGRES_PASSWORD_FILE=/run/secrets/db-admin-password
# Railway volume filesystem may contain lost+found. Never remove existing
# contents or initialize directly on the mount; require the exact safe subdir.
[ -d /var/lib/postgresql/data ] && [ ! -L /var/lib/postgresql/data ] || fail
[ ! -L /var/lib/postgresql/data/pgdata ] || fail
if [ -e /var/lib/postgresql/data/pgdata ]; then
    [ -d /var/lib/postgresql/data/pgdata ] || fail
else
    install -d -o postgres -g postgres -m 0700 /var/lib/postgresql/data/pgdata
fi
export POSTGRES_INITDB_ARGS='--auth-host=scram-sha-256' PGDATA=/var/lib/postgresql/data/pgdata
export PATH=/deployment/bin:"$PATH"
exec /bin/sh /deployment/pg-entry.sh
