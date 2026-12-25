#!/bin/sh
# REVIEW candidate: fresh separate customer PG16 with independent GA4 and runtime customer offboarding boundaries.
# Existing v1/owner volumes and remote operator credentials remain forbidden.
set -eu
set +x
set -o pipefail
umask 077
fail(){ printf '%s [stage=%s]\n' 'SMARTon separate customer PostgreSQL configuration rejected' "$1" >&2; exit 1; }
phase=${SMARTON_CUSTOMER_PG_PHASE:-}
case "$phase" in
 bootstrap) roles=''; phase_id=1; listener='' ;;
 migrate) roles=''; phase_id=2; listener='' ;;
 business) roles=''; phase_id=3; listener='' ;;
 vault-schema) roles=''; phase_id=4; listener='' ;;
 vault-admin) roles=''; phase_id=5; listener='' ;;
 ga4-schema) roles=''; phase_id=6; listener='' ;;
 enrollment) roles=''; phase_id=7; listener='' ;;
 runtime) roles='a13_customer_reader browser_session_runtime connector_audit connector_reader customer_budget_reader customer_strategy_requester ga4_customer_reader ga4_report_reader gm_customer_draft_reader gm_final_status_reader gm_readiness_reader oidc_challenge_runtime profile_reader queue_reviewer queue_runtime session_issuer session_resolver session_revoker snapshot_reader vault_writer ga4_core_preflight_reader ga4_core_consent_reviewer ga4_core_consent_operator ga4_core_execution_source ga4_core_execution_audit ga4_observation_writer'; phase_id=8; listener='*' ;;
 *) fail phase ;;
esac
[ "${SMARTON_CUSTOMER_PG_ENABLE:-}" = 1 ] && [ "${SMARTON_CUSTOMER_PG_FRESH_CLUSTER:-}" = 1 ] || fail enable-fresh-cluster
[ "${SMARTON_CUSTOMER_DB_HOST:-}" = smarton-customer-db.railway.internal ] || fail private-host
[ "${SMARTON_CUSTOMER_PG_PROFILE:-}"  = business-key-offboard-ga4-v4 ] || fail separate-offboard-ga4-profile
[ "$(id -u smarton_business_admin):$(id -g smarton_business_admin)" = 1175:1175 ] || fail business-admin-uid
[ "$(id -u smarton_ga4_admin):$(id -g smarton_ga4_admin)" = 1184:1184 ] || fail ga4-admin-uid
for actor in smarton_vault_admin:1176 smarton_vault_issuer:1177 smarton_vault_revoker:1178 smarton_vault_auditor:1179 smarton_cost_approver:1180 smarton_offboard_approver:1181 smarton_offboard_runtime:1182 smarton_offboard_auditor:1183; do
 name=${actor%:*}; uid=${actor#*:}; [ "$(id -u "$name"):$(id -g "$name")" = "$uid:$uid" ] || fail vault-actor-uid
done
unset actor name uid
[ "$(id -u smarton_enroll_issuer):$(id -g smarton_enroll_issuer)" = 1171:1171 ] && [ "$(id -u smarton_enroll_runtime):$(id -g smarton_enroll_runtime)" = 1172:1172 ] && [ "$(id -u smarton_enroll_revoker):$(id -g smarton_enroll_revoker)" = 1173:1173 ] && [ "$(id -u smarton_enroll_auditor):$(id -g smarton_enroll_auditor)" = 1174:1174 ] || fail independent-enrollment-uids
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
 SMARTON_CUSTOMER_PG_ENROLLMENT_APPROVED)
  [ "$phase" = enrollment ] && [ "${SMARTON_CUSTOMER_PG_ENROLLMENT_APPROVED:-}" = 1 ] || fail enrollment-approval
  required_names=$((required_names+1)) ;;
 SMARTON_CUSTOMER_PG_GA4_SCHEMA_APPROVED)
  [ "$phase" = ga4-schema ] && [ "${SMARTON_CUSTOMER_PG_GA4_SCHEMA_APPROVED:-}" = 1 ] || fail ga4-schema-approval
  required_names=$((required_names+1)) ;;
 SMARTON_CUSTOMER_PG_VAULT_SCHEMA_APPROVED)
  [ "$phase" = vault-schema ] && [ "${SMARTON_CUSTOMER_PG_VAULT_SCHEMA_APPROVED:-}" = 1 ] || fail vault-schema-approval
  required_names=$((required_names+1)) ;;
 SMARTON_CUSTOMER_PG_VAULT_ADMIN_APPROVED)
  [ "$phase" = vault-admin ] && [ "${SMARTON_CUSTOMER_PG_VAULT_ADMIN_APPROVED:-}" = 1 ] || fail vault-admin-approval
  required_names=$((required_names+1)) ;;
 SMARTON_CUSTOMER_PG_BUSINESS_MIGRATION_APPROVED)
  [ "$phase" = business ] && [ "${SMARTON_CUSTOMER_PG_BUSINESS_MIGRATION_APPROVED:-}" = 1 ] || fail business-migration-approval
  required_names=$((required_names+1)) ;;
 SMARTON_CUSTOMER_PG_PROFILE|SMARTON_CUSTOMER_PG_ENABLE|SMARTON_CUSTOMER_PG_FRESH_CLUSTER|SMARTON_CUSTOMER_PG_PHASE|SMARTON_CUSTOMER_DB_HOST|SMARTON_CUSTOMER_DB_SERVER_CA_B64|SMARTON_CUSTOMER_DB_SERVER_CERT_B64|SMARTON_CUSTOMER_DB_SERVER_KEY_B64|SMARTON_CUSTOMER_DB_CLIENT_CA_B64|SMARTON_CUSTOMER_DB_CLIENT_CRL_B64) required_names=$((required_names+1)) ;;
 SMARTON_*) fail env-unexpected-smarton ;;
 esac
 unset item
done
exec 3<&-
unset item name seen
case "$phase" in
 bootstrap|business|vault-schema|vault-admin|ga4-schema|enrollment|runtime) [ "$required_names" -eq 11 ] || fail env-phase-count ;;
 migrate) [ "$required_names" -eq 10 ] || fail env-phase-count ;;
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
root=/run/smarton-customer-business-mtls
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
  business) printf '%s\n' 'local smarton smarton_admin peer map=customer_business_migration' ;;
  vault-schema) printf '%s\n' 'local smarton snapshot_owner peer map=customer_vault_schema' ;;
  vault-admin) printf '%s\n' 'local smarton smarton_admin peer map=customer_vault_admin' ;;
  ga4-schema) printf '%s\n' 'local smarton smarton_admin peer map=customer_ga4_schema' ;;
  enrollment) printf '%s\n' 'local smarton tenant_onboarding_issuer peer map=customer_enrollment_issuer' 'local smarton tenant_onboarding_runtime peer map=customer_enrollment_runtime' 'local smarton tenant_onboarding_revoker peer map=customer_enrollment_revoker' 'local smarton tenant_onboarding_auditor peer map=customer_enrollment_auditor' 'local smarton vault_admin_issuer peer map=customer_vault_issuer' 'local smarton vault_admin_revoker peer map=customer_vault_revoker' 'local smarton vault_audit_reviewer peer map=customer_vault_auditor' 'local smarton owner_spend_approver peer map=customer_cost_approver' ;;
  runtime) printf '%s\n' 'local smarton customer_offboard_approver peer map=customer_offboard_approver' 'local smarton customer_offboard_runtime peer map=customer_offboard_runtime' 'local smarton customer_offboard_auditor peer map=customer_offboard_auditor' ;;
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
 business) printf '%s\n' 'customer_business_migration smarton_business_admin smarton_admin' ;;
 vault-schema) printf '%s\n' 'customer_vault_schema postgres snapshot_owner' ;;
 vault-admin) printf '%s\n' 'customer_vault_admin smarton_vault_admin smarton_admin' ;;
 ga4-schema) printf '%s\n' 'customer_ga4_schema smarton_ga4_admin smarton_admin' ;;
 enrollment) printf '%s\n' 'customer_enrollment_issuer smarton_enroll_issuer tenant_onboarding_issuer' 'customer_enrollment_runtime smarton_enroll_runtime tenant_onboarding_runtime' 'customer_enrollment_revoker smarton_enroll_revoker tenant_onboarding_revoker' 'customer_enrollment_auditor smarton_enroll_auditor tenant_onboarding_auditor' 'customer_vault_issuer smarton_vault_issuer vault_admin_issuer' 'customer_vault_revoker smarton_vault_revoker vault_admin_revoker' 'customer_vault_auditor smarton_vault_auditor vault_audit_reviewer' 'customer_cost_approver smarton_cost_approver owner_spend_approver' ;;
 runtime) printf '%s\n' 'customer_offboard_approver smarton_offboard_approver customer_offboard_approver' 'customer_offboard_runtime smarton_offboard_runtime customer_offboard_runtime' 'customer_offboard_auditor smarton_offboard_auditor customer_offboard_auditor' ;;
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
data="$volume/pgdata"; marker="$volume/.smarton-customer-offboard-ga4-mtls-phase"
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
 case "$old" in 1|2|3|4|5|6|7|8) ;; *) fail marker-value ;; esac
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
if [ "$phase" = vault-schema ] || [ "$phase" = vault-admin ] || [ "$phase" = ga4-schema ] || [ "$phase" = enrollment ] || [ "$phase" = runtime ]; then
 check_dir=$(mktemp -d "$root/check.XXXXXX") || fail runtime-check-dir
 chmod 0700 "$check_dir"; chown postgres:postgres "$check_dir"
 printf '%s\n' 'local smarton smarton_admin peer map=customer_preflight' 'local all all reject' 'host all all 0.0.0.0/0 reject' 'host all all ::/0 reject' >"$check_dir/hba"
 printf '%s\n' 'customer_preflight postgres smarton_admin' >"$check_dir/ident"
 chmod 0444 "$check_dir/hba" "$check_dir/ident"
 if command -v gosu >/dev/null; then runas=gosu; elif command -v su-exec >/dev/null; then runas=su-exec; else fail runtime-runas; fi
 stop_check() { "$runas" postgres pg_ctl -D "$data" -w -t 20 -m fast stop >/dev/null 2>&1 || true; }
 trap stop_check EXIT
 if ! "$runas" postgres pg_ctl -D "$data" -l "$check_dir/log" -w -t 20 -o "-c listen_addresses='' -c unix_socket_directories='$check_dir' -c unix_socket_permissions=0700 -c hba_file='$check_dir/hba' -c ident_file='$check_dir/ident' -c ssl=off -c statement_timeout=5000 -c log_statement=none -c log_min_error_statement=panic -c log_parameter_max_length=0 -c log_parameter_max_length_on_error=0" start >/dev/null 2>&1; then fail runtime-check-start; fi
 # Exact canonical ledger and local dormant enrollment actors. No data,
 # password or privilege may be fabricated by admitting an extra actor here.
 enrollment_query="SELECT (SELECT count(*)=19 AND count(*) FILTER (WHERE version||':'||sha256 IN ('002_snapshot_v1:2117f9b46fb2041c5c8b9e77a45c098d16881f1eb6467a5a31e093c02b8acf16','003_snapshot_revocation:76f7f2ca5cab3a4be02b78c0618ee989e67ad9840f33082d2d93b6741b3a6692','004_snapshot_queue:c49b2456de427ca61842fede15c2d0e7a494a4d94ce2f43786a30f46f5af8b06','005_customer_session:48f00fc4d5523b964c1274593f4534a07d19f037a56dcc1d190425238a9abcc0','006_connector_aggregate:76f421cf07ee1015fa951334fdfb341723bd94292f29644854125b90acc50a03','007_budget_authority:9f7ec215b0bba71cce86715eaa7143ddbfe08ba3cb3dd233e95c072d46265a31','008_oidc_challenge:38da361da84116a03f54b365f743334dc326381fb128172e55e4bb64254386df','009_artifact_receipts:de55ecc76051fa56aa0cafc91d6680c3a7675cb3879c9b1d46c959ee6f45211b','010_session_digest_revoke:5018f8e3c2f61912ac836589d38fe1fb256d66e30f973195d9ba07605526b1ad','011_recovery_quarantine:61aca83eb02ec8552403160eb5135b636eefa7828ab80e333b1435cf4c7a1a6e','012_role_attempt_authority:873c1e63d1388d05a14cf01061123935d4ac5b6741e5d94a01b9682730230f17','013_budget_read_authority:6b6d2719f1d76b1f4a724673e3dd5edb4b8360078b1a01e0c0f8fde828d6d96b','014_production_provider_authority:2dd405aff6eceb5a677dee34a4e8b40664e7837a756b12937b4cd91d45ce5ac2','015_ga4_observation:c9757ac79a2df36dd349facd783b858a16ffddb37281909fe42ee104962ba215','016_browser_session_generation:8abe3877031fc493cde9811c112b641eebd90dc6b60bfaf99daa8012828d8eee','017_customer_api_vault:6b5566bc3b06b6f4744d10c67c072c3b01931c17c58211a31d01f45de799c436','018_tenant_onboarding:a18a4a12632e2264905c7285467b703e8658ba546a9dce6a8770d106c64bbea3','019_profile:8555ce4203bdecf7eb1278ffbf8225a48d5ca75015942507f16ddadb3a1fc923','020_ga4_customer:9b906ebc4153ab9f50edb5b27e3dccae4b647b037ce295eb8c8d5af8d50594e7'))=19 FROM snapshot_v1.schema_migrations) AND (SELECT count(*)=1 AND bool_and(scope='SMARTON_CUSTOMER_FRESH_BUSINESS_READ_OPERATOR_V1') FROM smarton_customer_boundary.local_operator_marker) AND (SELECT count(*)=4 AND bool_and(rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND rolpassword IS NULL AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.roleid=r.oid OR m.member=r.oid) AND has_database_privilege(r.oid,'smarton','CONNECT')) FROM pg_authid r WHERE rolname IN ('tenant_onboarding_issuer','tenant_onboarding_runtime','tenant_onboarding_revoker','tenant_onboarding_auditor')) AND (SELECT count(*)=5 AND count(*) FILTER (WHERE sequence::text||':'||proposal||':'||git_blob IN ('1:046_ga4_extended_reports:f8f53ad4e074fa96b38ee0775e5d0f520ca0928c','2:ga4_answer_stream_v1:da3868185408f9e09b8baf1982bd94671ca4c27c','3:ga4_setup_proof_v1:b586f5ecb83cd7c1a60d9839ae9e9fbb3a593de6','4:ga4_report_proof_v1:93b2f086cad8b4a8c4cd854d0f6974f268bc2a22','5:customer_budget_read_v1:c49943121920c0a2afe1a24614f0166567d81c42'))=5 AND bool_and(source_sha256 ~ '^[a-f0-9]{64}$' AND catalog_sha256 ~ '^[a-f0-9]{64}$') FROM smarton_customer_boundary.business_review_ledger) AND (SELECT count(*)=2 FROM smarton_customer_boundary.deferred_credential_commitment) AND (SELECT count(*)=4 AND bool_and(rolcanlogin AND rolpassword IS NULL AND NOT has_database_privilege(r.oid,'smarton','CONNECT') AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)) FROM pg_authid r WHERE rolname IN ('profile_writer','profile_approver','ga4_report_writer','ga4_report_approver'))"
 enrollment_ok=$("$runas" postgres psql -XAtw -v ON_ERROR_STOP=1 -h "$check_dir" -d smarton -U smarton_admin -c "$enrollment_query" 2>/dev/null) || fail enrollment-check-query
 [ "$enrollment_ok" = t ] || fail enrollment-check-catalog
 unset enrollment_query enrollment_ok
 if [ "$phase" = vault-admin ] || [ "$phase" = ga4-schema ] || [ "$phase" = enrollment ] || [ "$phase" = runtime ]; then
  vault_query="SELECT (SELECT count(*)=1 AND bool_and(source_sha256='ff4b4bac2f2a9233b84ad66e733b5f8f23b3195c7730a52871d3b01a293989e7') FROM snapshot_v1.vault_enrollment_review_ledger) AND EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND p.proname='vault_enrollment_binding' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='4bbc46f1ee952ea71c3fd01c27847c33f1e2d53616525955f25b1161cdc456b3' AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND has_function_privilege('vault_writer',p.oid,'EXECUTE') AND NOT has_function_privilege('snapshot_reader',p.oid,'EXECUTE'))"
  result=$("$runas" postgres psql -XAtw -v ON_ERROR_STOP=1 -h "$check_dir" -d smarton -U smarton_admin -c "$vault_query" 2>/dev/null) || fail vault-check-query
  [ "$result" = t ] || fail vault-schema-check
 fi
 if [ "$phase" = ga4-schema ] || [ "$phase" = enrollment ] || [ "$phase" = runtime ]; then
  actor_query="SELECT count(*)=4 AND bool_and(rolcanlogin AND rolpassword IS NULL AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) AND has_database_privilege(r.oid,'smarton','CONNECT')) FROM pg_authid r WHERE rolname IN ('vault_admin_issuer','vault_admin_revoker','vault_audit_reviewer','owner_spend_approver')"
  result=$("$runas" postgres psql -XAtw -v ON_ERROR_STOP=1 -h "$check_dir" -d smarton -U smarton_admin -c "$actor_query" 2>/dev/null) || fail vault-actor-check-query
  [ "$result" = t ] || fail vault-actor-inventory
  access_query="SELECT (SELECT count(*)=1 AND bool_and(source_sha256='ff4b4bac2f2a9233b84ad66e733b5f8f23b3195c7730a52871d3b01a293989e7' AND actor_count=4) FROM smarton_customer_boundary.vault_access_review_ledger) AND EXISTS(SELECT 1 FROM pg_authid r WHERE rolname='vault_writer' AND rolcanlogin AND rolpassword LIKE 'SCRAM-SHA-256\$%' AND has_database_privilege(r.oid,'smarton','CONNECT') AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))"
  result=$("$runas" postgres psql -XAtw -v ON_ERROR_STOP=1 -h "$check_dir" -d smarton -U smarton_admin -c "$access_query" 2>/dev/null) || fail vault-access-query
  [ "$result" = t ] || fail vault-access-ledger
  offboard_query="SELECT COALESCE((SELECT count(*)=1 AND bool_and(sql_sha256='cdcf4a67afb3e847a356f7f10e01a6df46cb90d61df3e38d5a9341481712b7f9') FROM smarton_customer_boundary.offboard_review_ledger) AND (SELECT count(*)=3 AND bool_and(rolcanlogin AND rolpassword IS NULL AND has_database_privilege(r.oid,'smarton','CONNECT') AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) FROM pg_authid r WHERE rolname IN ('customer_offboard_approver','customer_offboard_runtime','customer_offboard_auditor')) AND EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND p.oid=to_regprocedure('snapshot_v1.offboard_approved_customer(bytea,text,text)') AND p.prosecdef AND (p.provolatile::text='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp') IS TRUE AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='0fbee5278f54bf8132a7895c800b1f951e3e5a7f238760be0b372db9f9c43a0e' AND pg_get_userbyid(p.proowner)='snapshot_owner' AND has_function_privilege('customer_offboard_runtime',p.oid,'EXECUTE') AND NOT has_function_privilege('snapshot_reader',p.oid,'EXECUTE')),false)"
  result=$("$runas" postgres psql -XAtw -v ON_ERROR_STOP=1 -h "$check_dir" -d smarton -U smarton_admin -c "$offboard_query" 2>/dev/null) || fail offboard-check-query
  [ "$result" = t ] || fail offboard-catalog-boundary
 fi
 if [ "$phase" = enrollment ] || [ "$phase" = runtime ]; then
  result=$("$runas" postgres psql -XAtw -v ON_ERROR_STOP=1 -h "$check_dir" -d smarton -U smarton_admin -f /deployment/customer_ga4_core_runtime_guard.sql 2>/dev/null) || fail ga4-check-query
  [ "$result" = t ] || fail ga4-catalog-boundary
 fi
 if [ "$phase" = runtime ]; then
 # Role names are source constants, not interpolated configuration.
 names=''
 for role in $roles; do names="${names}${names:+,}'$role'"; done
 query="SELECT current_setting('server_version_num')::int/10000=16 AND count(*)=26 AND count(DISTINCT rolpassword)=26 AND bool_and(rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication) AND rolpassword IS NOT NULL AND rolpassword LIKE 'SCRAM-SHA-256\$%' AND (rolvaliduntil IS NULL OR rolvaliduntil>clock_timestamp()) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.roleid=r.oid OR m.member=r.oid) AND has_database_privilege(r.oid,'smarton','CONNECT')) AND NOT EXISTS(SELECT 1 FROM pg_database d CROSS JOIN LATERAL aclexplode(COALESCE(d.datacl,acldefault('d',d.datdba))) a WHERE d.datname='smarton' AND a.grantee=0 AND a.privilege_type='CONNECT') FROM pg_authid r WHERE rolname IN ($names)"
 result=$("$runas" postgres psql -XAtw -v ON_ERROR_STOP=1 -h "$check_dir" -d smarton -U smarton_admin -c "$query" 2>/dev/null) || fail runtime-check-query
 [ "$result" = t ] || fail runtime-check-role-inventory
 fi
 "$runas" postgres pg_ctl -D "$data" -w -t 20 -m fast stop >/dev/null 2>&1 || fail runtime-check-stop
 trap - EXIT
 # Only the newly-created private check directory, never persisted data.
 rm -rf "$check_dir"
 unset check_dir role names query result runas
fi
# Monotonic phase marker written before enabling credentials; failed transition
# can only be retried at same phase, never silently re-enable earlier privilege.
tmp=$(mktemp "$volume/.smarton-customer-offboard-ga4-mtls-phase.XXXXXX") || fail marker-temp-create
printf '%s\n' "$phase_id" >"$tmp"; chmod 0400 "$tmp"; mv -f "$tmp" "$marker"
export POSTGRES_USER=smarton_admin POSTGRES_DB=smarton POSTGRES_INITDB_ARGS='--auth-host=scram-sha-256' PGDATA="$data"
export PATH=/deployment/bin:"$PATH"
exec /usr/local/bin/docker-entrypoint.sh postgres \
 -c ssl=on -c ssl_cert_file="$root/server.crt" -c ssl_key_file="$root/server.key" \
 -c ssl_ca_file="$root/client-ca.pem" -c ssl_crl_file="$root/client-crl.pem" -c ssl_min_protocol_version=TLSv1.2 \
 -c listen_addresses="$listener" -c hba_file="$root/pg_hba.conf" -c ident_file="$root/pg_ident.conf" -c password_encryption=scram-sha-256 \
 -c log_statement=none -c log_min_error_statement=panic -c log_parameter_max_length=0 -c log_parameter_max_length_on_error=0
