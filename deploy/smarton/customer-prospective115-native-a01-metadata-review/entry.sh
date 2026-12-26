#!/bin/sh
# Separate disposable current115 new native prospective five-stage review only.
# Never use the ordinary reader volume/host or an existing/customer DB. The
# source must be stopped and cloned by the exact scratch fixture. No provider.
set -eu
set -o pipefail
umask 077
hold(){ printf '%s [stage=%s]\n' 'SMARTon prospective115 native A01 metadata review activation HOLD' "$1" >&2; exit 78; }
[ "$#" = 0 ] && [ "$(id -u)" = 0 ] || hold entry
[ "${SMARTON_PROSPECTIVE115_NATIVE_A01_METADATA_REVIEW_ENABLE:-0}" = 1 ] && [ "${GITHUB_ACTIONS:-}" = true ] && [ "${SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY:-}" = yes ] || hold gate
[ "${PGDATA:-}" = /var/lib/postgresql/data/pgdata ] && [ "${PG_MAJOR:-}" = 16 ] || hold pgdata
[ "${POSTGRES_PASSWORD+x}${POSTGRES_PASSWORD_FILE+x}${PGPASSWORD+x}${PGOPTIONS+x}${PGHOST+x}${PGPORT+x}${PGUSER+x}" = "" ] || hold ambient
root=/run/smarton-prospective115-native-a01-metadata-review
[ -d "$root" ] && [ ! -L "$root" ] && [ "$(stat -c %u:%g:%a "$root")" = 0:0:700 ] || hold mount
[ "$(ls -A "$root" | sort | tr '\n' ' ')" = 'approval.txt client-ca.pem client-crl.pem server-ca.pem server.key server.pem ' ] || hold inventory
for f in approval.txt client-ca.pem client-crl.pem server-ca.pem server.key server.pem; do
 p="$root/$f"
 [ -f "$p" ] && [ ! -L "$p" ] && [ "$(stat -c '%u:%g:%a:%h' "$p")" = 0:0:400:1 ] || hold mode
 s=$(stat -c %s "$p"); [ "$s" -gt 0 ] && [ "$s" -le 65536 ] || hold size
done
actual=$(sha256sum "$root/approval.txt")
[ "${actual%% *}" = "${SMARTON_PROSPECTIVE115_NATIVE_A01_METADATA_REVIEW_APPROVAL_SHA256:-}" ] || hold approval
# Exact root approval binds freshly installed cluster, its complete journal,
# and private subnet. No SQL or arbitrary configuration accepted from mount.
scope=$(sed -n '1p' "$root/approval.txt"); ident=$(sed -n '2p' "$root/approval.txt")
journal=$(sed -n '3p' "$root/approval.txt"); plan=$(sed -n '4p' "$root/approval.txt"); cidr=$(sed -n '5p' "$root/approval.txt")
request=$(sed -n '6p' "$root/approval.txt"); expires=$(sed -n '7p' "$root/approval.txt"); fixture=$(sed -n '8p' "$root/approval.txt")
[ "$fixture" = SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1 ] || hold scope
printf '%s\n' "$request" | grep -Eq '^[a-f0-9]{64}$' || hold request
printf '%s\n' "$expires" | grep -Eq '^[0-9]{10}$' || hold expiry
[ "$expires" -gt "$(date +%s)" ] && [ "$expires" -le "$(( $(date +%s) + 1800 ))" ] || hold expiry
[ "$scope" = SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1 ] && [ "$(wc -l < "$root/approval.txt")" = 8 ] || hold scope
printf '%s\n' "$ident" | grep -Eq '^[0-9]{19,20}$' || hold system-id
for h in "$journal" "$plan"; do printf '%s\n' "$h" | grep -Eq '^[a-f0-9]{64}$' || hold digest; done
printf '%s\n' "$cidr" | grep -Eq '^(10[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|192[.]168[.])[0-9.]+/(1[6-9]|2[0-9]|30)$' || hold cidr
[ -f "$PGDATA/PG_VERSION" ] && [ "$(cat "$PGDATA/PG_VERSION")" = 16 ] && [ ! -e "$PGDATA/postmaster.pid" ] || hold installed-volume
[ "$(pg_controldata "$PGDATA" | sed -n 's/^Database system identifier: *//p')" = "$ident" ] || hold cluster
for f in server-ca.pem client-ca.pem server.pem; do
 [ "$(grep -c '^-----BEGIN CERTIFICATE-----$' "$root/$f")" = 1 ] || hold pki-count
 openssl x509 -in "$root/$f" -checkend 0 -noout >/dev/null 2>&1 || hold pki-date
done
for f in server-ca.pem client-ca.pem; do openssl x509 -in "$root/$f" -noout -ext basicConstraints | grep -q 'CA:TRUE' || hold pki-ca; done
a=$(openssl x509 -in "$root/server-ca.pem" -pubkey -noout | sha256sum)
b=$(openssl x509 -in "$root/client-ca.pem" -pubkey -noout | sha256sum)
[ "$a" != "$b" ] || hold distinct-ca
openssl verify -purpose sslserver -CAfile "$root/server-ca.pem" -verify_hostname smarton-customer-db.railway.internal "$root/server.pem" >/dev/null 2>&1 || hold server-chain
[ "$(openssl x509 -in "$root/server.pem" -noout -ext subjectAltName | tail -n +2 | tr -d ' ')" = DNS:smarton-customer-db.railway.internal ] || hold server-san
[ "$(openssl x509 -in "$root/server.pem" -pubkey -noout | sha256sum)" = "$(openssl pkey -in "$root/server.key" -pubout | sha256sum)" ] || hold server-key
openssl crl -in "$root/client-crl.pem" -verify -CAfile "$root/client-ca.pem" -noout >/dev/null 2>&1 || hold crl
# A container restart retains its writable layer. Hold unless private TLS
# staging is contained in a new, explicitly mounted root-owned traversal-only tmpfs.
v=/run/smarton-prospective115-native-a01-metadata-volatile
[ -d "$v" ] && [ ! -L "$v" ] && [ "$(stat -c '%u:%g:%a' "$v")" = "0:$(id -g postgres):710" ] || hold volatile-mount
awk '$5=="/run/smarton-prospective115-native-a01-metadata-volatile" {for(i=7;i<=NF;i++) if($i=="-" && $(i+1)=="tmpfs") found++} END{exit(found==1?0:1)}' /proc/self/mountinfo || hold volatile-mount
r="$v/private"
[ ! -e "$r" ] || hold private-residue
install -d -o postgres -g postgres -m 0700 "$r"
for f in client-ca.pem client-crl.pem server.key server.pem; do install -o postgres -g postgres -m 0400 "$root/$f" "$r/$f"; done
# Single-user gate checks the copied immutable cluster and *actual signed
# request* before a scratch-only local peer operator may activate exact roles.
schema=smarton_openai_a14_corrected_dormant_prospective_boundary
roles='a13_customer_reader,browser_session_runtime,connector_audit,connector_reader,customer_budget_reader,customer_strategy_requester,ga4_customer_reader,ga4_report_reader,gm_customer_draft_reader,gm_final_status_reader,gm_readiness_reader,oidc_challenge_runtime,profile_reader,queue_reviewer,queue_runtime,session_issuer,session_resolver,session_revoker,snapshot_reader,customer_strategy_starter,customer_strategy_dispatcher,customer_strategy_limit_admin,a01_source_approver,a01_source_importer,a01_plan_reader,a01_source_reader,a01_hold_writer,vault_admin_issuer,vault_writer,owner_spend_approver,role_attempt_runtime,customer_strategy_manifest_gate,profile_writer,profile_approver,customer_strategy_launch_reviewer,customer_strategy_metadata_review_service'
query="SELECT CASE WHEN (SELECT count(*)=1 FROM $schema.marker WHERE scope='$scope' AND system_identifier='$ident' AND plan_sha256='$plan') AND (SELECT count(*)=230 AND encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex')='$journal' FROM $schema.journal) AND (SELECT count(*)=19 AND bool_and(rolname IN ('a13_customer_reader','browser_session_runtime','connector_audit','connector_reader','customer_budget_reader','customer_strategy_requester','ga4_customer_reader','ga4_report_reader','gm_customer_draft_reader','gm_final_status_reader','gm_readiness_reader','oidc_challenge_runtime','profile_reader','queue_reviewer','queue_runtime','session_issuer','session_resolver','session_revoker','snapshot_reader') AND rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls AND rolpassword LIKE 'SCRAM-SHA-256%' AND has_database_privilege(oid,'smarton','CONNECT')) FROM pg_authid WHERE rolpassword IS NOT NULL) AND (SELECT count(*)=0 FROM snapshot_v1.role_attempt_grant) AND (SELECT count(*)=0 FROM snapshot_v1.production_dispatch) AND (SELECT count(*)=0 FROM snapshot_v1.production_usage_receipt) AND (SELECT count(*)=1 AND bool_and(encode(sha256(convert_to(request_key,'UTF8')),'hex')='$request') FROM snapshot_v1.customer_strategy_request) AND (SELECT count(*)=0 FROM snapshot_v1.customer_strategy_run) AND (SELECT count(*)=0 FROM snapshot_v1.queue_job) AND (SELECT count(*)=0 FROM snapshot_v1.customer_strategy_manifest) AND (SELECT count(*)=0 FROM snapshot_v1.customer_api_vault) AND (SELECT count(*)=0 FROM snapshot_v1.budget) AND (SELECT count(*)=0 FROM snapshot_v1.role_attempt) AND (SELECT count(*)=0 FROM snapshot_v1.production_provider_approval) AND (SELECT count(*)=2 AND bool_and(NOT rolcanlogin AND rolpassword IS NULL) FROM pg_authid WHERE rolname IN ('smarton_admin','snapshot_owner')) AND to_regrole('customer_strategy_metadata_review_service') IS NULL AND (SELECT count(*)=16 AND bool_and(rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')) FROM pg_authid WHERE rolname IN ('customer_strategy_starter','customer_strategy_dispatcher','customer_strategy_limit_admin','a01_source_approver','a01_source_importer','a01_plan_reader','a01_source_reader','a01_hold_writer','vault_admin_issuer','vault_writer','owner_spend_approver','role_attempt_runtime','customer_strategy_manifest_gate','profile_writer','profile_approver','customer_strategy_launch_reviewer')) AND (SELECT count(*)=0 FROM profile_v1.profile) AND snapshot_v1.manifest_a01_runtime_pins() AND snapshot_v1.manifest_a01_runtime_seams() THEN 'SMARTON_RUNTIME_GUARD_OK' ELSE 'SMARTON_RUNTIME_GUARD_DENY' END AS guard_result;"
# Single-user output is not logged; only an exact returned sentinel accepted.
out=$(printf '%s\n' "$query" | su-exec postgres postgres --single -D "$PGDATA" -c log_statement=none -c log_min_error_statement=panic smarton 2>&1) || hold catalog
printf '%s\n' "$out" | grep -Eq 'guard_result = "SMARTON_RUNTIME_GUARD_OK"' || hold catalog
! printf '%s\n' "$out" | grep -Eq 'ERROR:|FATAL:|PANIC:' || hold catalog
unset out query
socket=/run/smarton-native-a01-metadata-local
[ -d "$socket" ] && [ ! -L "$socket" ] && [ "$(stat -c '%u:%g:%a' "$socket")" = "70:70:700" ] || hold local-socket
out=$(printf '%s\n' "ALTER ROLE smarton_admin LOGIN; ALTER ROLE snapshot_owner LOGIN;" | su-exec postgres postgres --single -D "$PGDATA" -c log_statement=none -c log_min_error_statement=panic smarton 2>&1) || hold local-operator
! printf '%s\n' "$out" | grep -Eq 'ERROR:|FATAL:|PANIC:' || hold local-operator
unset out
cat > "$r/pg_ident.conf" <<EOF
smarton_native_a01_metadata_peer root smarton_admin
EOF
chown postgres:postgres "$r/pg_ident.conf";chmod 0400 "$r/pg_ident.conf"
cat > "$r/pg_hba.conf" <<EOF
local smarton smarton_admin peer map=smarton_native_a01_metadata_peer
local all all reject
hostssl smarton $roles $cidr scram-sha-256 clientcert=verify-full
host all all 0.0.0.0/0 reject
host all all ::0/0 reject
EOF
chown postgres:postgres "$r/pg_hba.conf";chmod 0400 "$r/pg_hba.conf"
exec su-exec postgres postgres -D "$PGDATA" -c listen_addresses=0.0.0.0 -c unix_socket_directories="$socket" -c unix_socket_permissions=0700 -c ident_file="$r/pg_ident.conf" -c hba_file="$r/pg_hba.conf" -c ssl=on -c ssl_cert_file="$r/server.pem" -c ssl_key_file="$r/server.key" -c ssl_ca_file="$r/client-ca.pem" -c ssl_crl_file="$r/client-crl.pem" -c ssl_min_protocol_version=TLSv1.2 -c password_encryption=scram-sha-256 -c log_statement=none -c log_min_error_statement=panic -c log_parameter_max_length=0 -c log_parameter_max_length_on_error=0
