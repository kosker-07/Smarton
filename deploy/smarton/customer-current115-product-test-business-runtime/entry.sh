#!/bin/sh
# Current 115 immutable installed catalog only. No bootstrap, remote operator,
# provider roles, or automatic enrollment. Dedicated private IPv4 network only.
set -eu
set -o pipefail
umask 077
hold(){ printf '%s [stage=%s]\n' 'SMARTon product-test canonical customer TLS runtime HOLD' "$1" >&2; exit 78; }
[ "$#" = 0 ] && [ "$(id -u)" = 0 ] || hold entry
reviewed_source_pin="b6c6fce30a65a88b6f065d563752c8cead7db370b4344b208af14dfc56f5d792" # independent exact successor required
printf '%s\n' "$reviewed_source_pin" | grep -Eq '^[a-f0-9]{64}$' || hold unreviewed-source
[ "${GITHUB_ACTIONS:-}" = true ] && [ "${GITHUB_REPOSITORY:-}" = kosker-07/Smarton ] && [ "${SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY:-}" = yes ] && [ "${SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_RUNTIME_ENABLE:-0}" = 1 ] || hold gate
[ "${PGDATA:-}" = /var/lib/postgresql/data/pgdata ] && [ "${PG_MAJOR:-}" = 16 ] || hold pgdata
[ "${POSTGRES_PASSWORD+x}${POSTGRES_PASSWORD_FILE+x}${PGPASSWORD+x}${PGOPTIONS+x}${PGHOST+x}${PGPORT+x}${PGUSER+x}" = "" ] || hold ambient
root=/run/smarton-product-test-business-runtime
[ -d "$root" ] && [ ! -L "$root" ] && [ "$(stat -c %u:%g:%a "$root")" = 0:0:700 ] || hold mount
awk '$5=="/run/smarton-product-test-business-runtime" && $6 ~ /(^|,)ro(,|$)/ && $6 !~ /(^|,)rw(,|$)/ {found++} END{exit(found==1?0:1)}' /proc/self/mountinfo || hold mount-readonly
[ "$(ls -A "$root" | sort | tr '\n' ' ')" = 'approval.txt client-ca.pem client-crl.pem projection.txt server-ca.pem server.key server.pem ' ] || hold inventory
for f in approval.txt client-ca.pem client-crl.pem projection.txt server-ca.pem server.key server.pem; do
 p="$root/$f"
 [ -f "$p" ] && [ ! -L "$p" ] && [ "$(stat -c '%u:%g:%a:%h' "$p")" = 0:0:400:1 ] || hold mode
 s=$(stat -c %s "$p"); [ "$s" -gt 0 ] && [ "$s" -le 65536 ] || hold size
done
actual=$(sha256sum "$root/approval.txt")
[ "${actual%% *}" = "${SMARTON_PRODUCT_TEST_BUSINESS_NATIVE_APPROVAL_SHA256:-}" ] || hold approval
# Exact root approval binds freshly installed cluster, its complete journal,
# and private subnet. No SQL or arbitrary configuration accepted from mount.
scope=$(sed -n '1p' "$root/approval.txt"); ident=$(sed -n '2p' "$root/approval.txt")
journal=$(sed -n '3p' "$root/approval.txt"); plan=$(sed -n '4p' "$root/approval.txt"); cidr=$(sed -n '5p' "$root/approval.txt")
request=$(sed -n '6p' "$root/approval.txt"); until=$(sed -n '7p' "$root/approval.txt"); purpose=$(sed -n '8p' "$root/approval.txt")
[ "$scope" = SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1 ] && [ "$purpose" = SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_V1 ] && [ "$(wc -l < "$root/approval.txt")" = 8 ] || hold scope
printf '%s\n' "$request" | grep -Eq '^[a-f0-9]{64}$' || hold request
printf '%s\n' "$until" | grep -Eq '^[0-9]{10}$' || hold expiry
now=$(date +%s); [ "$until" -gt "$now" ] && [ "$until" -le "$((now+600))" ] || hold expiry
proj=$(sha256sum "$root/projection.txt"); [ "${proj%% *}" = "${SMARTON_PRODUCT_TEST_BUSINESS_PROJECTION_SHA256:-}" ] || hold projection
[ "$(wc -l < "$root/projection.txt")" = 4 ] && [ "$(sed -n '1p' "$root/projection.txt")" = SMARTON_CURRENT115_PRODUCT_TEST_BUSINESS_RUNTIME_V1 ] && [ "$(sed -n '2p' "$root/projection.txt")" = "${actual%% *}" ] && [ "$(sed -n '4p' "$root/projection.txt")" = "$until" ] || hold projection
app_ip=$(sed -n '3p' "$root/projection.txt"); printf '%s\n' "$app_ip" | grep -Eq '^(10[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|192[.]168[.])[0-9.]+$' || hold fixed-client-ip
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
openssl verify -purpose sslserver -CAfile "$root/server-ca.pem" -verify_hostname business.product-test.smarton.invalid "$root/server.pem" >/dev/null 2>&1 || hold server-chain
[ "$(openssl x509 -in "$root/server.pem" -noout -ext subjectAltName | tail -n +2 | tr -d ' ')" = DNS:business.product-test.smarton.invalid ] || hold server-san
[ "$(openssl x509 -in "$root/server.pem" -pubkey -noout | sha256sum)" = "$(openssl pkey -in "$root/server.key" -pubout | sha256sum)" ] || hold server-key
openssl crl -in "$root/client-crl.pem" -verify -CAfile "$root/client-ca.pem" -noout >/dev/null 2>&1 || hold crl
# A container restart retains its writable layer. Hold unless private TLS
# staging is contained in a new, explicitly mounted root-owned traversal-only tmpfs.
v=/run/smarton-product-test-business-volatile
[ -d "$v" ] && [ ! -L "$v" ] && [ "$(stat -c '%u:%g:%a' "$v")" = "0:$(id -g postgres):710" ] || hold volatile-mount
awk '$5=="/run/smarton-product-test-business-volatile" {for(i=7;i<=NF;i++) if($i=="-" && $(i+1)=="tmpfs") found++} END{exit(found==1?0:1)}' /proc/self/mountinfo || hold volatile-mount
r="$v/private"
[ ! -e "$r" ] || hold private-residue
install -d -o postgres -g postgres -m 0700 "$r"
for f in client-ca.pem client-crl.pem server.key server.pem; do install -o postgres -g postgres -m 0400 "$root/$f" "$r/$f"; done
# Single-user mode exposes no socket or listener, even on restart. The
# local smarton_admin peer only inside exact private container. No remote admin.
schema=smarton_openai_a14_corrected_dormant_prospective_boundary
roles='customer_strategy_requester,oidc_challenge_runtime,session_issuer,session_resolver,session_revoker'
query="SELECT CASE WHEN (SELECT count(*)=1 FROM $schema.marker WHERE scope='$scope' AND system_identifier='$ident' AND plan_sha256='$plan') AND (SELECT count(*)=230 AND encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex')='$journal' FROM $schema.journal) AND (SELECT count(*)=19 AND bool_and(rolname IN ('a13_customer_reader','browser_session_runtime','connector_audit','connector_reader','customer_budget_reader','customer_strategy_requester','ga4_customer_reader','ga4_report_reader','gm_customer_draft_reader','gm_final_status_reader','gm_readiness_reader','oidc_challenge_runtime','profile_reader','queue_reviewer','queue_runtime','session_issuer','session_resolver','session_revoker','snapshot_reader') AND rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication AND NOT rolbypassrls AND rolpassword LIKE 'SCRAM-SHA-256%' AND has_database_privilege(oid,'smarton','CONNECT')) FROM pg_authid WHERE rolpassword IS NOT NULL) AND (SELECT count(*)=0 FROM snapshot_v1.customer_strategy_request) AND (SELECT count(*)=0 FROM snapshot_v1.customer_strategy_principal WHERE duty='START') AND (SELECT count(*)=1 FROM snapshot_v1.customer_strategy_principal WHERE duty='POLICY') AND (SELECT count(*)=1 FROM snapshot_v1.queue_grant) AND (SELECT count(*)=1 FROM snapshot_v1.customer_strategy_limit) AND (SELECT count(*)=0 FROM snapshot_v1.role_attempt_grant) AND (SELECT count(*)=0 FROM snapshot_v1.production_dispatch) AND (SELECT count(*)=0 FROM snapshot_v1.production_usage_receipt) THEN 'SMARTON_RUNTIME_GUARD_OK' ELSE 'SMARTON_RUNTIME_GUARD_DENY' END AS guard_result;"
# Single-user output is not logged; only an exact returned sentinel accepted.
out=$(printf '%s\n' "$query" | su-exec postgres postgres --single -D "$PGDATA" -c log_statement=none -c log_min_error_statement=panic smarton 2>&1) || hold catalog
printf '%s\n' "$out" | grep -Eq 'guard_result = "SMARTON_RUNTIME_GUARD_OK"' || hold catalog
! printf '%s\n' "$out" | grep -Eq 'ERROR:|FATAL:|PANIC:' || hold catalog
unset out query

cat > "$r/pg_hba.conf" <<EOF
local smarton smarton_admin peer map=product_test_business_local
local all all reject
hostssl smarton $roles $app_ip/32 scram-sha-256 clientcert=verify-full
host all all 0.0.0.0/0 reject
host all all ::0/0 reject
EOF
printf '%s\n' "product_test_business_local postgres smarton_admin" > "$r/pg_ident.conf"
chown postgres:postgres "$r/pg_hba.conf" "$r/pg_ident.conf";chmod 0400 "$r/pg_hba.conf" "$r/pg_ident.conf"
exec su-exec postgres postgres -D "$PGDATA" -c listen_addresses=0.0.0.0 -c unix_socket_directories=/var/run/postgresql -c hba_file="$r/pg_hba.conf" -c ident_file="$r/pg_ident.conf" -c ssl=on -c ssl_cert_file="$r/server.pem" -c ssl_key_file="$r/server.key" -c ssl_ca_file="$r/client-ca.pem" -c ssl_crl_file="$r/client-crl.pem" -c ssl_min_protocol_version=TLSv1.2 -c password_encryption=scram-sha-256 -c log_statement=none -c log_min_error_statement=panic -c log_parameter_max_length=0 -c log_parameter_max_length_on_error=0
