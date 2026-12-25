#!/bin/bash
# This is intentionally not a generic Keycloak entrypoint. Only an independently
# reviewed separate identity service may instantiate this profile. No admin or
# customer credential is baked in or accepted via CLI arguments.
set -euo pipefail
umask 077
hold(){ printf '%s\n' 'SMARTon customer identity startup HOLD' >&2; exit 78; }
[[ $# -eq 0 && $(id -u) == 1000 && $(id -g) == 0 ]] || hold
[[ "${SMARTON_CUSTOMER_IDP_ENABLE:-0}" == 1 ]] || hold
[[ "${SMARTON_CUSTOMER_IDP_APPROVAL_SHA256:-}" =~ ^[a-f0-9]{64}$ ]] || hold
root=/run/smarton-customer-idp
[[ -d "$root" && ! -L "$root" && $(stat -c '%u:%g:%a' "$root") == 0:0:750 ]] || hold
check_file(){
  local p="$root/$1" max="$2"
  [[ -f "$p" && ! -L "$p" && $(stat -c '%u:%g:%a:%h' "$p") == 0:0:440:1 ]] || hold
  local size; size=$(stat -c '%s' "$p")
  [[ "$size" =~ ^[0-9]+$ && "$size" -gt 0 && "$size" -le "$max" ]] || hold
}
check_file activation-scope.txt 1024
check_file identity-db-password 128
check_file identity-db-ca.pem 65536
check_file issuer-tls-cert.pem 65536
check_file issuer-tls-key.pem 8192
[[ "$(cat "$root/activation-scope.txt")" == "$(cat /opt/keycloak/smarton-customer-idp/activation-scope.txt)" ]] || hold
actual=$(sha256sum "$root/activation-scope.txt"); [[ "${actual%% *}" == "$SMARTON_CUSTOMER_IDP_APPROVAL_SHA256" ]] || hold
read -r db_password < "$root/identity-db-password" || hold
[[ "$db_password" =~ ^[A-Za-z0-9_-]{43,120}$ ]] || hold
# Clean inherited environment, fixed startup settings. No bootstrap admin,
# fallback store, enabled HTTP, proxy headers, or arbitrary user JVM flags.
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/opt/keycloak LANG=C.UTF-8 KC_RUN_IN_CONTAINER=true \
  KC_DB=postgres KC_DB_USERNAME=smarton_identity KC_DB_PASSWORD="$db_password" \
  'KC_DB_URL=jdbc:postgresql://smarton-customer-idp-db.railway.internal:5432/smarton_customer_identity?sslmode=verify-full&sslrootcert=/run/smarton-customer-idp/identity-db-ca.pem' \
  KC_HOSTNAME=https://identity.smarton.4you-tech.com KC_HOSTNAME_STRICT=true \
  KC_HTTP_ENABLED=false KC_HTTPS_PORT=8443 \
  KC_HTTPS_CERTIFICATE_FILE="$root/issuer-tls-cert.pem" KC_HTTPS_CERTIFICATE_KEY_FILE="$root/issuer-tls-key.pem" \
  KC_HTTP_ACCESS_LOG_ENABLED=false KC_HEALTH_ENABLED=true \
  /opt/keycloak/bin/kc.sh start --optimized --import-realm
