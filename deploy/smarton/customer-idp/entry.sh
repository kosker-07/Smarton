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
files=(activation-scope.txt identity-db-password identity-db-ca.pem issuer-tls-cert.pem issuer-tls-key.pem)
vars=(SMARTON_CUSTOMER_IDP_SCOPE_B64 SMARTON_CUSTOMER_IDP_DB_PASSWORD_B64 SMARTON_CUSTOMER_IDP_DB_CA_B64 SMARTON_CUSTOMER_IDP_TLS_CERT_B64 SMARTON_CUSTOMER_IDP_TLS_KEY_B64)
limits=(1024 128 65536 65536 8192)
[[ -d "$root" && ! -L "$root" ]] || hold
case "${SMARTON_CUSTOMER_IDP_SECRET_SOURCE:-protected-mount}" in
  protected-mount)
    [[ $(stat -c '%u:%g:%a' "$root") == 0:0:750 ]] || hold
    for name in "${vars[@]}"; do [[ ! -v "$name" ]] || hold; done
    expected_file=0:0:440:1
    ;;
  railway-env)
    # Railway project secret variables, selected only by separately approved
    # deployment. Empty isolated container directory, no persistent secret
    # volume, owner credentials, mixed source or overwrite. Clear env on exec.
    [[ $(stat -c '%u:%g:%a' "$root") == 1000:0:700 ]] || hold
    shopt -s nullglob dotglob; entries=("$root"/*); [[ ${#entries[@]} == 0 ]] || hold
    for i in "${!files[@]}"; do
      name="${vars[i]}"; [[ -v "$name" ]] || hold; value="${!name}"
      max="${limits[i]}"
      [[ ${#value} -ge 4 && ${#value} -le $((4*((max+2)/3))) && "$value" =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || hold
      path="$root/${files[i]}"
      (set -C; printf '%s' "$value" | base64 -d > "$path") 2>/dev/null || hold
      [[ $(stat -c '%s' "$path") -le "$max" && "$(base64 -w0 "$path")" == "$value" ]] || hold
      chmod 0400 "$path" || hold
      unset "$name" value
    done
    expected_file=1000:0:400:1
    ;;
  *) hold ;;
esac
check_file(){
  local p="$root/$1" max="$2"
  [[ -f "$p" && ! -L "$p" && $(stat -c '%u:%g:%a:%h' "$p") == "$expected_file" ]] || hold
  local size; size=$(stat -c '%s' "$p")
  [[ "$size" =~ ^[0-9]+$ && "$size" -gt 0 && "$size" -le "$max" ]] || hold
}
check_file activation-scope.txt 1024
check_file identity-db-password 128
check_file identity-db-ca.pem 65536
check_file issuer-tls-cert.pem 65536
check_file issuer-tls-key.pem 8192
[[ "$(cat "$root/activation-scope.txt")" == "$(cat /opt/keycloak/smarton-customer-idp/activation-scope.txt)" ]] || hold
actual=$(sha256sum "$root/activation-scope.txt"); baked=$(sha256sum /opt/keycloak/smarton-customer-idp/activation-scope.txt)
[[ "${actual%% *}" == "$SMARTON_CUSTOMER_IDP_APPROVAL_SHA256" && "${actual%% *}" == "${baked%% *}" ]] || hold
db_password=$(cat "$root/identity-db-password")
[[ "$db_password" =~ ^[A-Za-z0-9_-]{43,120}$ ]] || hold
stored=$(base64 -w0 "$root/identity-db-password"); [[ "$stored" == "$(printf '%s' "$db_password" | base64 -w0)" || "$stored" == "$(printf '%s\n' "$db_password" | base64 -w0)" ]] || hold
unset stored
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
