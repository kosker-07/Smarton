#!/bin/bash
# Proposed isolated synthetic reviewer activation entry. Root supervisor must
# independently validate and approve the protected descriptor and scratch scope.
# No real realm, credential, generic endpoint or production route.
set -euo pipefail
umask 077
hold(){ printf '%s\n' 'SMARTon normal product test identity precursor activation HOLD' >&2; printf 'SMARTON_PRODUCT_TEST_ISSUER_ENTRY_HOLD_%s\n' "$1" >&2; exit 78; }
[[ $# -eq 0 && $(id -u) == 1000 && $(id -g) == 0 ]] || hold ENTRY_IDENTITY
reviewed_source_pin="207417c6a9cfa60284986b09c99918b776299fb511f8da8640fdf6b8db40ba32" # independent exact successor required
[[ "$reviewed_source_pin" =~ ^[a-f0-9]{64}$ ]] || hold UNREVIEWED_SOURCE
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == kosker-07/Smarton && "${SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY:-}" == yes && "${SMARTON_CURRENT115_PRODUCT_TEST_IDP_ENABLE:-0}" == 1 ]] || hold FIXTURE_GATE
for var in SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256 SMARTON_PRODUCT_TEST_PROJECTION_SHA256; do
  [[ "${!var:-}" =~ ^[a-f0-9]{64}$ ]] || hold APPROVAL_ENV_FORMAT
done
root=/run/smarton-product-test-idp
realm=/opt/keycloak/data/import/smarton-product-review-test-realm.json
# Linux mountinfo fields: id parent major:minor root mountpoint options
# optional fields, "-" separator, filesystem type, source, super-options.
# Bash-only exact parser: exactly one matching path, one ro, no rw.
readonly_mount_records(){
 local p="$1" found=0 separator i option ro rw
 local -a fields=() options=()
 while IFS=' ' read -r -a fields || (( ${#fields[@]} > 0 )); do
  [[ ${#fields[@]} -ge 10 && "${fields[0]}" =~ ^[0-9]+$ && "${fields[1]}" =~ ^[0-9]+$ && "${fields[2]}" =~ ^[0-9]+:[0-9]+$ && "${fields[3]}" == /* && "${fields[4]}" == /* ]] || return 1
  separator=0
  for ((i=6;i<${#fields[@]};i++)); do
   if [[ "${fields[i]}" == "-" ]]; then separator=$i; break; fi
  done
  [[ $separator -ge 6 && ${#fields[@]} -eq $((separator+4)) && -n "${fields[5]}" && ",${fields[5]}," != *,,* ]] || return 1
  [[ "${fields[4]}" == "$p" ]] || continue
  ((found+=1)); [[ $found -eq 1 ]] || return 1
  IFS=',' read -r -a options <<< "${fields[5]}"
  ro=0;rw=0
  for option in "${options[@]}"; do
   if [[ "$option" == ro ]]; then ((ro+=1)); elif [[ "$option" == rw ]]; then ((rw+=1)); fi
  done
  [[ $ro -eq 1 && $rw -eq 0 ]] || return 1
 done
 [[ $found -eq 1 ]]
}
readonly_mount(){ readonly_mount_records "$1" < /proc/self/mountinfo; }
[[ -d "$root" && ! -L "$root" && $(stat -c '%u:%g:%a' "$root") == 0:0:750 ]] || hold ROOT_DIRECTORY_METADATA
readonly_mount "$root" && readonly_mount "$realm" || hold READONLY_MOUNTS
[[ "$(ls -A "$root" | sort | tr '\n' ' ')" == 'identity-db-ca.pem identity-db-password issuer-ca.pem issuer-tls-cert.pem issuer-tls-key.pem projection.txt ' ]] || hold MOUNT_INVENTORY
for var in KC_DB_PASSWORD KC_DB_URL KC_DB_USERNAME KC_BOOTSTRAP_ADMIN_USERNAME KC_BOOTSTRAP_ADMIN_PASSWORD KEYCLOAK_ADMIN KEYCLOAK_ADMIN_PASSWORD SMARTON_PRODUCT_TEST_CLIENT_SECRET; do [[ ! -v "$var" ]] || hold AMBIENT_ENV; done
for file in identity-db-ca.pem identity-db-password issuer-ca.pem issuer-tls-cert.pem issuer-tls-key.pem projection.txt; do
 p="$root/$file"; [[ -f "$p" && ! -L "$p" && $(stat -c '%u:%g:%a:%h' "$p") == 0:0:440:1 ]] || hold MOUNT_FILE_METADATA
 size=$(stat -c '%s' "$p"); [[ "$size" -gt 0 && "$size" -le 65536 ]] || hold MOUNT_FILE_SIZE
done
[[ -f "$realm" && ! -L "$realm" && $(stat -c '%u:%g:%a:%h' "$realm") == 0:0:440:1 ]] || hold REALM_METADATA
size=$(stat -c '%s' "$realm"); [[ "$size" -gt 0 && "$size" -le 65536 ]] || hold REALM_SIZE
digest(){ local out;out=$(sha256sum "$1");printf '%s' "${out%% *}"; }
[[ "$(digest "$root/projection.txt")" == "$SMARTON_PRODUCT_TEST_PROJECTION_SHA256" ]] || hold PROJECTION_DIGEST
mapfile -t lines < "$root/projection.txt"
[[ ${#lines[@]} == 9 && "${lines[0]}" == SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_PRECURSOR_DISPOSABLE_V1 && "${lines[8]}" == test-only ]] || hold PROJECTION_SHAPE
[[ "${lines[1]}" == "$SMARTON_PRODUCT_TEST_ROOT_APPROVAL_SHA256" && "${lines[2]}" =~ ^[0-9]{19,20}$ ]] || hold PROJECTION_BINDING
for i in 3 4 5 6; do [[ "${lines[i]}" =~ ^[a-f0-9]{64}$ ]] || hold ARTIFACT_DIGEST_FORMAT; done
[[ "${lines[3]}" == "$(digest "$realm")" && "${lines[4]}" == "$(digest "$root/identity-db-ca.pem")" && "${lines[5]}" == "$(digest "$root/issuer-tls-cert.pem")" && "${lines[6]}" == "$(digest "$root/issuer-ca.pem")" ]] || hold ARTIFACT_DIGEST_MATCH
[[ "${lines[7]}" =~ ^[0-9]{10}$ ]] || hold EXPIRY_FORMAT
now=$(date +%s); [[ "${lines[7]}" -gt "$now" && "${lines[7]}" -le $((now+600)) ]] || hold EXPIRY_RANGE
db_password=$(cat "$root/identity-db-password")
[[ "$db_password" =~ ^[A-Za-z0-9_-]{43,120}$ ]] || hold DB_PASSWORD_FORMAT
stored=$(base64 -w0 "$root/identity-db-password")
[[ "$stored" == "$(printf '%s' "$db_password" | base64 -w0)" || "$stored" == "$(printf '%s\n' "$db_password" | base64 -w0)" ]] || hold DB_PASSWORD_BYTES
unset stored
# Exact private .invalid names; supervisor separately checks actual DB cluster,
# private network/IP and trusted cert/key pair. No ambient config/proxy.
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
 HOME=/opt/keycloak LANG=C.UTF-8 KC_RUN_IN_CONTAINER=true \
 KC_DB=postgres KC_DB_USERNAME=smarton_product_test_idp KC_DB_PASSWORD="$db_password" \
 'KC_DB_URL=jdbc:postgresql://product-test-idp-db.smarton.invalid:5432/smarton_product_test_identity?sslmode=verify-full&sslrootcert=/run/smarton-product-test-idp/identity-db-ca.pem' \
 KC_HOSTNAME=https://identity.product-review.smarton.invalid KC_HOSTNAME_STRICT=true \
 KC_HTTP_ENABLED=false KC_HTTPS_PORT=443 \
 KC_HTTPS_CERTIFICATE_FILE="$root/issuer-tls-cert.pem" KC_HTTPS_CERTIFICATE_KEY_FILE="$root/issuer-tls-key.pem" \
 KC_HTTP_ACCESS_LOG_ENABLED=false KC_HEALTH_ENABLED=true \
 /opt/keycloak/bin/kc.sh start --optimized --import-realm
