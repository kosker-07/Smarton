#!/bin/bash
# Proposed isolated synthetic reviewer activation entry. Root supervisor must
# independently validate and approve the protected descriptor and scratch scope.
# No real realm, credential, generic endpoint or production route.
set -euo pipefail
umask 077
hold(){ printf '%s\n' 'SMARTon native metadata reviewer fixture activation HOLD' >&2; printf 'SMARTON_REVIEWER_ISSUER_ENTRY_HOLD_%s\n' "$1" >&2; exit 78; }
[[ $# -eq 0 && $(id -u) == 1000 && $(id -g) == 0 ]] || hold ENTRY_IDENTITY
[[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == kosker-07/Smarton && "${SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_ONLY:-}" == yes && "${SMARTON_CURRENT115_NATIVE_REVIEWER_IDP_ENABLE:-0}" == 1 ]] || hold FIXTURE_GATE
for var in SMARTON_CURRENT115_REVIEWER_ROOT_APPROVAL_SHA256 SMARTON_CURRENT115_REVIEWER_PROJECTION_SHA256 SMARTON_CURRENT115_REVIEWER_NATIVE_APPROVAL_SHA256 SMARTON_CURRENT115_REVIEWER_NATIVE_REQUEST_SHA256; do
  [[ "${!var:-}" =~ ^[a-f0-9]{64}$ ]] || hold APPROVAL_ENV_FORMAT
done
root=/run/smarton-metadata-reviewer-active
realm=/opt/keycloak/data/import/smarton-metadata-reviewers-fixture-realm.json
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
for var in KC_DB_PASSWORD KC_DB_URL KC_DB_USERNAME KC_BOOTSTRAP_ADMIN_USERNAME KC_BOOTSTRAP_ADMIN_PASSWORD KEYCLOAK_ADMIN KEYCLOAK_ADMIN_PASSWORD SMARTON_METADATA_REVIEWER_CLIENT_SECRET; do [[ ! -v "$var" ]] || hold AMBIENT_ENV; done
for file in identity-db-ca.pem identity-db-password issuer-ca.pem issuer-tls-cert.pem issuer-tls-key.pem projection.txt; do
 p="$root/$file"; [[ -f "$p" && ! -L "$p" && $(stat -c '%u:%g:%a:%h' "$p") == 0:0:440:1 ]] || hold MOUNT_FILE_METADATA
 size=$(stat -c '%s' "$p"); [[ "$size" -gt 0 && "$size" -le 65536 ]] || hold MOUNT_FILE_SIZE
done
[[ -f "$realm" && ! -L "$realm" && $(stat -c '%u:%g:%a:%h' "$realm") == 0:0:440:1 ]] || hold REALM_METADATA
size=$(stat -c '%s' "$realm"); [[ "$size" -gt 0 && "$size" -le 65536 ]] || hold REALM_SIZE
digest(){ local out;out=$(sha256sum "$1");printf '%s' "${out%% *}"; }
[[ "$(digest "$root/projection.txt")" == "$SMARTON_CURRENT115_REVIEWER_PROJECTION_SHA256" ]] || hold PROJECTION_DIGEST
mapfile -t lines < "$root/projection.txt"
[[ ${#lines[@]} == 11 && "${lines[0]}" == SMARTON_CURRENT115_NATIVE_METADATA_REVIEWER_IDP_DISPOSABLE_V1 && "${lines[10]}" == fixture-only ]] || hold PROJECTION_SHAPE
[[ "${lines[1]}" == "$SMARTON_CURRENT115_REVIEWER_ROOT_APPROVAL_SHA256" && "${lines[2]}" == "$SMARTON_CURRENT115_REVIEWER_NATIVE_APPROVAL_SHA256" && "${lines[3]}" == "$SMARTON_CURRENT115_REVIEWER_NATIVE_REQUEST_SHA256" && "${lines[4]}" =~ ^[0-9]{19,20}$ ]] || hold PROJECTION_BINDING
for i in 5 6 7 8; do [[ "${lines[i]}" =~ ^[a-f0-9]{64}$ ]] || hold ARTIFACT_DIGEST_FORMAT; done
[[ "${lines[5]}" == "$(digest "$realm")" && "${lines[6]}" == "$(digest "$root/identity-db-ca.pem")" && "${lines[7]}" == "$(digest "$root/issuer-tls-cert.pem")" && "${lines[8]}" == "$(digest "$root/issuer-ca.pem")" ]] || hold ARTIFACT_DIGEST_MATCH
[[ "${lines[9]}" =~ ^[0-9]{10}$ ]] || hold EXPIRY_FORMAT
now=$(date +%s); [[ "${lines[9]}" -gt "$now" && "${lines[9]}" -le $((now+1800)) ]] || hold EXPIRY_RANGE
db_password=$(cat "$root/identity-db-password")
[[ "$db_password" =~ ^[A-Za-z0-9_-]{43,120}$ ]] || hold DB_PASSWORD_FORMAT
stored=$(base64 -w0 "$root/identity-db-password")
[[ "$stored" == "$(printf '%s' "$db_password" | base64 -w0)" || "$stored" == "$(printf '%s\n' "$db_password" | base64 -w0)" ]] || hold DB_PASSWORD_BYTES
unset stored
# Exact private .invalid names; supervisor separately checks actual DB cluster,
# private network/IP and trusted cert/key pair. No ambient config/proxy.
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
 HOME=/opt/keycloak LANG=C.UTF-8 KC_RUN_IN_CONTAINER=true \
 KC_DB=postgres KC_DB_USERNAME=smarton_metadata_reviewer_idp KC_DB_PASSWORD="$db_password" \
 'KC_DB_URL=jdbc:postgresql://metadata-reviewer-idp-db.smarton.invalid:5432/smarton_metadata_reviewer_fixture_identity?sslmode=verify-full&sslrootcert=/run/smarton-metadata-reviewer-active/identity-db-ca.pem' \
 KC_HOSTNAME=https://identity.metadata-reviewer.smarton.invalid KC_HOSTNAME_STRICT=true \
 KC_HTTP_ENABLED=false KC_HTTPS_PORT=443 \
 KC_HTTPS_CERTIFICATE_FILE="$root/issuer-tls-cert.pem" KC_HTTPS_CERTIFICATE_KEY_FILE="$root/issuer-tls-key.pem" \
 KC_HTTP_ACCESS_LOG_ENABLED=false KC_HEALTH_ENABLED=true \
 /opt/keycloak/bin/kc.sh start --optimized --import-realm
