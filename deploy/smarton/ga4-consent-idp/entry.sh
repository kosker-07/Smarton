#!/bin/bash
# Fixed independently reviewed native GA4 consent issuer; default OFF.
# No generic customer/owner authority, bootstrap admin or ambient credentials.
set -euo pipefail
umask 077
hold(){ printf '%s\n' 'SMARTon GA4 consent identity startup HOLD' >&2; exit 78; }
[[ $# -eq 0 && $(id -u) == 1000 && $(id -g) == 0 ]] || hold
[[ "${SMARTON_GA4_CONSENT_IDP_ENABLE:-0}" == 1 ]] || hold
[[ "${SMARTON_GA4_CONSENT_IDP_APPROVAL_SHA256:-}" =~ ^[a-f0-9]{64}$ ]] || hold
[[ "${SMARTON_GA4_CONSENT_IDP_SECRET_SOURCE:-protected-mount}" == protected-mount ]] || hold
root=/run/smarton-ga4-consent-idp
files=(activation-scope.txt identity-db-password identity-db-ca.pem issuer-tls-cert.pem issuer-tls-key.pem)
vars=(SMARTON_GA4_CONSENT_IDP_SCOPE_B64 SMARTON_GA4_CONSENT_IDP_DB_PASSWORD_B64 SMARTON_GA4_CONSENT_IDP_DB_CA_B64 SMARTON_GA4_CONSENT_IDP_TLS_CERT_B64 SMARTON_GA4_CONSENT_IDP_TLS_KEY_B64)
limits=(1024 128 65536 65536 8192)
[[ -d "$root" && ! -L "$root" && $(stat -c '%u:%g:%a' "$root") == 0:0:750 ]] || hold
shopt -s nullglob dotglob; entries=("$root"/*); [[ ${#entries[@]} == 5 ]] || hold
for name in "${vars[@]}"; do [[ ! -v "$name" ]] || hold; done
# Exactly five single-link read-only operator files; no secret materialization
# into writable image layers, environment-defined JDBC target or CLI override.
for i in "${!files[@]}"; do
  p="$root/${files[i]}"; max="${limits[i]}"
  [[ -f "$p" && ! -L "$p" && $(stat -c '%u:%g:%a:%h' "$p") == 0:0:440:1 ]] || hold
  size=$(stat -c '%s' "$p")
  [[ "$size" =~ ^[0-9]+$ && "$size" -gt 0 && "$size" -le "$max" ]] || hold
done
baked=/opt/keycloak/smarton-ga4-consent-idp/activation-scope.txt
[[ "$(cat "$root/activation-scope.txt")" == "$(cat "$baked")" ]] || hold
actual=$(sha256sum "$root/activation-scope.txt"); expected=$(sha256sum "$baked")
[[ "${actual%% *}" == "$SMARTON_GA4_CONSENT_IDP_APPROVAL_SHA256" && "${actual%% *}" == "${expected%% *}" ]] || hold
db_password=$(cat "$root/identity-db-password")
[[ "$db_password" =~ ^[A-Za-z0-9_-]{43,120}$ ]] || hold
stored=$(base64 -w0 "$root/identity-db-password")
[[ "$stored" == "$(printf '%s' "$db_password" | base64 -w0)" || "$stored" == "$(printf '%s\n' "$db_password" | base64 -w0)" ]] || hold
unset stored
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME=/opt/keycloak LANG=C.UTF-8 KC_RUN_IN_CONTAINER=true \
  KC_DB=postgres KC_DB_USERNAME=smarton_identity KC_DB_PASSWORD="$db_password" \
  'KC_DB_URL=jdbc:postgresql://smarton-ga4-consent-idp-db.railway.internal:5432/smarton_ga4_consent_identity?sslmode=verify-full&sslrootcert=/run/smarton-ga4-consent-idp/identity-db-ca.pem' \
  KC_HOSTNAME=https://identity.smarton.4you-tech.com KC_HOSTNAME_STRICT=true \
  KC_HTTP_ENABLED=false KC_HTTPS_PORT=8443 \
  KC_HTTPS_CERTIFICATE_FILE="$root/issuer-tls-cert.pem" KC_HTTPS_CERTIFICATE_KEY_FILE="$root/issuer-tls-key.pem" \
  KC_HTTP_ACCESS_LOG_ENABLED=false KC_HEALTH_ENABLED=true \
  /opt/keycloak/bin/kc.sh start --optimized --import-realm
