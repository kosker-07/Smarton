#!/bin/sh
set -eu
umask 077
hold(){ printf '%s\n' 'SMARTon customer identity edge HOLD' >&2; exit 78; }
[ "$#" = 0 ] && [ "$(id -u):$(id -g)" = 101:101 ] || hold
[ "${SMARTON_CUSTOMER_IDP_EDGE_ENABLE:-0}" = 1 ] || hold
[ "${PORT:-8080}" = 8080 ] || hold
root=/run/smarton-customer-idp-edge
[ -d "$root" ] && [ ! -L "$root" ] || hold
case "${SMARTON_CUSTOMER_IDP_EDGE_SECRET_SOURCE:-protected-mount}" in
  protected-mount)
    [ "$(stat -c %u:%g:%a "$root")" = 0:101:750 ] || hold
    [ -z "${SMARTON_CUSTOMER_IDP_EDGE_SCOPE_B64+x}" ] && [ -z "${SMARTON_CUSTOMER_IDP_EDGE_ISSUER_CA_B64+x}" ] || hold
    expected_file=0:101:440:1
    ;;
  railway-env)
    [ "$(stat -c %u:%g:%a "$root")" = 101:101:700 ] || hold
    [ -z "$(ls -A "$root")" ] || hold
    decode(){
      value="$1"; name="$2"; max="$3"
      [ "${#value}" -ge 4 ] && [ "${#value}" -le "$((4*((max+2)/3)))" ] || hold
      printf '%s' "$value" | grep -Eq '^[A-Za-z0-9+/]+={0,2}$' || hold
      p="$root/$name"
      (set -C; printf '%s' "$value" | base64 -d > "$p") 2>/dev/null || hold
      [ "$(stat -c %s "$p")" -le "$max" ] && [ "$(base64 -w0 "$p")" = "$value" ] || hold
      chmod 0400 "$p" || hold
    }
    decode "${SMARTON_CUSTOMER_IDP_EDGE_SCOPE_B64:-}" activation-scope.txt 1024
    decode "${SMARTON_CUSTOMER_IDP_EDGE_ISSUER_CA_B64:-}" issuer-ca.pem 65536
    unset SMARTON_CUSTOMER_IDP_EDGE_SCOPE_B64 SMARTON_CUSTOMER_IDP_EDGE_ISSUER_CA_B64 value
    expected_file=101:101:400:1
    ;;
  *) hold ;;
esac
for f in activation-scope.txt issuer-ca.pem; do
  p="$root/$f"
  [ -f "$p" ] && [ ! -L "$p" ] && [ "$(stat -c '%u:%g:%a:%h' "$p")" = "$expected_file" ] || hold
  size=$(stat -c %s "$p"); [ "$size" -gt 0 ] && [ "$size" -le 65536 ] || hold
done
[ "$(cat "$root/activation-scope.txt")" = "$(cat /etc/nginx/smarton-customer-idp-scope.txt)" ] || hold
actual=$(sha256sum "$root/activation-scope.txt")
baked=$(sha256sum /etc/nginx/smarton-customer-idp-scope.txt)
[ "${actual%% *}" = "${SMARTON_CUSTOMER_IDP_EDGE_APPROVAL_SHA256:-}" ] && [ "${actual%% *}" = "${baked%% *}" ] || hold
# HTTPS ends only at the independently reviewed public platform edge. No
# user-supplied forwarding headers are read as evidence of a trusted channel.
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  /usr/sbin/nginx -c /etc/nginx/smarton-customer-idp.conf -g 'daemon off;'
