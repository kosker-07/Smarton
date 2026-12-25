#!/bin/sh
set -eu
umask 077
hold(){ printf '%s\n' 'SMARTon customer identity edge HOLD' >&2; exit 78; }
[ "$#" = 0 ] && [ "$(id -u):$(id -g)" = 101:101 ] || hold
[ "${SMARTON_CUSTOMER_IDP_EDGE_ENABLE:-0}" = 1 ] || hold
[ "${PORT:-8080}" = 8080 ] || hold
root=/run/smarton-customer-idp-edge
[ -d "$root" ] && [ ! -L "$root" ] && [ "$(stat -c %u:%g:%a "$root")" = 0:101:750 ] || hold
for f in activation-scope.txt issuer-ca.pem; do
  p="$root/$f"
  [ -f "$p" ] && [ ! -L "$p" ] && [ "$(stat -c '%u:%g:%a:%h' "$p")" = 0:101:440:1 ] || hold
  size=$(stat -c %s "$p"); [ "$size" -gt 0 ] && [ "$size" -le 65536 ] || hold
done
[ "$(cat "$root/activation-scope.txt")" = "$(cat /etc/nginx/smarton-customer-idp-scope.txt)" ] || hold
actual=$(sha256sum "$root/activation-scope.txt")
[ "${actual%% *}" = "${SMARTON_CUSTOMER_IDP_EDGE_APPROVAL_SHA256:-}" ] || hold
# HTTPS ends only at the independently reviewed public platform edge. No
# user-supplied forwarding headers are read as evidence of a trusted channel.
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  /usr/sbin/nginx -c /etc/nginx/smarton-customer-idp.conf -g 'daemon off;'
