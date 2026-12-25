#!/bin/sh
set -eu
umask 077
hold(){ printf '%s\n' 'SMARTon two-realm identity HTTPS edge HOLD' >&2; exit 78; }
[ "$#" = 0 ] && [ "$(id -u):$(id -g)" = 101:101 ] || hold
[ "${SMARTON_TWO_REALM_EDGE_REVIEW_ENABLE:-0}" = 1 ] || hold
root=/run/smarton-two-realm-edge
[ -d "$root" ] && [ ! -L "$root" ] && [ "$(stat -c %u:%g:%a "$root")" = 0:101:750 ] || hold
[ "$(ls -A "$root" | sort | tr '\n' ' ')" = 'activation-scope.txt consent-ca.pem customer-ca.pem public.key public.pem ' ] || hold
for f in activation-scope.txt consent-ca.pem customer-ca.pem public.key public.pem; do
 p="$root/$f"
 [ -f "$p" ] && [ ! -L "$p" ] && [ "$(stat -c '%u:%g:%a:%h' "$p")" = 0:101:440:1 ] || hold
 size=$(stat -c %s "$p"); [ "$size" -gt 0 ] && [ "$size" -le 65536 ] || hold
done
cmp -s "$root/activation-scope.txt" /etc/nginx/smarton-two-realm-scope.txt || hold
actual=$(sha256sum "$root/activation-scope.txt")
[ "${actual%% *}" = "${SMARTON_TWO_REALM_EDGE_APPROVAL_SHA256:-}" ] || hold
# Exact pinned Alpine openssl with its own musl loader; no host apt drift.
openssl(){ set -- /opt/smarton-pki/lib/libc.musl-*.so.1 "$@"; loader="$1"; shift; "$loader" --library-path /opt/smarton-pki/lib /opt/smarton-pki/openssl "$@"; }
# Distinct issuer trusts, independently reviewed external server certificate.
for f in consent-ca.pem customer-ca.pem; do
 [ "$(grep -c '^-----BEGIN CERTIFICATE-----$' "$root/$f")" = 1 ] || hold
 openssl x509 -in "$root/$f" -checkend 0 -noout >/dev/null 2>&1 || hold
 openssl x509 -in "$root/$f" -noout -ext basicConstraints | grep -q 'CA:TRUE' || hold
done
a=$(openssl x509 -in "$root/customer-ca.pem" -pubkey -noout | sha256sum)
b=$(openssl x509 -in "$root/consent-ca.pem" -pubkey -noout | sha256sum)
[ "$a" != "$b" ] || hold
openssl x509 -in "$root/public.pem" -checkend 0 -checkhost identity.smarton.4you-tech.com -noout >/dev/null 2>&1 || hold
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /usr/sbin/nginx -c /etc/nginx/smarton-two-realm.conf -g 'daemon off;'
