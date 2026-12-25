#!/bin/sh
set -eu
umask 077
hold(){ printf '%s\n' 'SMARTon customer stack HTTPS HOLD' >&2; exit 78; }
[ "$#" = 0 ] && [ "$(id -u):$(id -g)" = 101:101 ] || hold
[ "${SMARTON_CUSTOMER_STACK_HTTPS_REVIEW_ENABLE:-0}" = 1 ] || hold
r=/run/smarton-stack-https
[ -d "$r" ] && [ ! -L "$r" ] && [ "$(stat -c %u:%g:%a "$r")" = 0:101:750 ] || hold
[ "$(ls -A "$r" | sort | tr '\n' ' ')" = 'activation-scope.txt public.key public.pem ' ] || hold
for f in activation-scope.txt public.key public.pem; do
 p="$r/$f"; [ -f "$p" ] && [ ! -L "$p" ] && [ "$(stat -c '%u:%g:%a:%h' "$p")" = 0:101:440:1 ] || hold
done
cmp -s "$r/activation-scope.txt" /etc/nginx/smarton-stack-https-scope.txt || hold
actual=$(sha256sum "$r/activation-scope.txt")
[ "${actual%% *}" = "${SMARTON_CUSTOMER_STACK_HTTPS_APPROVAL_SHA256:-}" ] || hold
exec env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /usr/sbin/nginx -c /etc/nginx/smarton-stack-https.conf -g 'daemon off;'
