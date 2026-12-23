#!/bin/bash
# Execute only after successful 075 local operator fresh/verify-marker on dedicated hosted CI.
set -euo pipefail
[ "${SMARTON_075_CI_DISPOSABLE:-}" = yes ] && [ "${SMARTON_076_CI_DISPOSABLE:-}" = yes ]
[ "$SMARTON_LOCAL_075_ROOT" = "$RUNNER_TEMP/smarton-075-fixture" ]
: "${SMARTON_LOCAL_075_PROXY_BUILT_ID:?exact 075 built proxy required}"
[[ "$SMARTON_LOCAL_075_PROXY_BUILT_ID" =~ ^sha256:[a-f0-9]{64}$ ]]
compose() { docker compose -p smarton-owner-local-075 -f deploy/smarton/compose.owner-local-075.yaml --profile operator --profile release "$@"; }
[ -z "$(compose ps -q customer)" ] && [ -z "$(compose ps -q proxy)" ]
python tests/deploy/oidc_076_prepare.py
# Onboard only the mapped synthetic viewer using exact prior canonical roles, not admin writes.
compose run --rm --no-deps \
  -e SMARTON_076_CI_DISPOSABLE=yes \
  -v "$PWD/tests/deploy/oidc_076_onboard.py:/app/tests/deploy/oidc_076_onboard.py:ro" \
  -v "$PWD/deploy/smarton/onboard_customer.py:/app/deploy/smarton/onboard_customer.py:ro" \
  -v "$SMARTON_LOCAL_075_ROOT/oidc076/policy.json:/run/oidc076-policy:ro" \
  --entrypoint /usr/local/bin/python3 operator /app/tests/deploy/oidc_076_onboard.py
compose run --rm --no-deps operator verify
# Create (but never start) the controlled customer first so Compose owns
# the exact internal edge network. DB-only bootstrap creates database only.
compose076() { compose -f tests/deploy/compose.oidc-076-ci.yaml "$@"; }
compose076 up --no-start --no-deps --no-build customer
customer="$(compose076 ps -a -q customer)"
[ -n "$customer" ]
docker inspect "$customer" | python -c 'import json,sys; d=json.load(sys.stdin)[0]; assert d["State"]["Status"]=="created" and d["Config"]["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075" and d["Config"]["Labels"]["com.docker.compose.service"]=="customer" and not d["HostConfig"]["PortBindings"]'
docker network inspect smarton-owner-local-075_edge | python -c 'import json,sys; d=json.load(sys.stdin)[0]; assert d["Internal"] is True and d["Name"]=="smarton-owner-local-075_edge" and d["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075" and [x["Subnet"] for x in d["IPAM"]["Config"]]==["172.29.241.0/29"]'
# Dedicated isolated test issuer; no host listener.
if docker container inspect smarton-local-076-issuer >/dev/null 2>&1; then exit 2; fi
relay_pid=
relay_log=
cleanup076() {
  if [ -n "$relay_pid" ]; then
    # The exact CI timeout supervisor bounds the wait and kills its child.
    wait "$relay_pid" 2>/dev/null || true
  fi
  if [ -n "$relay_log" ] && [ -f "$relay_log" ]; then
    grep -Fx 'fixed local TLS relay 127.0.0.1:443 active (no public listener)' "$relay_log" || true
    rm -f -- "$relay_log"
  fi
  docker rm -f smarton-local-076-issuer >/dev/null 2>&1 || true
}
trap cleanup076 EXIT
docker run -d --name smarton-local-076-issuer --network smarton-owner-local-075_edge --ip 172.29.241.4 --network-alias smarton-local-issuer.test --sysctl net.ipv4.ip_unprivileged_port_start=0 \
  --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges \
  -v "$SMARTON_LOCAL_075_ROOT/oidc076:/run/oidc076:ro" \
  -v "$PWD/tests/deploy/oidc_076_issuer.py:/app/oidc_076_issuer.py:ro" \
  --entrypoint /usr/bin/python3 smarton-owner-local-075-customer /app/oidc_076_issuer.py >/dev/null
compose076 up -d --wait --no-deps --no-build customer
compose076 up -d --no-deps --no-build proxy
# Exact 075 relay validates proxy image, same internal network/IPv4 .2,
# and absence of Docker port publication before binding only 127.0.0.1:443.
test -z "$(ss -H -ltn 'sport = :443')"
relay_log="$(mktemp "$RUNNER_TEMP/local076-relay.XXXXXX")"
sh deploy/smarton/local-owner-075.sh relay >"$relay_log" 2>&1 &
relay_pid=$!
for i in $(seq 1 30); do
  kill -0 "$relay_pid"
  if curl -q --noproxy '*' -sS --max-time 4 --cacert "$SMARTON_LOCAL_075_ROOT/web-client-ca.pem" --resolve smarton.localhost:443:127.0.0.1 -o /dev/null https://smarton.localhost/customer/; then break; fi
  sleep 1
done
sh deploy/smarton/local-owner-075.sh check
ss -H -ltn 'sport = :443' | python -c 'import sys; rows=[x.split() for x in sys.stdin if x.strip()]; assert rows and all(r[3]=="127.0.0.1:443" for r in rows)'
docker run --rm --network smarton-owner-local-075_edge --ip 172.29.241.5 --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges \
  -v "$SMARTON_LOCAL_075_ROOT/oidc076-driver:/run/oidc076:ro" \
  -v "$PWD/tests/deploy/oidc_076_driver.py:/app/oidc_076_driver.py:ro" \
  --entrypoint /usr/bin/python3 smarton-owner-local-075-customer /app/oidc_076_driver.py
# After the real OIDC test, wait for the reviewed CI-only supervisor's own
# fixed 75-second bound. Never signal a process by name or use early kill.
relay_rc=0
wait "$relay_pid" || relay_rc=$?
relay_pid=
test "$relay_rc" = 124
test -z "$(ss -H -ltn 'sport = :443')"
grep -Fx 'fixed local TLS relay 127.0.0.1:443 active (no public listener)' "$relay_log"
rm -f -- "$relay_log"
relay_log=
echo '{"actualOidcLifecycleAndRelayCleanup":true,"actualOwnerLogin":false,"externalProviderCalls":0}'
