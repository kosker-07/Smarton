#!/bin/bash
# Execute only after successful 075 local operator fresh/verify-marker on dedicated hosted CI.
set -euo pipefail
[ "${SMARTON_075_CI_DISPOSABLE:-}" = yes ] && [ "${SMARTON_076_CI_DISPOSABLE:-}" = yes ]
[ "$SMARTON_LOCAL_075_ROOT" = "$RUNNER_TEMP/smarton-075-fixture" ]
: "${SMARTON_LOCAL_075_PROXY_BUILT_ID:?exact 075 built proxy required}"
[[ "$SMARTON_LOCAL_075_PROXY_BUILT_ID" =~ ^sha256:[a-f0-9]{64}$ ]]
private="${SMARTON_078_CI_DISPOSABLE:-no}"
[[ "$private" == yes || "$private" == no ]]
if [[ "$private" == yes ]]; then
  export SMARTON_078_CI_DISPOSABLE=yes
  [[ ! -e "$RUNNER_TEMP/oidc078-host-driver" && ! -L "$RUNNER_TEMP/oidc078-host-driver" ]]
fi
# Read-only, exact-port preflight before preparing/binding a mutable fixture.
# Recheck at relay time because this snapshot has no reservation semantics.
python3 -I tests/deploy/owner_local_079_ports.py
compose() { docker compose -p smarton-owner-local-075 -f deploy/smarton/compose.owner-local-075.yaml --profile operator --profile release "$@"; }
customer_state="$(compose ps -a -q customer)"
proxy_state="$(compose ps -a -q proxy)"
[ -z "$customer_state" ]
[ -z "$proxy_state" ]
python tests/deploy/oidc_076_prepare.py
if [[ "$private" == yes ]]; then
  docker run --rm --network none --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges \
    -v "$SMARTON_LOCAL_075_ROOT/customer/secrets/smarton-oidc-policy.json:/run/oidc078-policy.json:ro" \
    -v "$PWD/tests/deploy/oidc_078_policy.py:/app/oidc_078_policy.py:ro" \
    --entrypoint /usr/bin/python3 smarton-owner-local-075-customer /app/oidc_078_policy.py
fi
# Actual narrowly mounted local approval/apply (disposable controlled identity only).
bash tests/deploy/oidc_077_onboard.sh
compose run --rm --no-deps operator verify
# Create (but never start) the controlled customer first so Compose owns
# the exact internal edge network. DB-only bootstrap creates database only.
compose076() {
  if [[ "$private" == yes ]]; then compose -f tests/deploy/compose.oidc-078-ci.yaml "$@";
  else compose -f tests/deploy/compose.oidc-076-ci.yaml "$@"; fi
}
compose076 up --no-start --no-deps --no-build customer
customer="$(compose076 ps -a -q customer)"
[ -n "$customer" ]
docker inspect "$customer" | python -c 'import json,sys; d=json.load(sys.stdin)[0]; assert d["State"]["Status"]=="created" and d["Config"]["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075" and d["Config"]["Labels"]["com.docker.compose.service"]=="customer" and not d["HostConfig"]["PortBindings"]'
docker network inspect smarton-owner-local-075_edge | python -c 'import json,sys; d=json.load(sys.stdin)[0]; assert d["Internal"] is True and d["Name"]=="smarton-owner-local-075_edge" and d["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075" and [x["Subnet"] for x in d["IPAM"]["Config"]]==["172.29.241.0/29"]'
# Dedicated isolated test issuer; no host listener.
if docker container inspect smarton-local-076-issuer >/dev/null 2>&1; then exit 2; fi
relay_pid=
relay_log=
host_driver=
cleanup076() {
  if [ -n "$relay_pid" ]; then
    # The exact CI timeout supervisor bounds the wait and kills its child.
    wait "$relay_pid" 2>/dev/null || true
  fi
  if [ -n "$relay_log" ] && [ -f "$relay_log" ]; then
    grep -E '^(fixed local TLS relay (127\.0\.0\.1:443 active \(no public listener\)|HOLD)|fixed private TLS relays (127\.0\.0\.1:443 and :8444 active \(no public listener\)|HOLD))$' "$relay_log" || true
    rm -f -- "$relay_log"
  fi
  if [[ -n "$host_driver" && "$host_driver" == "$RUNNER_TEMP/oidc078-host-driver" ]]; then rm -rf -- "$host_driver"; fi
  docker rm -f smarton-local-076-issuer >/dev/null 2>&1 || true
}
trap cleanup076 EXIT
docker run -d --name smarton-local-076-issuer --network smarton-owner-local-075_edge --ip 172.29.241.4 --network-alias smarton-local-issuer.test --sysctl net.ipv4.ip_unprivileged_port_start=0 -e SMARTON_078_CI_DISPOSABLE="$private" \
  --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges \
  -v "$SMARTON_LOCAL_075_ROOT/oidc076:/run/oidc076:ro" \
  -v "$PWD/tests/deploy/oidc_076_issuer.py:/app/oidc_076_issuer.py:ro" \
  --entrypoint /usr/bin/python3 smarton-owner-local-075-customer /app/oidc_076_issuer.py >/dev/null
compose076 up -d --wait --no-deps --no-build customer
compose076 up -d --no-deps --no-build proxy
# Exact 075 relay validates proxy image, same internal network/IPv4 .2,
# and absence of Docker port publication before binding only 127.0.0.1:443.
echo '076 phase: check host loopback port availability'
port_inventory() { if [[ "$private" == yes ]]; then ss -H -ltn '( sport = :443 or sport = :8444 )'; else ss -H -ltn 'sport = :443'; fi; }
# The old message hardcoded 443 even in private mode which also checks 8444.
# Report each fixed port separately; keep any occupied port a hard failure.
python3 -I tests/deploy/owner_local_079_ports.py
echo '076 phase: validate exact proxy and internal edge identity'
proxy="$(compose076 ps -q proxy)"
edge="$(docker network inspect smarton-owner-local-075_edge | python -c 'import json,sys; d=json.load(sys.stdin)[0]; assert d["Internal"] is True and d["Name"]=="smarton-owner-local-075_edge" and d["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075"; print(d["Id"])')"
[ -n "$proxy" ] && [ -n "$edge" ] || { echo '076 HOLD: proxy or edge identity missing'; exit 1; }
docker inspect "$proxy" | python -c 'import json,sys; d=json.load(sys.stdin)[0]; n=d["NetworkSettings"]["Networks"]; assert d["State"]["Running"] is True and d["Config"]["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075" and d["Config"]["Labels"]["com.docker.compose.service"]=="proxy" and d["Image"]==sys.argv[1] and not d["HostConfig"]["PortBindings"] and not any((d["NetworkSettings"].get("Ports") or {}).values()) and set(n)=={"smarton-owner-local-075_edge"} and n["smarton-owner-local-075_edge"]["IPAddress"]=="172.29.241.2" and n["smarton-owner-local-075_edge"]["NetworkID"]==sys.argv[2]' "$SMARTON_LOCAL_075_PROXY_BUILT_ID" "$edge" || { echo '076 HOLD: exact proxy/edge inspection rejected'; exit 1; }
echo '076 passed: exact private proxy and edge identity'
relay_log="$(mktemp "$RUNNER_TEMP/local076-relay.XXXXXX")"
if [[ "$private" == yes ]]; then
  issuer="$(docker container inspect smarton-local-076-issuer --format '{{.Id}}')"
  customer_image="$(docker image inspect smarton-owner-local-075-customer --format '{{.Id}}')"
  docker inspect "$issuer" | python -c 'import json,sys; d=json.load(sys.stdin)[0]; h=d["HostConfig"]; n=d["NetworkSettings"]["Networks"]; assert d["Id"]==sys.argv[1] and d["Image"]==sys.argv[2] and d["State"]["Running"] is True and d["Config"]["User"]=="65534:65534" and set(n)=={"smarton-owner-local-075_edge"} and n["smarton-owner-local-075_edge"]["IPAddress"]=="172.29.241.4" and n["smarton-owner-local-075_edge"]["NetworkID"]==sys.argv[3] and not h["PortBindings"] and not h["Privileged"] and h["ReadonlyRootfs"] is True and "ALL" in h["CapDrop"] and not h.get("CapAdd") and all(not x.get("RW") for x in d["Mounts"] if x["Type"]=="bind")' "$issuer" "$customer_image" "$edge"
  mkdir -m 0700 "$RUNNER_TEMP/oidc078-host-driver"
  host_driver="$RUNNER_TEMP/oidc078-host-driver"
  for n in password otp ca.pem; do sudo -n install -o "$(id -u)" -g "$(id -g)" -m 0400 "$SMARTON_LOCAL_075_ROOT/oidc076-driver/$n" "$host_driver/$n"; done
  sudo -n timeout --signal=TERM --kill-after=5s 75s python3 -I "$PWD/deploy/smarton/local-loopback-078.py" >"$relay_log" 2>&1 &
else
  sh deploy/smarton/local-owner-075.sh relay >"$relay_log" 2>&1 &
fi
relay_pid=$!
echo '076 phase: exact bounded relay started'
for i in $(seq 1 30); do
  if ! kill -0 "$relay_pid"; then
    relay_rc=0
    wait "$relay_pid" || relay_rc=$?
    relay_pid=
    echo "076 HOLD: relay exited before readiness, rc=$relay_rc"
    exit 1
  fi
  if curl -q --noproxy '*' -sS --max-time 4 --cacert "$SMARTON_LOCAL_075_ROOT/web-client-ca.pem" --resolve smarton.localhost:443:127.0.0.1 -o /dev/null https://smarton.localhost/customer/; then break; fi
  sleep 1
done
echo '076 phase: verify relay HTTPS and anonymous boundaries'
sh deploy/smarton/local-owner-075.sh check
if [[ "$private" == yes ]]; then
  port_inventory | python -c 'import sys; rows=[x.split() for x in sys.stdin if x.strip()]; assert sorted(r[3] for r in rows)==["127.0.0.1:443","127.0.0.1:8444"]'
  [ "$(curl -q --noproxy '*' -sS --max-time 5 --cacert "$host_driver/ca.pem" --resolve smarton-owner-idp.localhost:8444:127.0.0.1 -o /dev/null -w '%{http_code}' https://smarton-owner-idp.localhost:8444/authorize)" = 400 ]
  echo '078 actual fixed loopback TLS customer and issuer verified'
  python tests/deploy/oidc_076_driver.py
else
ss -H -ltn 'sport = :443' | python -c 'import sys; rows=[x.split() for x in sys.stdin if x.strip()]; assert rows and all(r[3]=="127.0.0.1:443" for r in rows)'
echo '076 phase: actual OIDC driver now starts'
docker run --rm --network smarton-owner-local-075_edge --ip 172.29.241.5 --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges \
  -v "$SMARTON_LOCAL_075_ROOT/oidc076-driver:/run/oidc076:ro" \
  -v "$PWD/tests/deploy/oidc_076_driver.py:/app/oidc_076_driver.py:ro" \
  --entrypoint /usr/bin/python3 smarton-owner-local-075-customer /app/oidc_076_driver.py
fi
# After the real OIDC test, wait for the reviewed CI-only supervisor's own
# fixed 75-second bound. Never signal a process by name or use early kill.
relay_rc=0
wait "$relay_pid" || relay_rc=$?
relay_pid=
test "$relay_rc" = 124
python3 -I tests/deploy/owner_local_079_ports.py
if [[ "$private" == yes ]]; then
  grep -Fx 'fixed private TLS relays 127.0.0.1:443 and :8444 active (no public listener)' "$relay_log"
else
  grep -Fx 'fixed local TLS relay 127.0.0.1:443 active (no public listener)' "$relay_log"
fi
rm -f -- "$relay_log"
relay_log=
echo '{"actualOidcLifecycleAndRelayCleanup":true,"actualOwnerLogin":false,"externalProviderCalls":0}'

