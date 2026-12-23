#!/bin/bash
# Only an independently reviewed, already bootstrapped private owner-local system.
# Never a CI fixture, production deploy, provider connection, or existing DB reset.
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")/../.."; REPO=$(pwd -P)
hold(){ echo 'Owner-local SMARTon HOLD; no final result assumed. Do not rerun/reset without diagnosis.' >&2; exit 2; }
[ "${SMARTON_LOCAL_079_OWNER_APPROVED:-}" = yes ] || hold
for key in SMARTON_075_CI_DISPOSABLE SMARTON_076_CI_DISPOSABLE SMARTON_078_CI_DISPOSABLE DOCKER_HOST DOCKER_CONTEXT COMPOSE_FILE COMPOSE_PROJECT_NAME; do [ -z "${!key:-}" ] || hold; done
: "${SMARTON_LOCAL_075_ROOT:?private external root}" "${SMARTON_LOCAL_079_REVIEWED_COMMIT:?independent source pin}"
R="$SMARTON_LOCAL_075_ROOT"; [[ "$R" = /* && "$R" != / && "$(realpath -e -- "$R")" = "$R" && "$R" != "$REPO" && "$R" != "$REPO/"* && "$R" != */smarton-075-fixture ]] || hold
[[ "$SMARTON_LOCAL_079_REVIEWED_COMMIT" =~ ^[a-f0-9]{40}$ ]] && [ "$(git rev-parse HEAD)" = "$SMARTON_LOCAL_079_REVIEWED_COMMIT" ] && [ -z "$(GIT_OPTIONAL_LOCKS=0 git status --porcelain --untracked-files=all)" ] || hold
[ "$(uname -s)" = Linux ] || hold
case "$(docker context inspect --format '{{.Endpoints.docker.Host}}')" in unix://*) ;; *) hold;; esac
engine=$(docker info --format '{{.OperatingSystem}}'); [[ "$engine" != *Desktop* && "$engine" != *desktop* ]] || hold
for tool in python3 curl sudo ss ip timeout; do command -v "$tool" >/dev/null || hold; done
[ "${SMARTON_PRIVATE_IDP_ROUTE_ENABLE:-}" = 1 ] && [ "${SMARTON_LOCAL_075_PROXY_REVIEWED:-}" = yes ] && [ "${SMARTON_LOCAL_077_ISSUER_REVIEWED:-}" = yes ] && [ "${SMARTON_LOCAL_077_BROWSER_ROUTE_REVIEWED:-}" = yes ] || hold
ports_free(){ local a b; a=$(ss -H -ltn 'sport = :443') || hold; b=$(ss -H -ltn 'sport = :8444') || hold; [ -z "$a" ] && [ -z "$b" ] || hold; }
compose(){ docker compose -p smarton-owner-local-075 -f deploy/smarton/compose.owner-local-075.yaml -f deploy/smarton/compose.owner-private-idp-077.yaml "$@"; }
network(){ docker network inspect "$1" | python3 -I -c 'import json,sys,re; d=json.load(sys.stdin)[0]; assert d["Name"]==sys.argv[1] and d["Internal"] is True and d["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075" and [i["Subnet"] for i in d["IPAM"]["Config"]]==[sys.argv[2]] and re.fullmatch(r"[a-f0-9]{64}",d["Id"]); print(d["Id"])' "$1" "$2"; }
sha_image(){ local actual; actual=$(docker image inspect "$1" --format '{{.Id}}'); [[ "$2" =~ ^sha256:[a-f0-9]{64}$ ]] && [ "$actual" = "$2" ] || hold; }
verify_target(){
 : "${SMARTON_LOCAL_079_DB_CONTAINER_ID:?reviewed DB container ID}" "${SMARTON_LOCAL_079_DB_IMAGE_ID:?reviewed DB image ID}" "${SMARTON_LOCAL_079_OPERATOR_IMAGE_ID:?reviewed operator image ID}" "${SMARTON_LOCAL_079_CUSTOMER_IMAGE_ID:?reviewed customer image ID}" "${SMARTON_LOCAL_075_PROXY_BUILT_ID:?reviewed proxy image ID}"
 [[ "$SMARTON_LOCAL_079_DB_CONTAINER_ID" =~ ^[a-f0-9]{64}$ ]] && [[ "$SMARTON_LOCAL_079_DB_IMAGE_ID" =~ ^sha256:[a-f0-9]{64}$ ]] || hold
 dbnet=$(network smarton-owner-local-075_database 172.30.74.0/24); edge=$(network smarton-owner-local-075_edge 172.29.241.0/29)
 sha_image smarton-owner-local-075-operator "$SMARTON_LOCAL_079_OPERATOR_IMAGE_ID"; sha_image smarton-owner-local-075-customer "$SMARTON_LOCAL_079_CUSTOMER_IMAGE_ID"; sha_image smarton-owner-local-075-proxy "$SMARTON_LOCAL_075_PROXY_BUILT_ID"
 db=$(compose ps -q smarton-owner-local-074-db); [ -n "$db" ] || hold
 docker inspect "$db" | python3 -I deploy/smarton/verify-owner-local-target-079.py "$R" "$REPO" "$SMARTON_LOCAL_079_DB_CONTAINER_ID" "$SMARTON_LOCAL_079_DB_IMAGE_ID" "$dbnet"
 docker volume inspect smarton-owner-local-075_local-db-data | python3 -I -c 'import json,sys; d=json.load(sys.stdin)[0]; assert d["Name"]=="smarton-owner-local-075_local-db-data" and d["Driver"]=="local" and d["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075" and d["Labels"]["com.docker.compose.volume"]=="local-db-data" and not d.get("Options")'
 docker inspect "${SMARTON_LOCAL_077_ISSUER_CONTAINER_ID:?reviewed issuer container ID}" | python3 -I deploy/smarton/verify-private-issuer-077.py "$R" "${SMARTON_LOCAL_077_ISSUER_MOUNTS_SHA256:?reviewed mounts}" "$SMARTON_LOCAL_077_ISSUER_CONTAINER_ID" "${SMARTON_LOCAL_077_ISSUER_IMAGE_ID:?reviewed issuer image}" "$edge"
}
verify_inputs(){
 : "${SMARTON_LOCAL_079_POLICY_SHA256:?reviewed actual owner policy SHA}" "${SMARTON_LOCAL_079_REQUEST_SHA256:?reviewed actual owner binding request SHA}"
 sudo -n python3 -I - "$R" "$SMARTON_LOCAL_079_POLICY_SHA256" "$SMARTON_LOCAL_079_REQUEST_SHA256" <<'PY'
import json,hashlib,stat,sys,re
from pathlib import Path
r=Path(sys.argv[1]);sha=lambda b:hashlib.sha256(b).hexdigest()
def protected(p,uid,gid,mode,lim):
 assert p.resolve(strict=True)==p
 s=p.lstat();assert stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_gid==gid and stat.S_IMODE(s.st_mode)==mode and s.st_nlink==1 and 0<s.st_size<=lim
 return s
def read(p,lim):
 s=protected(p,0,65534,0o440,lim);b=p.read_bytes();assert len(b)==s.st_size;return b
for dir in (r/'operator',r/'operator/previous-passwords',r/'owner-onboarding'):
 assert dir.resolve(strict=True)==dir
 t=dir.lstat();assert stat.S_ISDIR(t.st_mode) and t.st_uid==0 and t.st_gid==0 and stat.S_IMODE(t.st_mode)==0o700
for p in (r/'operator/admin-password',r/'operator/cluster.json',r/'operator-ca/smarton-db-ca.pem',r/'operator/previous-passwords/tenant_onboarding_issuer',r/'operator/previous-passwords/tenant_onboarding_runtime'):
 protected(p,0,0,0o400,131072)
protected(r/'customer/secrets/smarton-private-idp-ca.pem',0,65534,0o440,131072)
pd=read(r/'customer/secrets/smarton-oidc-policy.json',131072);rd=read(r/'owner-onboarding/owner-approved-binding.json',4096)
assert re.fullmatch('[a-f0-9]{64}',sys.argv[2]) and re.fullmatch('[a-f0-9]{64}',sys.argv[3]) and sha(pd)==sys.argv[2] and sha(rd)==sys.argv[3]
p=json.loads(pd);q=json.loads(rd);issuer='https://smarton-owner-idp.localhost:8444'
assert tuple(p[k] for k in ('issuer','authorization_endpoint','token_endpoint','jwks_endpoint'))==(issuer,issuer+'/authorize',issuer+'/token',issuer+'/jwks')
assert p['provider_ref'] not in ('local075','local076') and q['external_subject']!='owner-fixture' and q['tenant']!='fixture-tenant-076' and q['subject']!='fixture-owner-076'
assert p['provider_ref']==q['provider_ref'] and p['bindings'][q['external_subject']]=={'tenant':q['tenant'],'subject':q['subject']}
assert re.fullmatch('[a-f0-9]{64}',q['owner_evidence_sha256']) and re.fullmatch('[a-f0-9]{64}',q['approval_nonce'])
print('Exact independently approved private owner policy and request verified')
PY
}
windows_ports_free(){ if grep -qi microsoft /proc/sys/kernel/osrelease; then command -v powershell.exe >/dev/null || hold; local result; result=$(powershell.exe -NoProfile -NonInteractive -Command '$x=Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -in 443,8444 }; if ($x) { "occupied" } else { "free" }' | tr -d '\r') || hold; [ "$result" = free ] || hold; fi; }
stage(){
 D=$(mktemp -d /tmp/smarton-owner-079.XXXXXXXX); trap 'sudo -n rm -rf -- "$D"' EXIT
 mkdir "$D/admin" "$D/actor" "$D/public"
 sudo -n install -o0 -g0 -m0400 "$R/operator/admin-password" "$D/admin/admin-password"
 sudo -n install -o0 -g65534 -m0440 "$R/operator/cluster.json" "$D/public/cluster.json"
 sudo -n install -o0 -g65534 -m0440 "$R/operator-ca/smarton-db-ca.pem" "$D/public/ca.pem"
 sudo -n install -o0 -g65534 -m0440 "$R/owner-onboarding/owner-approved-binding.json" "$D/public/request.json"
 sudo -n install -o0 -g65534 -m0440 /dev/null "$D/public/policy.json"
 sudo -n chown 0:0 "$D/admin";sudo -n chmod 0700 "$D/admin"
 sudo -n chown 0:65534 "$D/actor" "$D/public";sudo -n chmod 0750 "$D/actor" "$D/public"
}
run(){ docker run --rm --network "$dbnet" --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges -e SMARTON_LOCAL_074_ENABLE=1 -e SMARTON_RUNTIME_PROFILE=local -e SMARTON_PROVIDER_MODE=local_chatgpt -e SMARTON_DELIVERY_AUTHORIZED=0 -e SMARTON_GA4_ENABLE=0 -v "$D/public:/run/local-077-public:ro" -v "$R/customer/secrets/smarton-oidc-policy.json:/run/local-077-public/policy.json:ro" --entrypoint /usr/local/bin/python3 "$@"; }
admin_action(){ run --user 0:0 -v "$D/admin:/run/local-077-admin:ro" "$SMARTON_LOCAL_079_OPERATOR_IMAGE_ID" /app/deploy/smarton/local-onboard-077.py "$1"; }
attest(){ admin_action "attest-$1" > "$D/attestation.tmp"; sudo -n install -o0 -g65534 -m0440 "$D/attestation.tmp" "$D/actor/attestation.json"; }
actor(){ run --user 65534:65534 -v "$D/actor:/run/local-077-actor:ro" "$SMARTON_LOCAL_079_OPERATOR_IMAGE_ID" /app/deploy/smarton/local-onboard-077.py "$1"; }
role(){ sudo -n install -o0 -g65534 -m0440 "$R/operator/previous-passwords/$1" "$D/actor/role-password"; }
clear_stage(){ sudo -n rm -rf -- "$D"; trap - EXIT; }
issuer_tls(){
 sudo -n timeout 10 python3 -I - "$R/customer/secrets/smarton-private-idp-ca.pem" "$1" "$2" <<'PYTLS'
import ssl,socket,sys
assert (sys.argv[2],sys.argv[3]) in (('172.29.241.4','443'),('127.0.0.1','8444'))
c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);c.load_verify_locations(cafile=sys.argv[1])
assert c.check_hostname and c.verify_mode==ssl.CERT_REQUIRED
with socket.create_connection((sys.argv[2],int(sys.argv[3])),timeout=5) as raw:
 with c.wrap_socket(raw,server_hostname='smarton-owner-idp.localhost') as tls: assert tls.getpeercert()
print('Dedicated issuer TLS hostname and CA verified')
PYTLS
}
verify_target;verify_inputs
case "${1:-}" in
 preflight) ports_free;windows_ports_free;echo 'Private owner topology/inputs ready; no owner account authenticated and no writes performed';;
 onboard) ports_free;windows_ports_free;[ "${SMARTON_LOCAL_079_ONBOARD_APPROVED:-}" = yes ] || hold
   [ -z "$(compose ps -q customer)" ] && [ -z "$(compose --profile release ps -q proxy)" ] || hold
   stage;attest approve;role tenant_onboarding_issuer;actor approve
   attest apply;role tenant_onboarding_runtime;actor apply
   admin_action verify-onboarded;clear_stage
   echo 'Exact owner-local onboarding verified; actual owner MFA/browser sign-in still required';;
 start) ports_free;windows_ports_free;stage;admin_action verify-onboarded;clear_stage
   sh deploy/smarton/local-owner-075.sh start
   customer=$(compose ps -q customer); [ "$(docker inspect "$customer" --format '{{.Image}}')" = "$SMARTON_LOCAL_079_CUSTOMER_IMAGE_ID" ] || hold;;
 relay) ports_free;windows_ports_free;stage;admin_action verify-onboarded;clear_stage
   customer=$(compose ps -q customer); [ "$(docker inspect "$customer" --format '{{.Image}}')" = "$SMARTON_LOCAL_079_CUSTOMER_IMAGE_ID" ] || hold
   code=$(curl -q --noproxy '*' --silent --show-error --max-time 5 --cacert "$R/web-client-ca.pem" --connect-to smarton.localhost:443:172.29.241.2:8443 -o /dev/null -w '%{http_code}' https://smarton.localhost/customer/); [ "$code" = 200 ] || hold
   issuer_tls 172.29.241.4 443
   exec sh deploy/smarton/local-owner-075.sh relay;;
 check) for p in 443 8444; do ss -H -ltn "sport = :$p" | python3 -I -c 'import sys; r=[x.split() for x in sys.stdin if x.strip()]; assert len(r)==1 and r[0][3]=="127.0.0.1:"+sys.argv[1]' "$p"; done
   sh deploy/smarton/local-owner-075.sh check
   issuer_tls 127.0.0.1 8444
   echo 'Exact two CA-verified loopback paths; actual owner login not yet independently verified';;
 *) hold;;
esac
