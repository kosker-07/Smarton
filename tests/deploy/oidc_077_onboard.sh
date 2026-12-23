#!/bin/bash
# Controlled dedicated hosted fixture only; no owner or external credentials.
set -euo pipefail
[ "${SMARTON_075_CI_DISPOSABLE:-}" = yes ] && [ "${SMARTON_076_CI_DISPOSABLE:-}" = yes ]
[ "$SMARTON_LOCAL_075_ROOT" = "$RUNNER_TEMP/smarton-075-fixture" ]
R="$SMARTON_LOCAL_075_ROOT"; D=$(mktemp -d "$RUNNER_TEMP/oidc077.XXXXXX"); umask 077
trap 'sudo -n rm -rf -- "$D"' EXIT
mkdir "$D/admin" "$D/actor" "$D/public"
sudo -n install -o 0 -g 0 -m 0400 "$R/operator/admin-password" "$D/admin/admin-password"
sudo -n install -o 0 -g 65534 -m 0440 "$R/operator/cluster.json" "$D/public/cluster.json"
sudo -n install -o 0 -g 65534 -m 0440 "$R/operator-ca/smarton-db-ca.pem" "$D/public/ca.pem"
python - "$D/request.tmp" <<'PY'
import sys,secrets,json
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps({'approval_nonce':secrets.token_hex(32),'external_subject':'owner-fixture','tenant':'fixture-tenant-076','subject':'fixture-owner-076','provider_ref':'local076','owner_evidence_sha256':secrets.token_hex(32)}))
PY
sudo -n install -o 0 -g 65534 -m 0440 "$D/request.tmp" "$D/public/request.json"
sudo -n install -o 0 -g 65534 -m 0440 /dev/null "$D/public/policy.json"
sudo -n chown 0:0 "$D/admin"; sudo -n chmod 0700 "$D/admin"
sudo -n chown 0:65534 "$D/actor" "$D/public"; sudo -n chmod 0750 "$D/actor" "$D/public"
image=$(docker image inspect smarton-owner-local-075-operator --format '{{.Id}}'); [[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
net=$(docker network inspect smarton-owner-local-075_database | python -c 'import json,sys; d=json.load(sys.stdin)[0]; assert d["Internal"] and d["Labels"]["com.docker.compose.project"]=="smarton-owner-local-075"; print(d["Id"])')
run() { docker run --rm --network "$net" --read-only --tmpfs /tmp:mode=1777 --cap-drop ALL --security-opt no-new-privileges -e SMARTON_LOCAL_074_ENABLE=1 -e SMARTON_RUNTIME_PROFILE=local -e SMARTON_PROVIDER_MODE=local_chatgpt -e SMARTON_DELIVERY_AUTHORIZED=0 -e SMARTON_GA4_ENABLE=0 -v "$D/public:/run/local-077-public:ro" -v "$R/customer/secrets/smarton-oidc-policy.json:/run/local-077-public/policy.json:ro" --entrypoint /usr/local/bin/python3 "$@"; }
attest() { run --user 0:0 -v "$D/admin:/run/local-077-admin:ro" "$image" /app/deploy/smarton/local-onboard-077.py "attest-$1" > "$D/attestation.tmp"; sudo -n install -o 0 -g 65534 -m 0440 "$D/attestation.tmp" "$D/actor/attestation.json"; }
actor() { run --user 65534:65534 -v "$D/actor:/run/local-077-actor:ro" "$image" /app/deploy/smarton/local-onboard-077.py "$1"; }
role() { sudo -n install -o 0 -g 65534 -m 0440 "$R/operator/previous-passwords/$1" "$D/actor/role-password"; }
denied() { if "$@" >/dev/null 2>&1; then echo 'unexpected local onboarding acceptance' >&2; exit 1; fi; }
verify_owner(){ run --user 0:0 -v "$D/admin:/run/local-077-admin:ro" "$image" /app/deploy/smarton/local-onboard-077.py verify-onboarded; }
denied verify_owner
attest apply; role tenant_onboarding_runtime; denied actor apply
attest approve; denied actor apply; denied actor approve
role tenant_onboarding_issuer
python - "$D/attestation.tmp" "$D/bad.tmp" <<'PY'
import json,sys
from pathlib import Path
x=json.loads(Path(sys.argv[1]).read_text()); x['policySHA256']='0'*64
Path(sys.argv[2]).write_text(json.dumps(x,sort_keys=True,separators=(',',':')))
PY
sudo -n install -o 0 -g 65534 -m 0440 "$D/bad.tmp" "$D/actor/attestation.json"; denied actor approve
python - "$D/attestation.tmp" "$D/bad.tmp" <<'PY'
import json,sys,time
from pathlib import Path
x=json.loads(Path(sys.argv[1]).read_text());x['issuedAt']=int(time.time())-100;x['expiresAt']=x['issuedAt']+90
Path(sys.argv[2]).write_text(json.dumps(x,sort_keys=True,separators=(',',':')))
PY
sudo -n install -o 0 -g 65534 -m 0440 "$D/bad.tmp" "$D/actor/attestation.json"; denied actor approve
attest approve; actor approve; denied actor approve
attest apply; role tenant_onboarding_runtime; actor apply; denied actor apply
verify_owner
printf '%s\n' '{"actualSeparateAttestIssuerRuntime":true,"approvalApplyCommitted":true,"missingApprovalDenied":true,"crossActionDenied":true,"wrongRoleDenied":true,"tamperedReceiptDenied":true,"expiredReceiptDenied":true,"replayDenied":true,"productionApproved":false,"externalProviderCalls":0}'
