"""Offline exact release inventory for the reviewed six-service customer topology.

This is a review-only *preflight*, not a Railway deployer or an approval verifier.
It never reads runtime env values, secret files or a live service. A successful
check means only that the proposed inventory and pinned boundary source agree.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

BASE_REVIEW = "5049c4d865c4b1f3e9796d9252825794447ff42c"
REVIEW_NAME = "customer-product-services.review.json"
HOLD = 78
MAX_MANIFEST = 65536
MAX_PINNED_FILE = 2 << 20
PINS = {
    "Dockerfile.railway-customer-mtls.dockerignore": "6042f53742385caf1f790b2721a99d2ac7eb34b7",
    "deploy/smarton/Dockerfile.railway-postgres-customer-idp.dockerignore": "2c06357ffa9cd2ee74ee38d0e7767014ef35abcf",
    "deploy/smarton/Dockerfile.railway-postgres-customer-vault.dockerignore": "6b16768e8aa8aed8cb4f68b92a5de5eb82766aa7",
    "deploy/smarton/customer-idp-edge/upstream-headers.conf": "15ec62a69463c90f8edfedf4e690ff624c703759",
    "deploy/smarton/customer_db_vault_operator.py": "de18684bed46012cc8c857135457709d305cabf5",
    "deploy/smarton/railway-postgres-final.sh": "302caf2a533d047dd3c9b473578082d20e2b7369",
    "tests/customer-idp/identity-db-product.sh": "0e90210f289bca411bed6e8cc051f93ce2fcf069",
    "deploy/smarton/railway-customer-deployment.review.json": "f52e55c8812ec855e8b08c2513729ca31803e4f5",
    "Dockerfile.railway-customer-mtls": "1007070e532dc8667d5940c3372169358f27add3",
    "Dockerfile.customer-key-enrollment": "77b9e6d66b25edca1185c67e202adbcca620f1ae",
    "Dockerfile.customer-key-enrollment.dockerignore": "d923dd1ca0d52ac9e8510478f654b6b84547872e",
    "deploy/smarton/Dockerfile.railway-postgres-customer-vault": "4fc6ea394521e067acaefe60aaa60035b0effe67",
    "deploy/smarton/railway-pg-customer-vault-entry.sh": "4b7e68c611d0ad85de21670bd0ab0a9a4cf8a60a",
    "deploy/smarton/railway-customer-mtls-entry.py": "410d2269956a2ef7bb99c914af999ceb2fcda55f",
    "deploy/smarton/customer-idp/Dockerfile": "aa991597965cab0b7eb52293de47d3b5603c5778",
    "deploy/smarton/customer-idp-edge/Dockerfile": "d69c47d9555d35d5ae7f329910204c6e73b34a86",
    "internal/runtime/customer_key_gateway.py": "18fadf8a8cc3436043bdff11aa40cb446fc9406d",
    "internal/runtime/customer_key_enrollment.py": "e8915a2528bdaaa2f44aa53ac2da2daeeae76f83",
    "internal/runtime/railway_customer_mtls_main.py": "a885e7a88e6685911315fa86cd1a8209bc60e8ca",
    "internal/runtime/railway_customer_db_params.py": "723e7117d069556be83e9c6bc099ac763894cc61",
    "internal/runtime/railway_mtls_customer.py": "3d3c85d5947449f2e08ce7bd7d33113d4e4d2357",
    "deploy/smarton/customer-idp/entry.sh": "35df72d229696dd8cbf69455b97da0545ad455b7",
    "deploy/smarton/customer-idp-edge/entry.sh": "8c9c22daf1ec06162e755fe97dcd50087a9400c6",
    "deploy/smarton/customer-idp-edge/nginx.conf": "2934943ff1e59a12d3f76f58ee2885da1282ffe3",
    "deploy/smarton/customer-idp/smarton-customers-realm.json": "412bd86dfef9e120b2bf0fc4b9fc91a8286ca61b",
    "deploy/smarton/customer-idp/activation-scope.txt": "23820f0896466ea74502e20387f457e6a521f77d",
    "deploy/smarton/customer-idp-edge/activation-scope.txt": "47053e1a4fadc0f5ff50fff61f5476311e338c1e",
    "deploy/smarton/Dockerfile.railway-postgres-customer-idp": "118e9983e59fe045ec193e8ab57a012f080024ee",
    "deploy/smarton/railway-pg-customer-idp-entry.sh": "a05cf6fafabbb253f784300cf01ad74be805faa2",
    "tests/deploy/railway_customer_vault_pair_ci.py": "3a5f610b902625a9f1ac3e36725d4ea7c775d0df",
}

READER_ROLES = sorted({
    "a13_customer_reader", "browser_session_runtime", "connector_audit",
    "connector_reader", "customer_budget_reader", "customer_strategy_requester",
    "ga4_customer_reader", "ga4_report_reader", "gm_customer_draft_reader",
    "gm_final_status_reader", "gm_readiness_reader", "oidc_challenge_runtime",
    "profile_reader", "queue_reviewer", "queue_runtime", "session_issuer",
    "session_resolver", "session_revoker", "snapshot_reader",
})
# Exact 14 configured in the previously successful v4 three-image fixture.
CONFIGURED_READER_ROLES = sorted({
    "snapshot_reader", "queue_runtime", "queue_reviewer", "session_resolver",
    "session_issuer", "session_revoker", "connector_reader", "connector_audit",
    "oidc_challenge_runtime", "browser_session_runtime", "profile_reader",
    "ga4_customer_reader", "ga4_report_reader", "customer_budget_reader",
})
READER_ENV = sorted(
    ["SMARTON_RAILWAY_DB_CA_B64", "SMARTON_CUSTOMER_OIDC_POLICY_B64",
     "SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64", "SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64",
     "SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64"] +
    [prefix + role.upper() + suffix for role in CONFIGURED_READER_ROLES
     for prefix, suffix in (("SMARTON_DB_", ""), ("SMARTON_RAILWAY_DB_CLIENT_", "_CERT_B64"),
                            ("SMARTON_RAILWAY_DB_CLIENT_", "_KEY_B64"))]
)

def _service(*, image, context, user, port, protocol, domain, upstreams, env, secret_vars, mount, volume, role_names):
    # Neither start override nor public generated/TCP endpoint belongs to this
    # profile. "env" is candidate nonsecret runtime config, not live consent.
    return dict(
        dockerfile=image, buildContext=context, imageUser=user, runtimeUidOverride=None,
        startCommand=None, predeployCommand=None, cron=None, automaticDeployment=False,
        replicas=1, port=port, protocol=protocol, requestedPublicDomain=domain,
        generatedPublicDomain=False, publicTcpProxy=False, privateUpstreams=upstreams,
        healthcheckPath="/health" if domain else None, healthcheckIsAcceptance=False,
        expectedNonsecretRuntimeEnv=env, protectedVariableNames=sorted(secret_vars),
        requiredProtectedReadOnlyMount=mount, distinctPersistentVolume=volume,
        databaseRoles=sorted(role_names)
    )

def expected_manifest():
    service = _service
    reader = service(
        image="Dockerfile.railway-customer-mtls", context=".", user="65534:65534",
        port=8080, protocol="platform-https-to-http", domain="smarton.4you-tech.com",
        upstreams=["smarton-customer-db.railway.internal:5432; mTLS",
                   "smarton-customer-key-enrollment.railway.internal:8444; pinned literal private IPv4 + mTLS",
                   "https://identity.smarton.4you-tech.com; verified TLS"],
        env={"PORT":"8080", "SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE":"1",
             "SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE":"1", "SMARTON_ORIGIN":"https://smarton.4you-tech.com",
             "SMARTON_DATABASE":"smarton", "SMARTON_OIDC_ENABLE":"1",
             "SMARTON_PROVIDER_MODE":"local_chatgpt", "SMARTON_DELIVERY_AUTHORIZED":"0",
             "SMARTON_GA4_ENABLE":"0", "SMARTON_PROFILE_ENABLE":"1",
             "SMARTON_GA4_CUSTOMER_ENABLE":"1", "SMARTON_GA4_CUSTOMER_READ_AUTHORIZED":"1",
             "SMARTON_GA4_EXTENDED_ENABLE":"1","SMARTON_GA4_EXTENDED_READ_AUTHORIZED":"1",
             "SMARTON_CUSTOMER_BUDGET_READ_ENABLE":"1","SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED":"1",
             "SMARTON_CUSTOMER_KEY_GATEWAY_ENABLE":"1"},
        secret_vars=READER_ENV,
        mount={"path":"/run/smarton-key-gateway","rootOwned":True,"readOnly":True,
               "directoryOwnerMode":"0:65534:0750","fileOwnerMode":"0:65534:0440",
               "accessibleToImageUser":"65534:65534","files":["gateway.key","gateway.pem","route.json","server-ca.pem"],
               "purpose":"transport-only, never vault-writer or provider key"},
        volume=None, role_names=CONFIGURED_READER_ROLES,
    )
    db = service(
        image="deploy/smarton/Dockerfile.railway-postgres-customer-vault", context=".",
        user="root-entry-to-postgres", port=5432, protocol="private-postgres-mTLS-and-SCRAM",
        domain=None, upstreams=[],
        env={"SMARTON_CUSTOMER_PG_ENABLE":"1","SMARTON_CUSTOMER_PG_FRESH_CLUSTER":"1",
             "SMARTON_CUSTOMER_PG_PHASE":"runtime","SMARTON_CUSTOMER_PG_PROFILE":"business-key-v2",
             "SMARTON_CUSTOMER_DB_HOST":"smarton-customer-db.railway.internal",
             "SMARTON_CUSTOMER_PG_RUNTIME_APPROVED":"1"},
        secret_vars=["SMARTON_CUSTOMER_DB_SERVER_CA_B64","SMARTON_CUSTOMER_DB_SERVER_CERT_B64",
                     "SMARTON_CUSTOMER_DB_SERVER_KEY_B64","SMARTON_CUSTOMER_DB_CLIENT_CA_B64",
                     "SMARTON_CUSTOMER_DB_CLIENT_CRL_B64"],
        mount=None, volume={"id":"fresh-customer-business-v4-only","mountPath":"/var/lib/postgresql/data",
                            "ownerDatabaseReuse":False,"identityDatabaseReuse":False},
        role_names=READER_ROLES + ["vault_writer"]
    )
    key = service(
        image="Dockerfile.customer-key-enrollment", context=".", user="65534:65534", port=8444,
        protocol="private-pinned-mTLS", domain=None, upstreams=["smarton-customer-db.railway.internal:5432; mTLS"],
        env={"SMARTON_KEY_ENROLLMENT_ENABLE":"1"}, secret_vars=[],
        mount={"path":"/run/secrets/smarton-key-enrollment","rootOwned":True,"readOnly":True,
               "directoryOwnerMode":"0:65534:0750","fileOwnerMode":"0:65534:0440",
               "accessibleToImageUser":"65534:65534",
               "files":["db-ca.pem","db-client.key","db-client.pem","db-password","gateway-ca.pem","master.key",
                        "scope.json","server.key","server.pem","view.key"],
               "purpose":"one explicitly approved tenant and subject only"},
        volume=None, role_names=["vault_writer"],
    )
    identity_db = service(
        image="deploy/smarton/Dockerfile.railway-postgres-customer-idp", context=".",
        user="root-entry-to-postgres", port=5432, protocol="private-postgres-server-TLS-and-SCRAM",
        domain=None, upstreams=[],
        env={"SMARTON_IDENTITY_DB_ENABLE":"1","SMARTON_IDENTITY_DB_FRESH_CLUSTER":"1",
             "SMARTON_IDENTITY_DB_HOST":"smarton-customer-idp-db.railway.internal",
             "SMARTON_IDENTITY_DB_PHASE":"runtime","SMARTON_IDENTITY_DB_RUNTIME_APPROVED":"1"},
        secret_vars=["SMARTON_IDENTITY_DB_SERVER_CA_B64","SMARTON_IDENTITY_DB_SERVER_CERT_B64","SMARTON_IDENTITY_DB_SERVER_KEY_B64"],
        mount=None, volume={"id":"fresh-customer-identity-v1-only","mountPath":"/var/lib/postgresql/data",
                            "ownerDatabaseReuse":False,"customerDatabaseReuse":False},
        role_names=["smarton_identity"],
    )
    identity = service(
        image="Dockerfile", context="deploy/smarton/customer-idp", user="1000:0", port=8443,
        protocol="private-https-server-TLS", domain=None,
        upstreams=["smarton-customer-idp-db.railway.internal:5432; server TLS + unique SCRAM"],
        env={"SMARTON_CUSTOMER_IDP_ENABLE":"1","SMARTON_CUSTOMER_IDP_SECRET_SOURCE":"railway-env"},
        secret_vars=["SMARTON_CUSTOMER_IDP_SCOPE_B64","SMARTON_CUSTOMER_IDP_DB_PASSWORD_B64",
                     "SMARTON_CUSTOMER_IDP_DB_CA_B64","SMARTON_CUSTOMER_IDP_TLS_CERT_B64","SMARTON_CUSTOMER_IDP_TLS_KEY_B64",
                     "SMARTON_CUSTOMER_IDP_APPROVAL_SHA256"],
        mount=None, volume=None, role_names=["smarton_identity"],
    )
    identity_edge = service(
        image="Dockerfile", context="deploy/smarton/customer-idp-edge", user="101:101", port=8080,
        protocol="platform-https-to-http", domain="identity.smarton.4you-tech.com",
        upstreams=["smarton-customer-idp.railway.internal:8443; verified server TLS"],
        env={"PORT":"8080","SMARTON_CUSTOMER_IDP_EDGE_ENABLE":"1","SMARTON_CUSTOMER_IDP_EDGE_SECRET_SOURCE":"railway-env"},
        secret_vars=["SMARTON_CUSTOMER_IDP_EDGE_SCOPE_B64","SMARTON_CUSTOMER_IDP_EDGE_ISSUER_CA_B64",
                     "SMARTON_CUSTOMER_IDP_EDGE_APPROVAL_SHA256"],
        mount=None, volume=None, role_names=[],
    )
    return {
        "schemaVersion":1,"reviewOnly":True,"activationAuthorized":False,"productionReady":False,
        "baselineReviewCommit":BASE_REVIEW,"scope":"six base customer-facing services, one-tenant key enrollment; no strategy workers or providers",
        "ownerServiceReuse":False,"ownerDatabaseReuse":False,
        "deploymentMode":"review-only-not-importable","publicDomainsApplyOnlyAfterIndependentAcceptance":True,
        "services":{
            "smarton-customer-app":reader,"smarton-customer-db":db,"smarton-customer-key-enrollment":key,
            "smarton-customer-idp":identity, "smarton-customer-idp-db":identity_db, "smarton-customer-idp-edge":identity_edge,
        },
        "phases":{
            "customerDatabase":["bootstrap","migrate","business","vault-schema","vault-admin","enrollment","runtime"],
            "identityDatabase":["bootstrap","runtime"],"bootstrapAdminSecretRetainedInRuntime":False,
        },
        "criticalSourcePins":dict(PINS),
        "unverifiedActivationGates":[
            "independent customer acceptance, real named identity, and tenant enrollment",
            "nonconflicting distinct managed service IDs and fresh volume IDs",
            "actual root-owned read-only mount inventory and permissions for reader gateway and key service",
            "reader and key container no privilege escalation, no shell capability, read-only root with reader private ephemeral /run/secrets and /tmp",
            "stable private literal IPv4 bind and mTLS peer pins across restart; no public key route",
            "local peer operator/socket access with independent approvals; no network database admin fallback",
            "identity DB and customer DB isolated; no shared owner credential or volume; verify selected native IdP secret-source mode",
            "actual service images and boundary evidence on one complete topology; separate CI is not that proof",
            "actual managed strategy role/schema/broker startup and recovery acceptance",
            "real approved provider and GA4 acceptance, current budget, no ad publication or spend",
            "one-tenant key enrollment scope and separate review before broader tenant routing",
            "verified ownership and HTTPS for both public domains; liveness is not acceptance",
        ],
        "sourcePinScope":"listed critical files only; not complete release tree, runtime or image attestation",
    }

class ReviewRejected(ValueError):
    pass

def _read_regular(path, *, limit):
    # Open each path component relative to an already opened descriptor.
    # Never follow a symlink, FIFO or device in the proposed/source files.
    path=path.absolute()
    if ".." in path.parts:
        raise ReviewRejected("relative parent path")
    dirs=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    fd=os.open(path.anchor,dirs)
    try:
        for part in path.parts[1:-1]:
            nxt=os.open(part,dirs,dir_fd=fd)
            os.close(fd)
            fd=nxt
        src=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        with os.fdopen(src,"rb") as f:
            info=os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= limit:
                raise ReviewRejected("invalid review file")
            data=f.read(limit+1)
            after=os.fstat(f.fileno())
        if not (0 < len(data) == info.st_size <= limit and
                (after.st_size,after.st_mtime_ns,after.st_ctime_ns)==
                (info.st_size,info.st_mtime_ns,info.st_ctime_ns)):
            raise ReviewRejected("review file changed")
        return data
    finally:
        os.close(fd)

def _unique(pairs):
    doc={}
    for key,value in pairs:
        if key in doc:
            raise ReviewRejected("duplicate review property")
        doc[key]=value
    return doc

def _reject_constant(_):
    raise ReviewRejected("invalid constant")

def load_manifest(path):
    raw=_read_regular(Path(path),limit=MAX_MANIFEST)
    return json.loads(raw.decode("utf-8"),object_pairs_hook=_unique,
                      parse_constant=_reject_constant)

def _canonical(doc):
    # Unlike Python dict equality, this distinguishes booleans from numbers.
    return json.dumps(doc,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False)

def validate_review(doc,source_root):
    expected=expected_manifest()
    if _canonical(doc)!=_canonical(expected):
        raise ReviewRejected("review inventory differs from exact approved candidate shape")
    for name,expected_blob in PINS.items():
        raw=_read_regular(Path(source_root)/name,limit=MAX_PINNED_FILE)
        actual=hashlib.sha1(("blob %d\0" % len(raw)).encode("ascii")+raw).hexdigest()
        if actual!=expected_blob:
            raise ReviewRejected("critical source pin differs")
    return {"reviewValid":True,"criticalSourcePins":len(PINS),"services":len(doc["services"]),
            "runtimeEvidenceVerified":False,"activationAuthorized":False,"productionReady":False}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root",type=Path,required=True)
    parser.add_argument("--manifest",type=Path,required=True)
    parser.add_argument("--activation",action="store_true",help="always HOLD; intentionally no activation path")
    args=parser.parse_args(argv)
    try:
        result=validate_review(load_manifest(args.manifest),args.source_root)
    except (OSError,ValueError,TypeError,RecursionError):
        # Never emit values from proposed files, secrets or raw exceptions.
        print("SMARTon customer product review rejected",file=sys.stderr)
        return HOLD
    print(json.dumps(result,sort_keys=True))
    return HOLD if args.activation else 0

if __name__=="__main__":
    raise SystemExit(main())
