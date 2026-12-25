"""Offline prospective all-19/GA4/native-consent host inventory. Never launches.

Exact source review and candidate role/mount/order checks only. No Docker,
network, database connection, deployment or secret-value inspection.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import os,re,stat,sys

BASE="4d3f275ba479f23df592c39ea1ae02d471c6e158"
MANIFEST="deploy/smarton/customer-strategy-ga4-host.review.json"
HOLD=78
PINS={
    "deploy/smarton/customer-product-services.review.json": "ee29c21ce33541b8f751ce859f0f4c726fe6ef71",
    "deploy/smarton/compose.customer-host-review.yaml": "d76715ea4476e369e49e69214269ffc629a138f8",
    "deploy/smarton/customer_strategy_schema_plan.py": "51377e58c7cf4c6d06ec035edc022f9ad5728217",
    "deploy/smarton/customer_strategy_catalog_preflight.sql": "79870e16bf897de49c8c9d846d60d05b9021a65f",
    "deploy/smarton/customer_db_ga4_core_operator.py": "659dd9941ebc46d8f447c5cec98b93d9c44ac572",
    "deploy/smarton/customer_ga4_core_runtime_guard.sql": "71be249a96724eb1aecc5c2f8aab06dadc4aa2aa",
    "deploy/smarton/customer_db_offboard_operator.py": "44439be3d56a969e599b33ab56725b705761a88a",
    "deploy/smarton/customer_db_vault_operator.py": "de18684bed46012cc8c857135457709d305cabf5",
    "deploy/smarton/customer_db_business_operator.py": "c337a70d641b4cada32f87283ca3e0a4feaa8f62",
    "deploy/smarton/customer_db_enrollment_operator.py": "fbe6e574f8d45a852782ea656e795c97bb47e71e",
    "deploy/smarton/Dockerfile.railway-postgres-customer-offboard-ga4": "c7d60b6728533a58cfb5def9282369d920f8a65c",
    "deploy/smarton/Dockerfile.railway-postgres-customer-offboard-ga4.dockerignore": "087bcde1f25b2571b34d0f16894110508756570f",
    "deploy/smarton/railway-pg-customer-offboard-ga4-entry.sh": "684b67f1c2050729a1b13fe0733f8bf47039c4b5",
    "deploy/smarton/Dockerfile.railway-postgres-customer-idp": "118e9983e59fe045ec193e8ab57a012f080024ee",
    "deploy/smarton/Dockerfile.railway-postgres-customer-idp.dockerignore": "2c06357ffa9cd2ee74ee38d0e7767014ef35abcf",
    "deploy/smarton/railway-pg-customer-idp-entry.sh": "a05cf6fafabbb253f784300cf01ad74be805faa2",
    "deploy/smarton/customer-idp/Dockerfile": "aa991597965cab0b7eb52293de47d3b5603c5778",
    "deploy/smarton/customer-idp/entry.sh": "35df72d229696dd8cbf69455b97da0545ad455b7",
    "deploy/smarton/customer-idp/smarton-customers-realm.json": "412bd86dfef9e120b2bf0fc4b9fc91a8286ca61b",
    "deploy/smarton/customer-idp/activation-scope.txt": "23820f0896466ea74502e20387f457e6a521f77d",
    "deploy/smarton/customer-idp-edge/Dockerfile": "d69c47d9555d35d5ae7f329910204c6e73b34a86",
    "deploy/smarton/customer-idp-edge/nginx.conf": "2934943ff1e59a12d3f76f58ee2885da1282ffe3",
    "deploy/smarton/customer-idp-edge/upstream-headers.conf": "15ec62a69463c90f8edfedf4e690ff624c703759",
    "deploy/smarton/customer-idp-edge/entry.sh": "8c9c22daf1ec06162e755fe97dcd50087a9400c6",
    "deploy/smarton/customer-idp-edge/activation-scope.txt": "47053e1a4fadc0f5ff50fff61f5476311e338c1e",
    "Dockerfile.railway-customer-mtls": "1007070e532dc8667d5940c3372169358f27add3",
    "Dockerfile.railway-customer-mtls.dockerignore": "6042f53742385caf1f790b2721a99d2ac7eb34b7",
    "deploy/smarton/railway-customer-mtls-entry.py": "410d2269956a2ef7bb99c914af999ceb2fcda55f",
    "Dockerfile.strategy-customer-key-enrollment": "c39562af38c5d4136894d128967d2187dd013d5f",
    "Dockerfile.strategy-customer-key-enrollment.dockerignore": "89895649f8d32c803f65bbb983e521ef4856131a",
    "Dockerfile.ga4-core-preflight": "bc558732797c5f5269aa15330305dad3e2331912",
    "Dockerfile.ga4-core-preflight.dockerignore": "a68114d941a6f2a81e6c4f50aaa1f6dd75fcf26a",
    "Dockerfile.ga4-core-collector": "2decf73ff2157e70a4c0288f617fe878c4cc111c",
    "Dockerfile.ga4-core-collector.dockerignore": "8630748721bf9059e58cf45e5f6d5ba9d6d21c47",
    "deploy/smarton/requirements.customer.txt": "5fe701f16fa7b8e4bd1370eb861caeaa4779af4e",
    "deploy/smarton/requirements.ga4-core-collector.txt": "7b2ba411205c565aaacfa97331475803ebeaddef",
    "deploy/smarton/requirements.ga4-core-preflight.txt": "46f8ec16eac09061b4ab47a5dbb42f40139f4068",
    "internal/runtime/railway_customer_db_params.py": "723e7117d069556be83e9c6bc099ac763894cc61",
    "internal/runtime/railway_customer_mtls_main.py": "a885e7a88e6685911315fa86cd1a8209bc60e8ca",
    "internal/runtime/railway_mtls_customer.py": "3d3c85d5947449f2e08ce7bd7d33113d4e4d2357",
    "internal/runtime/customer_key_gateway.py": "18fadf8a8cc3436043bdff11aa40cb446fc9406d",
    "internal/runtime/customer_key_enrollment.py": "e8915a2528bdaaa2f44aa53ac2da2daeeae76f83",
    "internal/runtime/strategy_customer_key_enrollment.py": "a5beda28832331d9c2ba24c086b3c84618c2a4d5",
    "internal/runtime/provider_vault_split_catalog.py": "f07fbb83b1af55dbb7cc291883284e4e5289734d",
    "internal/runtime/strategy_deepseek_vault_admin.py": "2797d2e53a5c2925a8fbbc779616be7cc8ac13bd",
    "internal/runtime/ga4_core_preflight.py": "e7f12bd33ad8ce17726137ade4c2172f488dc1ae",
    "internal/runtime/ga4_core_consent.py": "b8d5998baa6535aa413c0e3b97a5d8e35f1bda62",
    "internal/runtime/ga4_core_consent_metadata.py": "ba1d310fd6c1b846fefb4ac5387775016c22c9a5",
    "internal/runtime/ga4_core_execution.py": "189c897b9f757141372e9b2b51989f3131ea0391",
    "internal/runtime/ga4_core_peer.py": "9359620e8f1b7a0c7d8d23d744ddbd50522807bb",
    "internal/runtime/ga4_core_collector_launch.py": "ba7d5247a34a15713dcf505c757bdb62ca995667",
    "internal/runtime/ga4_native_consent_profile.py": "839229de09aaeb81017ee1f492f2184c46d6088b",
    "internal/runtime/ga4_consent_surface_review.py": "f0a56c417a49ece9a24cc860db6f12c0f26a6762",
    "internal/runtime/customer_strategy_operator_process.py": "7601e358a9629b77fae063d99704aa434e8dfc81",
    "internal/db/migration_authority.py": "4a9a873ae4993432030a5801fb641d71551f39b8",
    "internal/db/profile_migration.py": "5fca670d909e0b92e22143582e624b49419718a7",
    "internal/db/ga4_customer_migration.py": "ba1a76c02a072b82ff51080a37f3ca13a73f0c06",
    "internal/db/a13_migration.py": "e460336ef8cdb4cbf3e3b0e693a2ac1c2f4a953a",
    "internal/db/a13_source_migration.py": "dd038cefbc1d95a063020fce3ad9a4be625bf244",
    "internal/db/019_profile_up.sql": "256642dc1c2f1759efd5b4aec904b58779600d0a",
    "internal/db/020_ga4_customer_up.sql": "3e42825b063a465e6b2f9b54a711e260880f6b46",
    "internal/db/021_a13_draft_projection.proposal.sql": "eb079527d97d744246f2ecd561b9b076c3322c31",
    "internal/db/022_a13_atomic_promotion.proposal.sql": "93d2e5a0779902ab67c345300de64f1c3778edbb",
    "internal/db/023_a13_preapproved_claim.proposal.sql": "23c441984e5090aca1dede040bdcd495c61819c3",
    "internal/db/024_a13_ga4_source_lineage.proposal.sql": "0ba364f3a448b82d03209d935f8212d039359001",
    "internal/db/vault_enrollment_binding.proposal.sql": "e9e6a10807beca437d4a8c59283412ee2b32603e",
    "internal/db/customer_offboard_v1.proposal.sql": "3a1adcbb88f9b9037705a57c90768e9d51d8a39b",
    "internal/db/provider_vault_writer_split_v1.proposal.sql": "0a18db1394c8fed5d1e344572120e7cc76c8387d",
    "internal/db/ga4_core_collector_preflight_v1.proposal.sql": "016e0229fcb47f392772dc6b1d8fd4572519218e",
    "internal/db/ga4_core_consent_operator_v1.proposal.sql": "7c960838b22841e79fa87237e50e570075331f39",
    "internal/db/ga4_core_execution_v1.proposal.sql": "c7253e36bdd0ed33952907f2612f592fb0141712",
    "tests/deploy/customer_strategy_reader_key_start_ci.py": "db7c13e45b3c47fa39d4d807feecfce4e33318c8",
    "tests/postgres/ga4_core_collector_launcher_harness.py": "e83cb49d184cc366e04c3e46672c242e3aac3dc0",
    "tests/postgres/ga4_native_consent_fixture.py": "bac07027fb9c8ec943367bf59f9d600e567aefe8",
    "tests/deploy/customer_host_compose_review_ci.py": "3a6f09b491bbd242971da4e2af601048b347f20e"
}
READER_ROLES=sorted((
    "a13_customer_reader","browser_session_runtime","connector_audit","connector_reader",
    "customer_budget_reader","customer_strategy_requester","ga4_customer_reader","ga4_report_reader",
    "gm_customer_draft_reader","gm_final_status_reader","gm_readiness_reader","oidc_challenge_runtime",
    "profile_reader","queue_reviewer","queue_runtime","session_issuer","session_resolver","session_revoker","snapshot_reader",
))
GA4_ROLES=sorted(("ga4_core_preflight_reader","ga4_core_consent_reviewer","ga4_core_consent_operator",
                  "ga4_core_execution_source","ga4_core_execution_audit","ga4_observation_writer"))
DB_HOST="smarton-customer-db.railway.internal"
IDP_HOST="identity.smarton.4you-tech.com"
KEY_HOST="smarton-customer-key-enrollment.railway.internal"
GA4_IPC="/run/smarton-ga4-ipc"
READER_ENV={
    "SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE":"1","SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE":"1",
    "SMARTON_ORIGIN":"https://smarton.4you-tech.com","SMARTON_DATABASE":"smarton",
    "SMARTON_OIDC_ENABLE":"1","SMARTON_PROVIDER_MODE":"local_chatgpt",
    "SMARTON_DELIVERY_AUTHORIZED":"0","SMARTON_GA4_ENABLE":"0","SMARTON_PROFILE_ENABLE":"1",
    "SMARTON_GA4_CUSTOMER_ENABLE":"1","SMARTON_GA4_CUSTOMER_READ_AUTHORIZED":"1",
    "SMARTON_GA4_EXTENDED_ENABLE":"1","SMARTON_GA4_EXTENDED_READ_AUTHORIZED":"1",
    "SMARTON_CUSTOMER_BUDGET_READ_ENABLE":"1","SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED":"1",
    "SMARTON_A13_CUSTOMER_ENABLE":"1","SMARTON_A13_CUSTOMER_READ_AUTHORIZED":"1",
    "SMARTON_GM_READINESS_ENABLE":"1","SMARTON_GM_READINESS_READ_AUTHORIZED":"1",
    "SMARTON_GM_FINAL_STATUS_ENABLE":"1","SMARTON_GM_FINAL_STATUS_READ_AUTHORIZED":"1",
    "SMARTON_GM_CUSTOMER_DRAFT_ENABLE":"1","SMARTON_GM_CUSTOMER_DRAFT_READ_AUTHORIZED":"1",
    "SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1":"1","SMARTON_CUSTOMER_STRATEGY_REQUEST_ENABLE":"1",
    "SMARTON_CUSTOMER_STRATEGY_REQUEST_AUTHORIZED":"1","SMARTON_CUSTOMER_KEY_GATEWAY_ENABLE":"1",
}
READER_SECRET_NAMES=sorted([
    "SMARTON_RAILWAY_DB_CA_B64","SMARTON_CUSTOMER_OIDC_POLICY_B64","SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64",
    "SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64","SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64",
    *[p+r.upper()+s for r in READER_ROLES for p,s in (
      ("SMARTON_DB_",""),("SMARTON_RAILWAY_DB_CLIENT_","_CERT_B64"),("SMARTON_RAILWAY_DB_CLIENT_","_KEY_B64"))]
])
SOURCE_FILES=["binding.json","ca.pem","client.crt","client.key","db.json","google-service.json","plan.json"]
PEER_FILES=["ca.pem","client.crt","client.key","db.json","plan.json"]
SOURCE_EGRESS=["analyticsadmin.googleapis.com:443","analyticsdata.googleapis.com:443","oauth2.googleapis.com:443"]

def mount(host_slot,target,uid,files,mode="0750",file_mode="0440"):
    return {"hostSlot":host_slot,"target":target,"readOnly":True,"directoryOwnerMode":f"0:{uid}:{mode}",
            "fileOwnerMode":f"0:{uid}:{file_mode}","files":sorted(files),"symlinks":False,"hardlinks":False,
            "createHostPath":False}

def service(*,image,uid,state,roles,hosts,env=None,secret_names=None,mounts=None,ports=None,volume=None,groups=None,one_shot=False,target=None,read_only=True):
    return {"reviewState":state,"dockerfile":image,"immutableImageId":None,"runtimeUser":uid,
            "databaseRoles":sorted(roles),"onlyAllowedUpstreams":sorted(hosts),
            "candidateNonsecretEnvAfterIndependentApproval":env or {},
            "protectedVariableNames":secret_names or [],"protectedMounts":mounts or [],
            "privatePorts":ports or [],"requestedPublicDomainAfterAcceptance":target,
            "freshPersistentVolumeSlot":volume,"supplementaryGroups":groups or [],
            "privateReadOnlyRoot":read_only,"capDrop":["ALL"] if not uid.startswith("root-") else [],
            "noNewPrivileges":not uid.startswith("root-"),"publicPorts":[],"automaticDeployment":False,
            "restartPolicy":"no","cron":None,"startOverride":None,"oneShot":one_shot,"activationAuthorized":False}

def expected_manifest():
    db_upstream=DB_HOST+":5432/mTLS+SCRAM"
    def image(path):return path
    collector={}
    for kind,uid,role in (("source",1185,"ga4_core_execution_source"),("audit",1186,"ga4_core_execution_audit"),("append",1187,"ga4_observation_writer")):
        collector["ga4-"+kind]=service(image=image("Dockerfile.ga4-core-collector"),uid=f"{uid}:{uid}",
            state="actual-isolated-component;HOLD-combined-host-and-real-consent",
            roles=[role],hosts=[db_upstream]+(SOURCE_EGRESS if kind=="source" else []),
            env={"SMARTON_GA4_CORE_COLLECT_ENABLE":"1","SMARTON_GA4_ROLE":kind},
            mounts=[mount("per-action-ga4-"+kind,"/run/smarton-ga4-role",uid,SOURCE_FILES if kind=="source" else PEER_FILES,"0550")],
            groups=[1188],one_shot=True)
        collector["ga4-"+kind]["sharedIPC"]={"target":GA4_IPC,"slot":"per-action-ga4-ipc", "containsCredentials":False,
            "readOnly":kind=="source","rootOwnerMode":"0:1188:0750","workers":{"audit":"1186:1188:2710","append":"1187:1188:2710"},
            "socketOwnerModes":{"audit":"1186:1188:0660","append":"1187:1188:0660"},"kernelPeerAuth":True}
    reader_flags=dict(READER_ENV)
    reader=service(image=image("Dockerfile.railway-customer-mtls"),uid="65534:65534",
        state="actual-same-strategy-catalog-19-reader-and-key-component;HOLD-combined-native-GA4-profile",
        roles=READER_ROLES,hosts=[db_upstream,KEY_HOST+":8444/pinned-literal-private-IPv4-mTLS","https://"+IDP_HOST],
        env=reader_flags,secret_names=READER_SECRET_NAMES,
        mounts=[mount("reader-key-route","/run/smarton-key-gateway",65534,["gateway.key","gateway.pem","route.json","server-ca.pem"])],
        ports=[8080],target="smarton.4you-tech.com")
    reader["privateTmpfs"]=["/run/secrets:uid=65534,gid=65534,mode=0700","/tmp:mode=1777"]
    reader["neverMount"]=["vault_writer","deepseek_vault_writer",*GA4_ROLES,"role_attempt_runtime","provider-key","issuer-admin-secret"]
    key=service(image=image("Dockerfile.strategy-customer-key-enrollment"),uid="65534:65534",
        state="actual-split-catalog-private-image;HOLD-host-enrollment",
        roles=["vault_writer"],hosts=[db_upstream],env={"SMARTON_STRATEGY_KEY_ENROLLMENT_ENABLE":"1"},
        mounts=[mount("openai-key-service","/run/secrets/smarton-strategy-key-enrollment",65534,
          ["db-ca.pem","db-client.key","db-client.pem","db-password","gateway-ca.pem","master.key","scope.json","server.key","server.pem","view.key"])],
        ports=[8444])
    key["privateAddressReferenceOnly"]="root-approved-stable-literal-IPv4; no guessed or reused address"
    key["scope"]="one independently approved tenant/subject; OpenAI vault enrollment only, no provider calls"
    services={
      "business-db":service(image=None,uid="root-entry-to-postgres",state="HOLD-new-fresh-024-split-and-GA4-installer-not-packaged",
         roles=READER_ROLES+["vault_writer"]+GA4_ROLES,hosts=[],ports=[5432],volume="new-prospective-strategy-ga4-business",
         read_only=False),
      "customer-reader":reader,"openai-key-enrollment":key,
      "customer-identity-db":service(image=image("deploy/smarton/Dockerfile.railway-postgres-customer-idp"),uid="root-entry-to-postgres",
         state="reviewed-separate-identity-db-component;HOLD-fresh-volume-and-certificate-approval",
         roles=["smarton_identity"],hosts=[],ports=[5432],volume="new-customer-identity-only",read_only=False,
         env={"SMARTON_IDENTITY_DB_ENABLE":"1","SMARTON_IDENTITY_DB_FRESH_CLUSTER":"1",
              "SMARTON_IDENTITY_DB_HOST":"smarton-customer-idp-db.railway.internal","SMARTON_IDENTITY_DB_PHASE":"runtime",
              "SMARTON_IDENTITY_DB_RUNTIME_APPROVED":"1"},
         secret_names=["SMARTON_IDENTITY_DB_SERVER_CA_B64","SMARTON_IDENTITY_DB_SERVER_CERT_B64","SMARTON_IDENTITY_DB_SERVER_KEY_B64"]),
      "customer-identity-issuer":service(image=image("deploy/smarton/customer-idp/Dockerfile"),uid="1000:0",
         state="reviewed-native-customer-issuer-component;HOLD-real-enrollment-and-host",
         roles=["smarton_identity"],hosts=["smarton-customer-idp-db.railway.internal:5432/server-TLS+SCRAM"],
         mounts=[mount("customer-identity-issuer","/run/smarton-customer-idp",0,
             ["activation-scope.txt","identity-db-ca.pem","identity-db-password","issuer-tls-cert.pem","issuer-tls-key.pem"])],
         env={"SMARTON_CUSTOMER_IDP_ENABLE":"1","SMARTON_CUSTOMER_IDP_SECRET_SOURCE":"protected-mount"},
         secret_names=["SMARTON_CUSTOMER_IDP_APPROVAL_SHA256"],ports=[8443],read_only=False),
      "identity-edge":service(image=image("deploy/smarton/customer-idp-edge/Dockerfile"),uid="101:101",
         state="HOLD-new-exact-two-realm-route;current-image-customer-only-not-consent",
         roles=[],hosts=["smarton-customer-idp.railway.internal:8443/verified-TLS","prospective-consent-issuer:8443/verified-TLS"],
         env={"SMARTON_CUSTOMER_IDP_EDGE_ENABLE":"1","SMARTON_CUSTOMER_IDP_EDGE_SECRET_SOURCE":"protected-mount"},
         secret_names=["SMARTON_CUSTOMER_IDP_EDGE_APPROVAL_SHA256"],
         mounts=[mount("customer-identity-edge","/run/smarton-customer-idp-edge",101,["activation-scope.txt","issuer-ca.pem"])],
         ports=[8080],target=IDP_HOST),
      "ga4-consent-identity-db":service(image=None,uid="root-entry-to-postgres",
         state="HOLD-new-separate-least-privileged-consent-identity-DB-package",
         roles=[],hosts=[],ports=[5432],volume="new-ga4-consent-identity-only",read_only=False),
      "ga4-consent-issuer":service(image=None,uid="1000:0",
         state="HOLD-native-compiled-realm-tested-only-disposable-Keycloak-not-production-image",
         roles=[],hosts=["prospective-consent-identity-db:5432/server-TLS+unique-SCRAM"],ports=[8443],read_only=False),
      "ga4-consent-surface-operator":service(image=None,uid="unassigned-nonroot",
         state="HOLD-reviewed-compiler-WSGI-and-signed-claim-path;no-protected-invitation-or-supervised-production-launcher",
         roles=["ga4_core_consent_operator"],hosts=[db_upstream,"https://"+IDP_HOST],
         env={"SMARTON_DATABASE":"smarton","SMARTON_GA4_CONSENT_ENABLE":"1"},
         mounts=[mount("ga4-consent-operator-separate","/run/secrets","approved-nonroot",
            ["ga4-consent-config.json","ga4-consent-dsn","ga4-consent-db-ca.pem","ga4-consent.crt","ga4-consent.key",
            "ga4-consent-oidc-client-secret","ga4-consent-oidc-policy.json"])],
         target="consent.smarton.4you-tech.com"),
      "ga4-metadata-preflight":service(image=image("Dockerfile.ga4-core-preflight"),uid="65534:65534",
         state="metadata-only-even-on-match;HOLD-no-collection-permit",
         roles=["ga4_core_preflight_reader"],hosts=[db_upstream],
         env={"SMARTON_GA4_CORE_PREFLIGHT_ENABLE":"1","SMARTON_GA4_CORE_COLLECT_ENABLE":"0","SMARTON_DATABASE":"smarton"},
         mounts=[mount("ga4-preflight-separate","/run/secrets",65534,["ga4-core-preflight.json","ga4-core-preflight-dsn",
           "ga4-core-db-ca.pem","ga4-core-preflight.crt","ga4-core-preflight.key"])],one_shot=True),
      "ga4-consent-reviewer":service(image=None,uid="unassigned-nonroot",state="HOLD-independent-reviewer-provisioner-not-packaged",
         roles=["ga4_core_consent_reviewer"],hosts=[db_upstream],one_shot=True),
      **collector,
    }
    services["business-db"]["mustNotUseExistingProfile"]=True
    services["business-db"]["oldImageReferenceOnly"]="deploy/smarton/Dockerfile.railway-postgres-customer-offboard-ga4"
    services["identity-edge"]["mustReplaceCustomerOnlyRoute"]=True
    services["identity-edge"]["oldImageReferenceOnly"]=services["identity-edge"]["dockerfile"]
    services["identity-edge"]["dockerfile"]=None
    services["ga4-consent-identity-db"]["rolePlan"]="independent least-privileged non-superuser login, separate DB/TLS/volume; exact identity unprovisioned"
    services["ga4-consent-issuer"]["nativeCompiler"]="internal/runtime/ga4_native_consent_profile.py"
    services["ga4-consent-issuer"]["separateRealm"]="smarton-ga4-consent"
    services["ga4-consent-issuer"]["client"]="smarton-ga4-consent"
    services["ga4-consent-issuer"]["nativeAction"]="fresh optional scope identity; consentRequired; native MFA/PKCE; reviewed exact display; ID-token-only constant; no admin route"
    phase_order=[
      "fresh-volume-only-bootstrap-defer-profile-ga4-A13-roles",
      "canonical-002-through-018",
      "canonical-019-retire-profile-writer-and-approver",
      "canonical-020-before-any-proposal",
      "canonical-021-023-then-024-retire-A13-writer-roles",
      "vault-enrollment-binding-immediately-after-024",
      "pinned-52-stage-base-strategy-review-in-order",
      "late-offboard-three-dormant-local-peer-roles",
      "provider-specific-vault-writer-split-with-dormant-DeepSeek-role",
      "new-unverified-combined-GA4-preflight-consent-execution-three-proposals",
      "new-unverified-combined-catalog-guard-and-immutable-phase-journal",
      "separate-scoped-network-or-peer-role-provisioning-only-after-acceptance",
      "close-bootstrap-admin-and-all-unapproved-logins",
    ]
    return {"schemaVersion":1,"baselineSourceCommit":BASE,"reviewOnly":True,"productionReady":False,
        "activationAuthorized":False,"deployable":False,"runtimeEvidenceVerified":False,
        "scope":"prospective all-19 customer reader, private split OpenAI enrollment, native consent-specific GA4 read-only three-role path; no broker/provider publishing",
        "services":services,"sourcePins":dict(PINS),
        "transitiveSchemaPins":{"canonical_002_018":{"source":"internal/db/migration_authority.py","literal":"_PLAN","count":17},
          "canonical_019_024":{"sixDirectPinnedFiles":True},
          "strategy_base":{"source":"deploy/smarton/customer_strategy_schema_plan.py","literal":"STAGES","count":52}},
        "hostSupervision":{
          "neverLaunchFromThisManifest":True,"ownerServiceReuse":False,"ownerDatabaseReuse":False,"oldProductVolumeReuse":False,
          "noAutomaticCreateOrDeploy":True,"noPublicDNSOrTLSChanges":True,"defaultAuthorizationState":"all runtime activation gates closed","distinctImmutableImageIdsRequired":True,
          "distinctFreshVolumesRequired":True,"localOperatorSocketOnlyBeforeRuntime":True,"bootstrapAdminRetained":False,
          "ambientProviderEnvironmentForbidden":True,"dockerSocketForbidden":True,"hostNetworkForbidden":True,
          "businessNetworkPrivate":True,"identityNetworksSeparate":True,"ga4SourceExternalEgressDefaultDeny":True,
          "allowedSourceEgressAfterActualReadOnlyApproval":SOURCE_EGRESS,"ga4AuditAppendExternalEgress":[],
          "privateMountValidation":"root-owned pinned per-slot inventory; no symlink/hardlink; exact UID/GID/mode; no live secrets or values in this inventory",
          "hostRouting":{"customer":{"hostname":"smarton.4you-tech.com","state":"HOLD-domain/TLS"},
            "identity":{"hostname":IDP_HOST,"singleEdge":True,"state":"HOLD-new-two-realm-exact-routing-and-private-upstream-TLS",
              "realmUpstreams":{"smarton-customers":"customer-identity-issuer","smarton-ga4-consent":"ga4-consent-issuer"},
              "publicAdmin":False,"wildcardRealm":False},
            "ga4Consent":{"hostname":"consent.smarton.4you-tech.com","state":"HOLD-protected-invitation-and-surface-launcher",
              "plannedOnlyRoutes":["/ga4","/ga4/approve","/ga4/callback"]}},
          "businessDbPhaseOrder":phase_order,"old020Ga4ProductInstallerReusable":False,
          "oldGa4InstallerReason":"exact existing 020/five-overlay/vault-access ledger is not the prospective 024/52-stage/split catalog; new profile/guard required",
          "strategyAlternateProfileCoInstall":False,"strategyBaseProfile":"existing separately proven default-off DeepSeek base schema only; do not combine alternate OpenAI runtime/broker overlays",
          "all19AndSplitFixtureEvidenceOnly":True,"ga4NativeAndThreeRolesFixtureEvidenceOnly":True,
          "startOrder":[
            "offline pins, actual immutable image/volume IDs, closed networks, unique protected role mounts; new combined DB installer required",
            "fresh customer and consent identity clusters and separate realm/client/edge acceptance; no public admin; no domain apply",
            "fresh prospective business phases in fixed order; final exact combined guards and role certificate/CONNECT inventory",
            "private split OpenAI key gateway then reader; verify 19 exact role DSNs/cert pairs, private IPv4 mTLS and TLS issuer",
            "independent GA4 metadata/reviewer plus consent-specific current signed user decision; no worker grant from login",
            "one exact short-lived verified action/state/token/binding plan; provision distinct role mTLS and isolated IPC; verify peers",
            "audit and append first; check actual kernel peer sockets; source once only; ambiguous/expired/revoked no retry",
            "verify canonical form2 receipt/replay/revocation/tenant guards; independent real data+public customer acceptance still separate",
          ],
        },
        "dormantAuthority":{
          "deepseek_vault_writer":{"state":"DORMANT-no-CONNECT-no-password","separateMount":"/run/secrets/smarton-strategy-deepseek-enrollment",
            "files":["db-ca.pem","db-client.key","db-client.pem","db-password","master.key","scope.json"],
            "source":"internal/runtime/strategy_deepseek_vault_admin.py","onlyFutureGate":"SMARTON_STRATEGY_DEEPSEEK_ENROLLMENT_ENABLE","noPublicHTTP":True},
          "customer_strategy_starter":{"state":"HOLD-independent-one-shot-signed-root-FD-and-mTLS-provisioning","notReader":True},
          "customer_strategy_dispatcher":{"state":"HOLD-independent-one-shot-signed-root-FD-and-mTLS-provisioning","notReader":True},
          "customer_strategy_limit_admin":{"state":"HOLD-independent-owner-authority","notReader":True},
          "offboardLocalOnly":{"customer_offboard_approver":"1181:1181","customer_offboard_runtime":"1182:1182","customer_offboard_auditor":"1183:1183","network":"none","separatePerActorMount":True},
          "managedWorkerAndBroker":{"state":"HOLD-separate-authority-and-output-receipt-path","providerSend":False,"noProviderCredentials":True},
        },
        "verifiedSeparateFixtureReferences":{
          "reader_key_round":"51807285368/160163959319:65 distinct plus74 setup; same prospective strategy catalog, signed synthetic user, five planned jobs",
          "split_key_gateway":"51805701731/160158873926:43 new actual mTLS/HTTP controls plus prior schema/split checks; no provider",
          "native_customer_ga4_offboard":"51803887027/160153129276:266 distinct old product profile; native synthetic password/MFA, six GA4 roles and local offboard peers",
          "native_consent_three_role":"51812341904/160180032515:70 distinct plus48 setup, 32 native-specific across groups; exact native consent, three isolated role processes, form2 receipt, revoked no wire",
          "default_ga4_regression":"51812741313/160181305334:56 distinct; original fixture mode preserved",
          "host_operator_mounts":"51805067079:34 distinct scratch host peer proof",
        },
        "mandatoryUnverifiedAcceptance":[
          "fresh 024-and-split-plus-GA4 combined schema/role/image installer and final source/canonical/catalog ledger",
          "actual complete host supervisor, exact image IDs, constrained egress and cross-service mount/process proof",
          "real customer identity/enrollment and independently approved native consent IdP/protected invitation/edge routes",
          "real current GA4 account/property/stream/read grants/credential; no duplicate Google setup",
          "real provider funding/model/GM output and broker receipt separately; no ad publication/spend",
          "approved public routes and genuine complete product/customer acceptance",
        ]}

class Rejected(ValueError):pass

def read_regular(root,relative,limit=2<<20):
    p=Path(relative)
    if p.is_absolute() or ".." in p.parts or not p.parts:raise Rejected("source path")
    base=Path(root).absolute()
    if ".." in base.parts:raise Rejected("source root")
    # Open every directory no-follow; reject aliases, special files and drift.
    fd=os.open(base.anchor,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        for part in (*base.parts[1:],*p.parts[:-1]):
            nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd);fd=nxt
        src=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        with os.fdopen(src,"rb") as f:
            before=os.fstat(f.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<before.st_size<=limit:raise Rejected("source file")
            raw=f.read(limit+1);after=os.fstat(f.fileno())
        if len(raw)!=before.st_size or (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise Rejected("source changed")
        return raw
    finally:os.close(fd)

def unique(pairs):
    obj={}
    for k,v in pairs:
        if k in obj:raise Rejected("duplicate inventory field")
        obj[k]=v
    return obj

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)

def manifest_load(root):
    return json.loads(read_regular(root,MANIFEST,262144).decode("utf-8"),object_pairs_hook=unique,
                      parse_constant=lambda _:(_ for _ in ()).throw(Rejected("invalid constant")))

def literal(source,name):
    values=[x.value for x in ast.parse(source.decode("utf-8")).body if isinstance(x,ast.Assign)
            and any(isinstance(target,ast.Name) and target.id==name for target in x.targets)]
    if len(values)!=1:raise Rejected("schema inventory source")
    return ast.literal_eval(values[0])

def validate(doc,root):
    if canonical(doc)!=canonical(expected_manifest()):raise Rejected("prospective host inventory mismatch")
    raw={}
    for path,pin in PINS.items():
        source=read_regular(root,path)
        if hashlib.sha1(b"blob "+str(len(source)).encode()+b"\0"+source).hexdigest()!=pin:raise Rejected("source pin")
        raw[path]=source
    c=literal(raw["internal/db/migration_authority.py"],"_PLAN")
    p=literal(raw["deploy/smarton/customer_strategy_schema_plan.py"],"STAGES")
    if len(c)!=17 or len(p)!=52:raise Rejected("schema order size")
    path_list=[(name,pin) for _,name,pin in c]+[(name,pin) for name,pin,_ in p]
    if len({name for name,_ in path_list})!=len(path_list):raise Rejected("duplicate schema source")
    for name,pin in path_list:
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+\.sql",name) or not re.fullmatch(r"[a-f0-9]{64}",pin):raise Rejected("schema source reference")
        if hashlib.sha256(read_regular(root,"internal/db/"+name)).hexdigest()!=pin:raise Rejected("schema source pin")
    return {"reviewValid":True,"services":len(doc["services"]),"directSourcePins":len(PINS),
            "transitiveSchemaPins":len(path_list),"readerRoles":len(READER_ROLES),"ga4Roles":len(GA4_ROLES),
            "runtimeEvidenceVerified":False,"activationAuthorized":False,"productionReady":False}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root",type=Path,required=True)
    parser.add_argument("--activation",action="store_true",help="Always HOLD; no activation path")
    args=parser.parse_args(argv)
    try:result=validate(manifest_load(args.source_root),args.source_root)
    except (OSError,ValueError,TypeError,SyntaxError,RecursionError):
        print("SMARTon prospective host inventory rejected",file=sys.stderr);return HOLD
    print(json.dumps(result,sort_keys=True))
    return HOLD if args.activation else 0

if __name__=="__main__":raise SystemExit(main())
