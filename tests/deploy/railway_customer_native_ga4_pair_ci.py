#!/usr/bin/env python3
"""Actual fresh combined vault/offboard/GA4 PG16, customer entry/key service, isolated CI only.

No real customer, external consent or provider. Canonical 002–020 with actual
separate local migration admin, five pinned read/GA4 proof proposals, four
independent peer onboarding actors, enrolled synthetic viewer, actual business
read routes showing absence when no data/source/approval exists.
"""
import base64
from hashlib import sha256
from datetime import datetime,timezone,timedelta
import http.client
import importlib.util
from http.cookiejar import CookieJar
from urllib.request import build_opener, ProxyHandler, HTTPCookieProcessor, HTTPSHandler
import ipaddress
from contextlib import ExitStack, nullcontext
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit,urlencode,parse_qsl

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/"tests/deploy"))
sys.path.insert(0,str(ROOT/"tests/postgres"))
import railway_customer_pg_boundary_ci as boundary
from railway_customer_pg_boundary_ci import certs,private,call,CORE,PG,HOST as DB_HOST
from deploy.smarton.customer_db_ga4_core_operator import ROLES as GA4_ROLES
sys.path.insert(0,str(ROOT/"tests/customer-idp"))
import protocol as native
from signed_in_customer_flow import Authority
HOST="smarton.4you-tech.com";ORIGIN="https://"+HOST
IDP=native.HOST;ISSUER=native.ISS;CLIENT=native.CLIENT;ACR="2"
from internal.runtime.launch import _ROLES
from internal.db.migration_authority import _PLAN
from deploy.smarton.customer_db_business_operator import (CUSTOMER_ROLES,ROLE_NAMES,DORMANT,POSTGRES_UID,ACTORS,MARKER_SCOPE,BUSINESS_UID,DEFERRED,PROFILE_DORMANT,PROPOSALS,EXPECTED_HISTORY)
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography import x509
from internal.runtime.customer_key_gateway import SNI as KEY_SNI
from cryptography.x509.oid import ExtendedKeyUsageOID

CHECKS=[]
STAGE="init"

def require(name,value):
    if not value or name in CHECKS:
        raise AssertionError(name)
    CHECKS.append(name)


def main():
    global STAGE
    if os.environ.get("SMARTON_CUSTOMER_NATIVE_GA4_PAIR_DISPOSABLE_ONLY")!="1" or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("disposable CI only")
    db_image,app_image,key_image,fixture_dir,front=sys.argv[1:]
    fixture_dir=Path(fixture_dir)
    assert fixture_dir==Path(os.environ["RUNNER_TEMP"])/"smarton-customer-idp-fixture"
    assert front=="smarton-customer-idp-review-front"
    assert {ai[4][0] for ai in socket.getaddrinfo(IDP,443,type=socket.SOCK_STREAM)}=={"127.0.0.1"}
    facts=json.loads((fixture_dir/"fixture-only.json").read_bytes())
    identities={"customer":{**{k:facts[k] for k in ("subject","password","otp")},"username":"fixture-customer"},
                "other-tenant":{**facts["other"],"username":"fixture-other"}}
    counters={}
    suffix=secrets.token_hex(5);net="customer-pair-"+suffix;db=net+"-db";client=net+"-client";app=net+"-app";keybox=net+"-key"
    volume=net+"-data";sock=net+"-socket";legacy=net+"-legacy"
    try:
      with tempfile.TemporaryDirectory(prefix="customer-db-pair-") as td, ExitStack() as stack:
        root=Path(td);root.chmod(0o700)
        boundary.CLOSED=tuple(boundary.CLOSED)+tuple(sorted(GA4_ROLES-set(boundary.CLOSED)))
        certs(root)
        passwords={r:secrets.token_hex(32) for r in CUSTOMER_ROLES};vault_password=secrets.token_hex(32)
        ga4_passwords={r:secrets.token_hex(32) for r in GA4_ROLES}
        nonce=secrets.token_hex(32);bootstrap={"version":1,"clusterNonce":nonce,"passwords":passwords}
        migration={"version":1,"clusterNonce":nonce}
        admin_pass=secrets.token_hex(32)
        call("docker","network","create","--internal","--subnet","172.30.193.0/24","--gateway","172.30.193.1",net)
        require("internal_network",json.loads(call("docker","network","inspect",net))[0]["Internal"] is True)
        call("docker","network","connect",net,front)
        front_ip=json.loads(call("docker","inspect",front))[0]["NetworkSettings"]["Networks"][net]["IPAddress"]
        require("native_identity_front_same_isolated_app_network",ipaddress.ip_address(front_ip) in ipaddress.ip_network("172.30.193.0/24"))
        for vol in (volume,sock,legacy):call("docker","volume","create",vol)
        call("docker","run","--pull=never","-d","--name",client,"--network",net,"--entrypoint","sleep",PG,"infinity")
        uid=call("docker","run","--rm","--network","none","--entrypoint","id",PG,"-u","postgres").strip().decode()
        require("exact_pg_image_peer_uid",uid==str(POSTGRES_UID))
        def stop(name):
            call("docker","stop","-t","20",name)
            call("docker","rm",name)
        def db_env(phase):
            b64=lambda f:base64.b64encode((root/f).read_bytes()).decode()
            e={"SMARTON_CUSTOMER_PG_ENABLE":"1","SMARTON_CUSTOMER_PG_FRESH_CLUSTER":"1",
               "SMARTON_CUSTOMER_PG_PHASE":phase,"SMARTON_CUSTOMER_PG_PROFILE":"business-key-offboard-ga4-v4","SMARTON_CUSTOMER_DB_HOST":DB_HOST,
               "SMARTON_CUSTOMER_DB_SERVER_CA_B64":b64("server-ca.pem"),
               "SMARTON_CUSTOMER_DB_SERVER_CERT_B64":b64("server.crt"),
               "SMARTON_CUSTOMER_DB_SERVER_KEY_B64":b64("server.key"),
               "SMARTON_CUSTOMER_DB_CLIENT_CA_B64":b64("customer-client-ca.pem"),
               "SMARTON_CUSTOMER_DB_CLIENT_CRL_B64":b64("client-crl.pem")}
            if phase=="bootstrap":e["SMARTON_CUSTOMER_DB_ADMIN_PASSWORD"]=admin_pass
            if phase=="runtime":e["SMARTON_CUSTOMER_PG_RUNTIME_APPROVED"]="1"
            if phase=="enrollment":e["SMARTON_CUSTOMER_PG_ENROLLMENT_APPROVED"]="1"
            if phase=="business":e["SMARTON_CUSTOMER_PG_BUSINESS_MIGRATION_APPROVED"]="1"
            if phase=="vault-schema":e["SMARTON_CUSTOMER_PG_VAULT_SCHEMA_APPROVED"]="1"
            if phase=="ga4-schema":e["SMARTON_CUSTOMER_PG_GA4_SCHEMA_APPROVED"]="1"
            if phase=="vault-admin":e["SMARTON_CUSTOMER_PG_VAULT_ADMIN_APPROVED"]="1"
            return e
        def start_db(phase,vol=volume,ok=True,without_approval=False):
            values=db_env(phase)
            if without_approval:
                values.pop("SMARTON_CUSTOMER_PG_ENROLLMENT_APPROVED",None);values.pop("SMARTON_CUSTOMER_PG_BUSINESS_MIGRATION_APPROVED",None);values.pop("SMARTON_CUSTOMER_PG_VAULT_SCHEMA_APPROVED",None);values.pop("SMARTON_CUSTOMER_PG_VAULT_ADMIN_APPROVED",None);values.pop("SMARTON_CUSTOMER_PG_GA4_SCHEMA_APPROVED",None)
            file=private(root/"db.env","".join(k+"="+v+"\n" for k,v in values.items()).encode())
            try:
                call("docker","run","--pull=never","-d","--name",db,"--network",net,"--network-alias",DB_HOST,
                     "-v",vol+":/var/lib/postgresql/data","-v",sock+":/var/run/postgresql",
                     "--env-file",str(file),db_image)
            finally:file.unlink(missing_ok=True)
            for _ in range(100):
                state=call("docker","inspect","-f","{{.State.Status}}",db).strip()
                if state==b"exited":
                    if ok:raise AssertionError("product database phase exit")
                    out=subprocess.run(["docker","logs",db],capture_output=True,timeout=10)
                    require("expected_database_rejection_"+str(len(CHECKS)),b"SMARTon separate customer PostgreSQL configuration rejected" in out.stdout+out.stderr)
                    call("docker","rm",db);return
                ready=subprocess.run(["docker","exec",db,"/bin/sh","-c","test \"$(cat /proc/1/comm)\" = postgres && pg_isready -h /var/run/postgresql -U smarton_admin -d smarton >/dev/null"],capture_output=True,timeout=10)
                if ready.returncode==0:
                    if not ok:raise AssertionError("unexpected phase admitted")
                    return
                time.sleep(.3)
            raise AssertionError("product database phase timeout")
        def local(role,query,ok=True):
            return call("docker","exec","-u","postgres",db,"psql","-XAtw","-v","ON_ERROR_STOP=1",
                        "-h","/var/run/postgresql","-d","smarton","-U",role,"-c",query,ok=ok).decode().strip()
        def operator(phase,value,ok=True,user=None):
            # Independent ephemeral operator invocation of the reviewed source,
            # with only the real shared local socket; no IP network or DB password.
            return call("docker","run","--rm","-i","--network","none","--read-only",
                        "--cap-drop","ALL","--security-opt","no-new-privileges",
                        "--user",user or (f"{BUSINESS_UID}:{BUSINESS_UID}" if phase=="business" else f"{POSTGRES_UID}:{POSTGRES_UID}"),
                        "-e","SMARTON_CUSTOMER_DB_BUSINESS_OPERATOR_APPROVED=1","-e","SMARTON_CUSTOMER_DB_BUSINESS_ACTION="+phase,
                        "-v",sock+":/var/run/postgresql","-v",str(ROOT)+":/review:ro",
                        "--entrypoint","/usr/bin/python3",app_image,"-I",
                        "/review/deploy/smarton/customer_db_business_operator.py",phase,
                        ok=ok,data=json.dumps(value,separators=(",",":")).encode())
        def vault_operator(phase,value,ok=True,user=None):
            return call("docker","run","--rm","-i","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user",user or ("70:70" if phase=="vault-schema" else "1176:1176"),
                        "-e","SMARTON_VAULT_OPERATOR_APPROVED=1","-e","SMARTON_VAULT_OPERATOR_ACTION="+phase,
                        "-v",sock+":/var/run/postgresql","-v",str(ROOT)+":/review:ro","--entrypoint","/usr/bin/python3",app_image,"-I","/review/deploy/smarton/customer_db_vault_operator.py",phase,
                        ok=ok,data=json.dumps(value).encode())
        def offboard_install(value,ok=True,user="1176:1176"):
            return call("docker","run","--rm","-i","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user",user,"-e","SMARTON_OFFBOARD_OPERATOR_APPROVED=1","-e","SMARTON_OFFBOARD_OPERATOR_ACTION=install","-v",sock+":/var/run/postgresql","-v",str(ROOT)+":/review:ro","--entrypoint","/usr/bin/python3",app_image,"-I","/review/deploy/smarton/customer_db_offboard_operator.py","install",ok=ok,data=json.dumps(value).encode())
        def ga4_operator(value,ok=True,user="1184:1184"):
            return call("docker","run","--rm","-i","--network","none","--read-only","--cap-drop","ALL",
                "--security-opt","no-new-privileges","--user",user,
                "-e","SMARTON_GA4_PRODUCT_SCHEMA_APPROVED=1","-v",sock+":/var/run/postgresql",
                "-v",str(ROOT)+":/review:ro","--entrypoint","/usr/bin/python3",app_image,"-I",
                "/review/deploy/smarton/customer_db_ga4_core_operator.py",ok=ok,data=json.dumps(value,separators=(",",":")).encode())
        def peer_sql(uid,role,sql,ok=True):
            return call("docker","run","--rm","--network","none","--user",f"{uid}:{uid}","-v",sock+":/var/run/postgresql","--entrypoint","psql",db_image,"-XAtw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-U",role,"-d","smarton","-c",sql,ok=ok).decode().strip()
        def no_tcp():
            call("docker","exec",client,"pg_isready","-h",DB_HOST,"-p","5432","-t","2",ok=False)
        STAGE="reject previous product volume and profile adoption"
        call("docker","run","--pull=never","--rm","-v",legacy+":/v","--entrypoint","/bin/sh",PG,"-c","printf 4 >/v/.smarton-customer-enrollment-mtls-phase; chmod 400 /v/.smarton-customer-enrollment-mtls-phase")
        start_db("bootstrap",vol=legacy,ok=False)
        require("old_product_volume_marker_untouched",call("docker","run","--pull=never","--rm","-v",legacy+":/v:ro","--entrypoint","/bin/sh",PG,"-c","cat /v/.smarton-customer-enrollment-mtls-phase; test ! -e /v/.smarton-customer-offboard-ga4-mtls-phase").strip()==b"4")
        for old in ("offboard","ga4"):
            marker=".smarton-customer-"+old+"-mtls-phase"
            call("docker","run","--pull=never","--rm","-v",legacy+":/v","--entrypoint","/bin/sh",PG,
                 "-c","rm -f /v/.smarton-customer-enrollment-mtls-phase /v/.smarton-customer-offboard-mtls-phase /v/.smarton-customer-ga4-mtls-phase; printf 7 >/v/"+marker+"; chmod 400 /v/"+marker)
            start_db("bootstrap",vol=legacy,ok=False)
            require("previous_separate_profile_untouched_"+old,call("docker","run","--pull=never","--rm","-v",legacy+":/v:ro","--entrypoint","/bin/sh",PG,"-c","cat /v/"+marker+"; test ! -e /v/.smarton-customer-offboard-ga4-mtls-phase").strip()==b"7")
        STAGE="real bootstrap peer, exact fresh role provisioning"
        start_db("bootstrap");no_tcp();require("bootstrap_tcp_denied",True)
        require("bootstrap_local_identity",local("smarton_admin","SELECT current_user,inet_client_addr() IS NULL")=="smarton_admin|t")
        operator("bootstrap",bootstrap,ok=False,user="0:0");require("operator_root_denied",True)
        invalid={"version":1,"clusterNonce":nonce,"passwords":dict(passwords)}
        a,b=sorted(CUSTOMER_ROLES)[:2];invalid["passwords"][a]=invalid["passwords"][b]
        operator("bootstrap",invalid,ok=False);require("duplicate_role_secret_denied",True)
        result=json.loads(operator("bootstrap",bootstrap))
        require("exact_bootstrap_result",result=={"scope":"customer-local-business-bootstrap","roleCount":len(ROLE_NAMES),
                "runtimeRolesProvisioned":17,"runtimeReaderRolesDeferred":2,"peerEnrollmentRoleCount":4,"dormantWithNoPasswordOrConnect":len(DORMANT),"ownerClusterReuse":False})
        operator("bootstrap",bootstrap,ok=False);require("bootstrap_no_adoption_or_reapply",True)
        require("legacy_owner_role_absent",local("smarton_admin","SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname='owner_password_runtime'")=="0")
        stop(db)
        STAGE="real canonical local migration peer"
        start_db("migrate");no_tcp();require("migration_tcp_denied",True)
        local("smarton_admin","SELECT 1",ok=False);require("migration_admin_denied",True)
        operator("migrate",{"version":1,"clusterNonce":secrets.token_hex(32)},ok=False)
        require("wrong_cluster_commitment_denied",True)
        expected=[v for v,_,_ in _PLAN]
        result=json.loads(operator("migrate",migration))
        require("canonical_002_018_applied_exact",result=={"scope":"customer-local-canonical-migration","current":expected,
                "applied":expected,"proposalMigrations":0,"customerData":False})
        result=json.loads(operator("migrate",migration))
        require("canonical_ledger_idempotent",result["current"]==expected and result["applied"]==[])
        require("canonical_ledger_rows",local("snapshot_owner","SELECT count(*) FROM snapshot_v1.schema_migrations")==str(len(expected)))
        require("reader_roles_absent_before_019_020",local("snapshot_owner","SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN (\'profile_reader\',\'ga4_customer_reader\')")=="0")
        stop(db)
        STAGE="business reader migration phase and independent admin"
        start_db("enrollment",ok=False)
        start_db("business",ok=False,without_approval=True)
        start_db("business");no_tcp();require("business_migration_tcp_denied",True)
        local("smarton_admin","SELECT 1",ok=False);require("business_bootstrap_os_peer_denied",True)
        local("snapshot_owner","SELECT 1",ok=False);require("business_canonical_owner_peer_denied",True)
        business={"version":1,"clusterNonce":nonce,"passwords":{**{r:passwords[r] for r in DEFERRED},**{r:secrets.token_hex(32) for r in PROFILE_DORMANT}}}
        wrong={"version":1,"clusterNonce":nonce,"passwords":dict(business["passwords"])}
        wrong["passwords"]["profile_reader"]=secrets.token_hex(32)
        operator("business",wrong,ok=False);require("business_deferred_credential_mismatch_denied",True)
        operator("business",business,ok=False,user="70:70");require("business_wrong_os_uid_denied",True)
        result=json.loads(operator("business",business))
        require("actual_019_020_five_proposal_review",result=={"scope":"customer-local-business-read-review","canonicalVersions":len(EXPECTED_HISTORY),"appliedOriginalMigrations":["019_profile","020_ga4_customer"],"proposalCount":len(PROPOSALS),"appliedProposalCount":len(PROPOSALS),"canonicalPromotion":False})
        result=json.loads(operator("business",business))
        require("business_overlay_catalog_idempotence",result=={"scope":"customer-local-business-read-review","canonicalVersions":len(EXPECTED_HISTORY),"appliedOriginalMigrations":[],"proposalCount":len(PROPOSALS),"appliedProposalCount":0,"canonicalPromotion":False})
        stop(db)
        STAGE="independent local vault schema and access phases"
        start_db("vault-admin",ok=False)
        start_db("vault-schema",ok=False,without_approval=True)
        start_db("vault-schema");no_tcp();require("vault_schema_tcp_closed",True)
        vault_operator("vault-schema",migration,ok=False,user="0:0");require("vault_schema_root_wrapper_denied",True)
        require("vault_schema_pinned_actual",json.loads(vault_operator("vault-schema",migration))=={"applied":True,"sourcePinned":True,"canonicalPromotion":False})
        require("vault_schema_idempotent",json.loads(vault_operator("vault-schema",migration))["applied"] is False)
        stop(db)
        start_db("vault-admin",ok=False,without_approval=True)
        start_db("vault-admin");no_tcp();require("vault_admin_tcp_closed",True)
        request_vault={**migration,"writerPassword":vault_password}
        vault_operator("vault-admin",{**migration,"writerPassword":passwords['snapshot_reader']},ok=False);require("vault_reused_reader_secret_denied",True)
        vault_operator("vault-admin",request_vault,ok=False,user="70:70");require("vault_admin_wrong_peer_denied",True)
        require("vault_role_and_local_peers_provisioned",json.loads(vault_operator("vault-admin",request_vault))=={"applied":True,"writerNetworkRole":1,"localPeerActors":4,"readerRoleCount":19})
        require("vault_access_idempotent",json.loads(vault_operator("vault-admin",request_vault))["applied"] is False)
        offboard_install(migration,ok=False,user="70:70");require("offboard_install_wrong_peer_denied",True)
        require("offboard_exact_local_install",json.loads(offboard_install(migration))=={"installed":True})
        require("offboard_local_install_idempotent",json.loads(offboard_install(migration))=={"installed":False})
        # Drift of the reviewed SECURITY DEFINER's configuration or volatility
        # must block both the local installer and the next product phase.
        reviewed_offboard="snapshot_v1.offboard_approved_customer(bytea,text,text)"
        peer_sql(1176,"smarton_admin","ALTER FUNCTION "+reviewed_offboard+" RESET ALL")
        require("offboard_null_proconfig_actual",peer_sql(1176,"smarton_admin","SELECT proconfig IS NULL FROM pg_proc WHERE oid=to_regprocedure('"+reviewed_offboard+"')")=="t")
        offboard_install(migration,ok=False);require("offboard_null_proconfig_install_denied",True)
        stop(db)
        start_db("ga4-schema",ok=False);require("offboard_null_proconfig_product_phase_denied",True)
        start_db("vault-admin")
        peer_sql(1176,"smarton_admin","ALTER FUNCTION "+reviewed_offboard+" SET search_path=pg_catalog,pg_temp")
        require("offboard_search_path_exact_restored",json.loads(offboard_install(migration))=={"installed":False})
        peer_sql(1176,"smarton_admin","ALTER FUNCTION "+reviewed_offboard+" STABLE")
        require("offboard_volatility_drift_actual",peer_sql(1176,"smarton_admin","SELECT provolatile::text FROM pg_proc WHERE oid=to_regprocedure('"+reviewed_offboard+"')")=="s")
        offboard_install(migration,ok=False);require("offboard_volatility_install_denied",True)
        stop(db)
        start_db("ga4-schema",ok=False);require("offboard_volatility_product_phase_denied",True)
        start_db("vault-admin")
        peer_sql(1176,"smarton_admin","ALTER FUNCTION "+reviewed_offboard+" VOLATILE")
        require("offboard_volatility_exact_restored",json.loads(offboard_install(migration))=={"installed":False})
        stop(db)
        STAGE="dedicated GA4 schema phase"
        start_db("ga4-schema",ok=False,without_approval=True)
        start_db("ga4-schema");no_tcp();require("ga4_schema_tcp_denied",True)
        request={**migration,"passwords":ga4_passwords}
        ga4_operator(request,ok=False,user="1176:1176");require("ga4_wrong_local_uid_denied",True)
        ga4_operator({**request,"clusterNonce":secrets.token_hex(32)},ok=False);require("ga4_wrong_commitment_denied",True)
        ga4_operator({**request,"passwords":{**ga4_passwords,"ga4_core_execution_source":passwords['snapshot_reader']}},ok=False);require("ga4_reader_secret_reuse_denied",True)
        result=json.loads(ga4_operator(request))
        require("ga4_actual_three_reviewed_proposals_six_roles",result=={"applied":True,"networkRoles":6,"proposals":3,"canonicalPromotion":False,"actualGoogle":False})
        require("ga4_schema_install_idempotent",json.loads(ga4_operator(request))=={**result,"applied":False})
        require("ga4_no_scope_or_execution_rows",peer_sql(1184,"smarton_admin","SELECT (SELECT count(*) FROM snapshot_v1.ga4_core_preflight_scope),(SELECT count(*) FROM snapshot_v1.ga4_core_execution_run)")=="0|0")
        # Actual privileged fixture mutation to validate fail-closed catalog drift,
        # not a production action. Old append route may never be re-granted.
        peer_sql(1184,"smarton_admin","GRANT SELECT ON snapshot_v1.ga4_core_execution_audit TO ga4_core_execution_source")
        ga4_operator(request,ok=False);require("ga4_catalog_drift_denies_restart_install",True)
        stop(db)
        start_db("enrollment",ok=False)
        require("ga4_catalog_drift_denies_product_phase",True)
        start_db("ga4-schema")
        peer_sql(1184,"smarton_admin","REVOKE SELECT ON snapshot_v1.ga4_core_execution_audit FROM ga4_core_execution_source")
        require("ga4_exact_catalog_restored",json.loads(ga4_operator(request))=={**result,"applied":False})
        # A NULL proconfig used to be ignored by PostgreSQL bool_and. A
        # reviewed function with RESET ALL must now fail the actual catalog
        # guard and keep the next product phase closed.
        reviewed="snapshot_v1.ga4_core_execution_source(bytea,bytea,bytea,text,bytea,bigint,text,bytea)"
        peer_sql(1184,"smarton_admin","ALTER FUNCTION "+reviewed+" RESET ALL")
        require("ga4_nullable_proconfig_mutation_actual",peer_sql(1184,"smarton_admin","SELECT proconfig IS NULL FROM pg_proc WHERE oid=to_regprocedure('"+reviewed+"')")=="t")
        ga4_operator(request,ok=False);require("ga4_null_proconfig_denies_install",True)
        stop(db)
        start_db("enrollment",ok=False);require("ga4_null_proconfig_denies_product_phase",True)
        start_db("ga4-schema")
        peer_sql(1184,"smarton_admin","ALTER FUNCTION "+reviewed+" SET search_path=pg_catalog,pg_temp")
        require("ga4_search_path_exact_restore",json.loads(ga4_operator(request))=={**result,"applied":False})
        stop(db)
        STAGE="explicit enrollment phase cannot be skipped or implicitly approved"
        start_db("runtime",ok=False)
        start_db("enrollment",ok=False,without_approval=True)
        start_db("enrollment");no_tcp();require("enrollment_tcp_denied",True)
        ga4_operator(request,ok=False);require("ga4_schema_operator_closed_in_enrollment",True)
        local("smarton_admin","SELECT 1",ok=False);require("enrollment_admin_denied",True)
        local("snapshot_owner","SELECT 1",ok=False);require("enrollment_migration_owner_denied",True)
        secret=facts["client_secret"]
        ca=private(root/"idp-ca.pem",(fixture_dir/"front.pem").read_bytes());ca.chmod(0o644)
        browser_context=ssl.create_default_context(cafile=str(ca))
        def browser():return build_opener(ProxyHandler({}),native.NoRedirect(),HTTPCookieProcessor(CookieJar()),HTTPSHandler(context=browser_context))
        status,_,jwks=native.call(browser(),native.JWKS);require("actual_native_jwks",status==200)
        spec=importlib.util.spec_from_file_location("customer_idp_compile",ROOT/"deploy/smarton/customer-idp/compile-policy.py")
        compiler=importlib.util.module_from_spec(spec);spec.loader.exec_module(compiler)
        enc=lambda x:json.dumps(x,sort_keys=True,separators=(",",":")).encode()
        keys=sorted(x["kid"] for x in json.loads(jwks)["keys"] if x.get("use")=="sig" and x.get("alg")=="RS256")
        subjects={"customer":("pair-fixture-tenant","pair-approved-viewer"),"other-tenant":("pair-fixture-other","pair-revoked-viewer")}
        binding_bytes=enc({"schema":1,"bindings":[{"external_sub":identities[who]["subject"],"tenant":t,"subject":sub,"approved_enrollment_sha256":sha256(("native-pair:"+who).encode()).hexdigest()} for who,(t,sub) in subjects.items()]})
        review=enc({"schema":1,"issuer":ISSUER,"client_id":CLIENT,"provider_ref":native.PROVIDER,"mfa_acr":[ACR],"jwks_sha256":compiler.digest(jwks),"bindings_sha256":compiler.digest(binding_bytes),"vetted_kids":keys})
        policy=compiler.verified_policy(jwks,binding_bytes,review,compiler.digest(review))
        policybytes=enc(policy)
        require("native_product_policy_compiled",len(policy["bindings"])==2 and set(policy["keys"])==set(keys))
        def approval(who):
            tenant,subject=subjects[who]
            return {"approval_nonce":secrets.token_hex(32),"external_subject":identities[who]["subject"],
                    "tenant":tenant,"subject":subject,"provider_ref":"smarton-customer",
                    "owner_evidence_sha256":sha256(("synthetic-independent-owner-fixture-only:"+who).encode()).hexdigest()}
        requests={"approved":approval("customer"),"revoked":approval("other-tenant")}
        commitment={"version":1,"scope":MARKER_SCOPE,"nonceSHA256":sha256(bytes.fromhex(nonce)).hexdigest()}
        actorroot=root/"actor-mounts";actorroot.mkdir(mode=0o700)
        actor_dirs={}
        def actor_dir(mode,variant):
            key=mode+"-"+variant
            if key in actor_dirs:return actor_dirs[key]
            _,uid=ACTORS[mode];folder=actorroot/key
            call("sudo","install","-d","-o","0","-g",str(uid),"-m","0550",str(folder))
            actor_dirs[key]=folder
            for name,raw in (("policy.json",policybytes),("approval.json",json.dumps(requests[variant],separators=(",",":")).encode()),
                             ("cluster-commitment.json",json.dumps(commitment,separators=(",",":")).encode())):
                src=private(root/(key+"-"+name),raw)
                call("sudo","install","-o","0","-g",str(uid),"-m","0440",str(src),str(folder/name))
                src.unlink()
            return folder
        def actor_call(mode,variant,ok=True,wrong_uid=None):
            role,uid=ACTORS[mode];folder=actor_dir(mode,variant)
            actual_uid=wrong_uid if wrong_uid is not None else uid
            return call("docker","run","--rm","--network","none","--read-only",
                "--cap-drop","ALL","--security-opt","no-new-privileges","--user",f"{actual_uid}:{actual_uid}",
                "-e","SMARTON_CUSTOMER_DB_BUSINESS_OPERATOR_APPROVED=1","-e","SMARTON_CUSTOMER_DB_BUSINESS_ACTION="+mode,
                "-v",sock+":/var/run/postgresql","-v",str(ROOT)+":/review:ro",
                "-v",str(folder)+":/run/customer-enrollment:ro","--entrypoint","/usr/bin/python3",
                app_image,"-I","/review/deploy/smarton/customer_db_business_operator.py",mode,ok=ok)
        def cleanup_actor_dirs():
            for folder in actor_dirs.values():
                for name in ("policy.json","approval.json","cluster-commitment.json"):
                    subprocess.run(["sudo","rm","-f",str(folder/name)],capture_output=True,timeout=10)
                subprocess.run(["sudo","rmdir",str(folder)],capture_output=True,timeout=10)
        STAGE="independent peer issuer/runtime/revoker/auditor"
        try:
            issuer_uid=ACTORS["approve"][1];runtime_role=ACTORS["apply"][0]
            # Actual kernel peer mapping, not just operator process UID guard.
            call("docker","run","--rm","--network","none","--user",f"{issuer_uid}:{issuer_uid}",
                 "-v",sock+":/var/run/postgresql","--entrypoint","psql",db_image,"-XAtw","-h","/var/run/postgresql",
                 "-U",runtime_role,"-d","smarton","-c","SELECT 1",ok=False)
            require("issuer_kernel_peer_cannot_become_runtime",True)
            actor_call("apply","approved",ok=False);require("application_without_approval_denied",True)
            actor_call("approve","approved",ok=False,wrong_uid=ACTORS["apply"][1])
            require("wrong_actor_uid_denied",True)
            require("independent_issuer_approval",json.loads(actor_call("approve","approved"))=={"scope":"local-peer-enrollment","action":"approve","committed":True})
            actor_call("apply","revoked",ok=False);require("different_binding_without_approval_denied",True)
            require("independent_runtime_applied",json.loads(actor_call("apply","approved"))=={"scope":"local-peer-enrollment","action":"apply","committed":True})
            actor_call("apply","approved",ok=False);require("approval_replay_denied",True)
            require("independent_audit_exact",json.loads(actor_call("audit","approved"))=={"scope":"local-peer-enrollment","action":"audit","consumed":True,"revoked":False,"auditCommitted":True})
            require("second_fixture_approval",json.loads(actor_call("approve","revoked"))["committed"])
            require("independent_revocation",json.loads(actor_call("revoke","revoked"))["committed"])
            actor_call("apply","revoked",ok=False);require("revoked_binding_cannot_enroll",True)
            require("revoked_audit_no_membership",json.loads(actor_call("audit","revoked"))=={"scope":"local-peer-enrollment","action":"audit","consumed":False,"revoked":True,"auditCommitted":False})
            # Independent local vault/admin and owner-cost actors, fixture-only.
            peer_sql(1177,"vault_admin_issuer","BEGIN; SELECT set_config('smarton.tenant','pair-fixture-tenant',true); INSERT INTO snapshot_v1.vault_admin_grant VALUES('pair-fixture-tenant','pair-approved-viewer',clock_timestamp()+interval '1 hour',true); COMMIT;")
            require("actual_independent_vault_admin_grant",True)
            peer_sql(1180,"owner_spend_approver","INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES(date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,3000,repeat('a',64))")
            require("actual_fixture_measured_server_cost",True)
            peer_sql(1177,"owner_spend_approver","SELECT 1",ok=False);require("vault_issuer_cannot_be_cost_actor",True)
            stop(db)
            STAGE="product runtime closes all local operator and enrollment roles"
            start_db("runtime")
            ga4_operator(request,ok=False);require("ga4_schema_operator_closed_in_runtime",True)
            local("smarton_admin","SELECT 1",ok=False);require("runtime_local_admin_denied",True)
            local("snapshot_owner","SELECT 1",ok=False);require("runtime_local_owner_denied",True)
            operator("migrate",migration,ok=False);require("runtime_operator_denied",True)
            operator("business",business,ok=False);require("runtime_business_admin_peer_denied",True)
            hba=call("docker","exec","-u","root",db,"cat","/run/smarton-customer-business-mtls/pg_hba.conf").decode().splitlines()
            hostroles={line.split()[2] for line in hba if line.startswith("hostssl smarton ")}
            require("runtime_hba_exact_26_mtls_3_offboard_peers",hostroles==set(CUSTOMER_ROLES)|{"vault_writer"}|GA4_ROLES and sum(line.startswith("hostssl smarton ") for line in hba)==104 and sum("peer map=customer_offboard_" in line for line in hba)==3 and sum("peer map=" in line for line in hba)==3)
            for uid,role in ((1177,"vault_admin_issuer"),(1178,"vault_admin_revoker"),(1179,"vault_audit_reviewer"),(1180,"owner_spend_approver")):
                peer_sql(uid,role,"SELECT 1",ok=False);require("runtime_local_vault_actor_closed_"+role,True)
            for mode in ACTORS:
                actor_call(mode,"approved",ok=False);require("runtime_enrollment_peer_denied_"+mode,True)
        finally:
            cleanup_actor_dirs()
        port_map=json.loads(call("docker","inspect",db))[0]["HostConfig"]["PortBindings"] or {}
        require("no_public_db_ports",port_map=={})
        STAGE="real GA4 network role certificate and ACL boundary"
        all_peers={}
        for role in sorted(GA4_ROLES):
            holder=root/("client-"+role);holder.mkdir(mode=0o700)
            private(holder/"passfile",f"{DB_HOST}:5432:smarton:{role}:{ga4_passwords[role]}\n".encode())
            for name,path in (("root.pem",root/"server-ca.pem"),("peer.crt",root/(role+".crt")),("peer.key",root/(role+".key")),
                              ("wrong.crt",root/"snapshot_reader.crt"),("wrong.key",root/"snapshot_reader.key")):
                private(holder/name,path.read_bytes())
            def query(sql,ok=True,kind="peer",password="passfile"):
                conn=f"host={DB_HOST} port=5432 dbname=smarton user={role} sslmode=verify-full sslrootcert=/fixture/root.pem connect_timeout=4"
                if kind:conn+=f" sslcert=/fixture/{kind}.crt sslkey=/fixture/{kind}.key"
                return call("docker","run","--rm","--network",net,"--read-only","--user",f"{os.getuid()}:{os.getgid()}","--cap-drop","ALL",
                    "--security-opt","no-new-privileges","-e",f"PGPASSFILE=/fixture/{password}",
                    "-v",str(holder)+":/fixture:ro","--entrypoint","psql",PG,"-XAtw","-v","ON_ERROR_STOP=1",
                    conn,"-c",sql,ok=ok).decode().strip()
            peerfn=("ga4_core_peer_sha256" if role in {"ga4_core_preflight_reader","ga4_core_consent_reviewer"}
                   else "ga4_core_consent_peer" if role=="ga4_core_consent_operator" else "ga4_core_execution_peer")
            peer=query(f"SELECT encode(snapshot_v1.{peerfn}(),'hex')")
            require("actual_distinct_authenticated_peer_"+role,re.fullmatch("[a-f0-9]{64}",peer) is not None)
            all_peers[role]=peer
            query("SELECT 1",ok=False,kind="wrong");require("wrong_certificate_denied_"+role,True)
            query("SELECT 1",ok=False,kind=None);require("missing_certificate_denied_"+role,True)
            query("SELECT * FROM snapshot_v1.ga4_core_execution_audit",ok=False);require("direct_table_denied_"+role,True)
            query("SELECT snapshot_v1.offboard_approved_customer(NULL,NULL,NULL)",ok=False);require("ga4_cannot_offboard_"+role,True)
            if role!="ga4_observation_writer":
                query("SELECT snapshot_v1.ga4_core_execution_append(NULL,NULL,NULL)",ok=False);require("foreign_append_denied_"+role,True)
            else:
                require("no_consent_append_holds",query("SELECT snapshot_v1.ga4_core_execution_append(NULL,NULL,NULL) IS NULL")=="t")
                query("SELECT snapshot_v1.ga4_append_proven(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)",ok=False)
                require("old_raw_ga4_append_denied",True)
            if role=="ga4_core_preflight_reader":
                require("preflight_without_scope_holds",query("SELECT snapshot_v1.ga4_core_preflight_status(decode(repeat('ab',32),'hex'),1)")=="HOLD")
            if role=="ga4_core_execution_source":
                require("source_without_consent_holds",query("SELECT snapshot_v1.ga4_core_execution_source(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL) IS NULL")=="t")
            if role=="ga4_core_consent_operator":
                require("consent_without_scope_holds",query("SELECT snapshot_v1.ga4_core_consent_transition(NULL,'issue',NULL,NULL,NULL,NULL)")=="f")
            if role=="ga4_core_execution_audit":
                require("audit_without_consent_holds",query("SELECT snapshot_v1.ga4_core_execution_audit(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)")=="f")
        require("all_six_independent_peer_fingerprints",len(set(all_peers.values()))==6)
        STAGE="actual private vault writer plus independent key service"
        def mount_dir(label,files):
            folder=root/label;folder.mkdir(mode=0o700)
            def cleanup():subprocess.run(["sudo","chown","-R",str(os.getuid())+":"+str(os.getgid()),str(folder)],capture_output=True,timeout=15)
            stack.callback(cleanup)
            for n,data in files.items():private(folder/n,data)
            call("sudo","chown","-R","0:65534",str(folder));call("sudo","chmod","0750",str(folder))
            for n in files:call("sudo","chmod","0440",str(folder/n))
            return folder
        subnet=ipaddress.ip_network(json.loads(call("docker","network","inspect",net))[0]["IPAM"]["Config"][0]["Subnet"])
        key_ip=str(subnet.broadcast_address-2)
        gateway_authority=Authority();server_pem,server_key=gateway_authority.pair(KEY_SNI,ExtendedKeyUsageOID.SERVER_AUTH,(KEY_SNI,))
        gateway_pem,gateway_key=gateway_authority.pair("customer-key-gateway",ExtendedKeyUsageOID.CLIENT_AUTH)
        pin=lambda pem:sha256(x509.load_pem_x509_certificate(pem).public_bytes(Encoding.DER)).hexdigest()
        scope={"tenant":"pair-fixture-tenant","subject":"pair-approved-viewer","masterKeyVersion":"fixture-1","privateBind":key_ip,"gatewayCertificateSha256":pin(gateway_pem)}
        keys=mount_dir("key-service",{"scope.json":json.dumps(scope).encode(),"db-password":vault_password.encode(),"db-client.pem":(root/"vault_writer.crt").read_bytes(),"db-client.key":(root/"vault_writer.key").read_bytes(),"db-ca.pem":(root/"server-ca.pem").read_bytes(),"master.key":secrets.token_bytes(32),"view.key":secrets.token_bytes(32),"gateway-ca.pem":gateway_authority.pem,"server.pem":server_pem,"server.key":server_key})
        route=mount_dir("key-route",{"route.json":json.dumps({"privateAddress":key_ip,"serverCertificateSha256":pin(server_pem)}).encode(),"server-ca.pem":gateway_authority.pem,"gateway.pem":gateway_pem,"gateway.key":gateway_key})
        def key_start():
            global STAGE
            STAGE="actual private key container creation"
            call("docker","run","--pull=never","-d","--name",keybox,"--network",net,"--ip",key_ip,"--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","-e","SMARTON_KEY_ENROLLMENT_ENABLE=1","-v",str(keys)+":/run/secrets/smarton-key-enrollment:ro",key_image)
            STAGE="actual private key container startup"
            for _ in range(80):
                info=json.loads(call("docker","inspect",keybox))[0]
                if not info["State"]["Running"]:raise AssertionError("key service runtime exit")
                try:
                    with socket.create_connection((key_ip,8444),timeout=1):break
                except OSError:time.sleep(.25)
            else:raise AssertionError("key service wait")
            require("actual_key_nonroot_private_"+str(len(CHECKS)),info["Config"]["User"]=="65534:65534" and not info["HostConfig"]["PortBindings"])
        key_start()
        STAGE="actual branded customer app against actual customer DB image"
        b64=lambda b:base64.b64encode(b).decode()
        env={"SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE":"1","SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE":"1",
             "SMARTON_ORIGIN":ORIGIN,"SMARTON_DATABASE":"smarton","SMARTON_OIDC_ENABLE":"1",
             "SMARTON_PROVIDER_MODE":"local_chatgpt","SMARTON_DELIVERY_AUTHORIZED":"0","SMARTON_GA4_ENABLE":"0",
             "SMARTON_PROFILE_ENABLE":"1","SMARTON_GA4_CUSTOMER_ENABLE":"1","SMARTON_GA4_CUSTOMER_READ_AUTHORIZED":"1",
             "SMARTON_GA4_EXTENDED_ENABLE":"1","SMARTON_GA4_EXTENDED_READ_AUTHORIZED":"1",
             "SMARTON_CUSTOMER_BUDGET_READ_ENABLE":"1","SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED":"1",
             "SMARTON_RAILWAY_DB_CA_B64":b64((root/"server-ca.pem").read_bytes()),
             "SMARTON_CUSTOMER_OIDC_POLICY_B64":b64(policybytes),
             "SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64":b64(secret.encode()),
             "SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64":b64(secrets.token_bytes(32)),
             "SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64":b64(secrets.token_bytes(32)),"SMARTON_CUSTOMER_KEY_GATEWAY_ENABLE":"1"}
        base=tuple(sorted(set(_ROLES)|{"oidc_challenge_runtime","browser_session_runtime","profile_reader","ga4_customer_reader","ga4_report_reader","customer_budget_reader"}))
        require("exact_fourteen_customer_business_roles",len(base)==14 and set(base)<set(CORE))
        require("reader_password_inventory_exact",set(base).issubset(passwords))
        for role in base:
            k=role.upper()
            env["SMARTON_RAILWAY_DB_CLIENT_"+k+"_CERT_B64"]=b64((root/(role+".crt")).read_bytes())
            env["SMARTON_RAILWAY_DB_CLIENT_"+k+"_KEY_B64"]=b64((root/(role+".key")).read_bytes())
            env["SMARTON_DB_"+k]=f"host={DB_HOST} port=5432 dbname=smarton user={role} password={passwords[role]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem"
        appenv=private(root/"app.env","".join(k+"="+v+"\n" for k,v in env.items()).encode())
        STAGE="exact disposable network gateway"
        config=json.loads(call("docker","network","inspect",net))[0]["IPAM"]["Config"][0]
        gateway=config.get("Gateway")
        require("explicit_fixture_gateway",gateway=="172.30.193.1")
        def start_app():
            global STAGE
            STAGE="actual customer Docker start"
            call("docker","run","-d","--pull=never","--name",app,"--network",net,
                 "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
                 "--tmpfs","/run/secrets:uid=65534,gid=65534,mode=0700","--tmpfs","/tmp:mode=1777",
                 "--add-host",IDP+":"+front_ip,"-v",str(ca)+":/etc/ssl/certs/ca-certificates.crt:ro",
                 "-v",str(route)+":/run/smarton-key-gateway:ro","--env-file",str(appenv),app_image)
            info=json.loads(call("docker","inspect",app))[0]
            h=info["HostConfig"]
            require("actual_app_nonroot_no_public_ports_"+str(len(CHECKS)),
                    info["Config"]["User"]=="65534:65534" and h["ReadonlyRootfs"] and h["CapDrop"]==["ALL"] and not h["PortBindings"])
            STAGE="actual customer private health"
            address=info["NetworkSettings"]["Networks"][net]["IPAddress"]
            def request(path,host=HOST,headers=None,method="GET",body=None):
                headers={"Host":host,**({"X-Forwarded-Proto":"https","X-Forwarded-For":"192.0.2.1"} if host==HOST else {}),**(headers or {})}
                c=http.client.HTTPConnection(address,8080,timeout=10)
                try:
                    c.request(method,path,body=body,headers=headers)
                    r=c.getresponse()
                    return r.status,r.getheaders(),r.read()
                finally:c.close()
            for _ in range(150):
                try:
                    if request("/health","healthcheck.railway.app")[0]==200:return request
                except OSError:pass
                if not json.loads(call("docker","inspect",app))[0]["State"]["Running"]:
                    log=subprocess.run(["docker","logs",app],capture_output=True,timeout=10)
                    markers=[m for m in ("SMARTon customer identity entry rejected","SMARTon customer mTLS runtime rejected","SMARTon customer runtime rejected") if m.encode() in log.stdout+log.stderr]
                    print("PAIR app fixed failure markers",markers,flush=True)
                    raise AssertionError("actual customer app rejected")
                time.sleep(.3)
            raise AssertionError("customer app readiness timeout")
        with nullcontext():
            ask=start_app()
            STAGE="actual customer public readiness"
            ready=ask("/ready")[0]
            print("PAIR readiness status",ready,flush=True)
            require("actual_customer_readiness",ready==200)
            status,_,body=ask("/login/status")
            require("actual_customer_local_login_available",status==200 and json.loads(body)=={"available":True})
            require("actual_customer_read_only_shell",ask("/customer/")[0]==200)
            require("wrong_public_host_denied",ask("/customer/","smarton-app-production.up.railway.app")[0]==421)
            state,_,body=ask("/v1/session/status")
            require("not_signed_in_initially",state==401 and json.loads(body)=={"authenticated":False})
            # Disposable route proof from the actual app container, without
            # reading credentials or sending any token/code. Redacted facts.
            probe="""import json,socket,ssl,urllib.request
name='identity.smarton.4you-tech.com'
out={}
try:
 out['dns']=sorted({x[4][0] for x in socket.getaddrinfo(name,443,type=socket.SOCK_STREAM)})
 c=ssl.create_default_context()
 with socket.create_connection((name,443),timeout=5) as sock:
  with c.wrap_socket(sock,server_hostname=name) as tls:out['tls']=bool(tls.getpeercert())
 op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=c))
 with op.open('https://'+name+'/realms/smarton-customers/protocol/openid-connect/certs',timeout=5) as resp:out['status']=resp.status
except Exception as exc:out['error']=type(exc).__name__
print(json.dumps(out))
"""
            probe_result=json.loads(call("docker","exec",app,"/usr/bin/python3","-I","-c",probe))
            print("NATIVE APP ROUTE",json.dumps(probe_result),flush=True)
            require("native_issuer_route_from_app",probe_result=={"dns":[front_ip],"tls":True,"status":200})
            def login(who,wanted,label=None):
                report_name=label or who
                global STAGE
                STAGE="actual customer fixture login "+report_name
                cookies={};strict_names=set()
                def remember(headers):
                    for name,value in headers:
                        if name.lower()=="set-cookie":
                            jar=SimpleCookie();jar.load(value)
                            for k,m in jar.items():
                                cookies[k]=m.value
                                if m["samesite"].lower()=="strict":strict_names.add(k)
                def browser_headers(site="same-origin"):
                    values="; ".join(k+"="+v for k,v in cookies.items() if site!="cross-site" or k not in strict_names)
                    return {"Sec-Fetch-Site":site,**({"Cookie":values} if values else {})}
                identity=identities[who]
                status,headers,_=ask("/login",headers=browser_headers("none"))
                require("actual_browser_generation_bootstrap_"+report_name,status==303 and next((v for k,v in headers if k.lower()=="location"),"")=="/login")
                remember(headers)
                status,headers,_=ask("/login",headers=browser_headers())
                location=next((v for k,v in headers if k.lower()=="location"),"")
                require("actual_oidc_challenge_"+report_name,status==303 and location.startswith(native.AUTH+"?"))
                remember(headers)
                native_browser=browser()
                status,redirect,html=native.call(native_browser,location)
                require("native_password_form_"+report_name,status==200 and redirect is None)
                action,fields=native.form(html,"username")
                fields.update(username=identity["username"],password=identity["password"])
                status,redirect,html=native.call(native_browser,action,fields)
                require("native_password_requires_mfa_"+report_name,status==200 and redirect is None)
                action,fields=native.form(html,"otp")
                while int(time.time())//30<=counters.get(who,-1) or int(time.time())%30>26:
                    time.sleep(1)
                counter=int(time.time())//30;fields["otp"]=native.otp(identity["otp"],counter)
                status,loc,_=native.call(native_browser,action,fields)
                require("native_mfa_exact_callback_"+report_name,status in (302,303) and loc is not None and loc.startswith(ORIGIN+"/oidc/callback?"))
                counters[who]=counter
                u=urlsplit(loc);target=u.path+"?"+u.query
                raw_pairs=parse_qsl(u.query,strict_parsing=True)
                args=dict(raw_pairs)
                print("NATIVE CALLBACK FIELD NAMES",sorted(args),flush=True)
                require("native_callback_exact_default_fields_"+report_name,len(raw_pairs)==4 and set(args)=={"state","code","iss","session_state"})
                hint_ok=bool(re.fullmatch(r"[A-Za-z0-9._~:-]{16,256}",args["session_state"]))
                print("NATIVE SESSION HINT",json.dumps({"length":len(args["session_state"]),"safe_shape":hint_ok}),flush=True)
                require("native_actual_session_hint_opaque_"+report_name,hint_ok)
                require("native_actual_callback_exact_issuer_"+report_name,args["iss"]==ISSUER)
                # Real native response is retained verbatim for the successful
                # callback. Every adversarial variant precedes it and must not
                # consume the legitimate challenge or code.
                if who=="customer" and label is None:
                    def variant(pairs):return ask(u.path+"?"+urlencode(pairs),headers=browser_headers("cross-site"))[0]
                    require("native_malformed_session_hint_denied",variant({**args,"session_state":"invalid whitespace hint"})==403)
                    require("native_oversized_session_hint_denied",variant({**args,"session_state":"x"*257})==403)
                    require("native_session_hint_without_issuer_denied",variant({k:v for k,v in args.items() if k!="iss"})==403)
                    require("native_wrong_issuer_with_session_hint_denied",variant({**args,"iss":"https://other.example.invalid"})==403)
                    require("native_duplicate_hint_denied",variant(raw_pairs+[("session_state",args["session_state"])]) in (400,403))
                    require("native_unknown_callback_field_denied",variant({**{k:v for k,v in args.items() if k!="session_state"},"unknown":args["session_state"]})==403)
                status,h,_=ask(target,headers=browser_headers("cross-site"))
                print("NATIVE CALLBACK STATUS",status,"EXPECTED",wanted,flush=True)
                if status!=wanted:
                    logs=call("docker","logs",front).decode().splitlines()
                    # Strictly whitelist the safe front's route/status log
                    # schema. No query string, header, raw code, or token.
                    print("NATIVE FRONT ROUTE FACTS",[x for x in logs if re.fullmatch(r"(?:GET|POST|HEAD) /[A-Za-z0-9_./-]+ [0-9]{3} (?:[0-9]{3}|-)",x)][-16:],flush=True)
                require("native_signed_callback_verdict_"+report_name,status==wanted)
                status,_,body=ask("/v1/session/status",headers=browser_headers())
                value=json.loads(body)
                if wanted==303:
                    require("approved_fixture_session_authenticated"+("_"+label if label else ""),status==200 and value.get("authenticated") is True and isinstance(value.get("viewTag"),str))
                    require("approved_callback_redirect"+("_"+label if label else ""),next((v for k,v in h if k.lower()=="location"),"")=="/customer/")
                else:
                    require("revoked_fixture_session_unauthenticated"+("_"+label if label else ""),status==401 and value=={"authenticated":False})
                require("one_shot_callback_replay_"+report_name,ask(target,headers=browser_headers("cross-site"))[0] in (403,409) )
                return browser_headers,value.get("viewTag")
            approved_headers,tag=login("customer",303)
            revoked_headers,_=login("other-tenant",403)
            status,_,body=ask("/v1/session/status",headers=approved_headers())
            require("wrong_tenant_denial_preserves_approved_session",status==200 and json.loads(body).get("authenticated") is True)
            # Legitimately enrolled fixture viewer. Actual profile, GA4 and
            # budget routes execute reviewed SQL over the paired private DB.
            # No source or budget approval has been enrolled: absence, not
            # a fabricated value, is the expected business result.
            read_headers={**approved_headers(),"X-Smarton-Session-View":tag}
            status,_,body=ask("/v1/customer/connections/status",headers=read_headers)
            value=json.loads(body)
            require("actual_connection_status_read",status==200 and value=={"sources":{k:{"state":"NOT_VERIFIED","asOf":None} for k in ("ga4","firebase","google_play","app_store","apple_ads","meta")},"readOnly":True,"providerRequestMade":False})
            for kind in ("product","brand","market","price","goal"):
                status,_,body=ask("/v1/profiles/"+kind+"/latest",headers=read_headers)
                require("actual_profile_read_unapproved_"+kind,status==404 and json.loads(body)=={})
            status,_,body=ask("/v1/observations/ga4/latest",headers=read_headers)
            require("actual_ga4_read_no_approved_observation",status==404 and json.loads(body)=={})
            for report in ("overview","channels","daily"):
                status,_,body=ask("/v1/observations/ga4/reports/"+report,headers=read_headers)
                require("actual_ga4_report_read_unapproved_"+report,status==404 and json.loads(body)=={})
            period=datetime.now(timezone.utc).date().replace(day=1)
            budget_path="/v1/budgets/operating/"+period.isoformat()+"/USD"
            status,_,body=ask(budget_path,headers=read_headers)
            require("actual_current_budget_read_no_approved_allocation",status==404 and json.loads(body)=={})
            prior=(period-timedelta(days=1)).replace(day=1)
            status,_,body=ask("/v1/budgets/operating/"+prior.isoformat()+"/USD",headers=read_headers)
            require("wrong_period_budget_denied",status==404 and json.loads(body)=={})
            require("revoked_profile_read_closed",ask("/v1/profiles/product/latest",headers=revoked_headers())[0]==401)
            require("revoked_ga4_read_closed",ask("/v1/observations/ga4/latest",headers=revoked_headers())[0]==401)
            require("revoked_budget_read_closed",ask(budget_path,headers=revoked_headers())[0]==401)
            require("revoked_private_data_closed",ask("/v1/customer/connections/status",headers=revoked_headers())[0]==401)
            require("owner_provider_route_closed",ask("/v1/admin/provider-key/status",headers=approved_headers())[0]==404)
            require("optional_strategy_request_route_closed",ask("/v1/customer/strategy/request-status",headers={**approved_headers(),"X-Smarton-Session-View":tag})[0]==404)
            kp="/customer/keys/";sh,_,kb=ask(kp+"status",headers=approved_headers())
            require("actual_branded_key_status",sh==200 and json.loads(kb)["configured"] is False)
            require("actual_branded_key_settings",ask(kp,headers=approved_headers())[0]==200)
            require("unauthorized_other_cannot_read_keys",ask(kp+"status",headers=revoked_headers())[0]==403)
            key_tag=json.loads(kb)["viewTag"];fake_key="sk-fixture-"+secrets.token_urlsafe(35)
            write_headers={**approved_headers(),"Origin":ORIGIN,"Content-Type":"application/json","X-Smarton-Key-CSRF":"1","X-Smarton-Key-View":key_tag}
            write_body=lambda n:json.dumps({"apiKey":fake_key,"monthlyCapMinor":n,"consent":True}).encode()
            require("actual_product_vault_overcap_denied",ask(kp+"rotate",method="POST",headers=write_headers,body=write_body(7001))[0]==403)
            require("actual_product_vault_synthetic_write",ask(kp+"rotate",method="POST",headers=write_headers,body=write_body(7000))[0]==200)
            sh,_,kb=ask(kp+"status",headers=approved_headers())
            require("actual_product_vault_cap_only",sh==200 and json.loads(kb)["configured"] is True and json.loads(kb)["monthlyCapMinor"]==7000 and fake_key.encode() not in kb)
            stop(app);stop(keybox);stop(db)
            STAGE="actual product database and application restart; enrollment cannot reopen"
            start_db("business",ok=False)
            start_db("enrollment",ok=False)
            start_db("runtime");key_start();ask=start_app()
            require("customer_entry_ready_after_volume_restart",ask("/health","healthcheck.railway.app")[0]==200 and ask("/login/status")[0]==200)
            status,_,body=ask("/v1/session/status",headers=approved_headers())
            require("approved_fixture_session_persists_after_restart",status==200 and json.loads(body).get("authenticated") is True)
            persisted_tag=json.loads(body)["viewTag"]
            require("business_reader_after_same_volume_restart",ask("/v1/profiles/product/latest",headers={**approved_headers(),"X-Smarton-Session-View":persisted_tag})[0]==404)
            require("revoked_session_remains_closed_after_restart",ask("/v1/session/status",headers=revoked_headers())[0]==401)
            sh,_,kb=ask(kp+"status",headers=approved_headers())
            require("actual_encrypted_key_persists_restart",sh==200 and json.loads(kb)["configured"] is True and json.loads(kb)["monthlyCapMinor"]==7000 and fake_key.encode() not in kb)
            write_headers={**approved_headers(),"Origin":ORIGIN,"Content-Type":"application/json","X-Smarton-Key-CSRF":"1","X-Smarton-Key-View":json.loads(kb)["viewTag"]}
            require("actual_product_vault_revoke",ask(kp+"revoke",method="POST",headers=write_headers,body=b'{"confirmRevoke":true}')[0]==200)
            tag=json.loads(body)["viewTag"]
            status,_,body=ask("/v1/session/logout",headers={**approved_headers(),"Origin":ORIGIN,
                 "X-Smarton-CSRF":"1","X-Smarton-Session-View":tag},method="POST")
            require("actual_fixture_logout",status==200 and json.loads(body)=={"authenticated":False})
            require("fixture_session_closed_after_logout",ask("/v1/session/status",headers=approved_headers())[0]==401)
            require("actual_key_route_closed_after_logout",ask(kp+"status",headers=approved_headers())[0]==403)
            STAGE="active enrolled customer offboarding via distinct runtime local peers"
            active_headers,_=login("customer",303,label="offboard_active")
            require("active_enrolled_member_before_offboard",ask("/v1/session/status",headers=active_headers())[0]==200)
            actor_plan={"version":1,"tenant":"pair-fixture-tenant","subject":"pair-approved-viewer","approvalDigest":secrets.token_hex(32),"expiresAt":int(time.time())+180}
            def act(mode,uid,ok=True,as_uid=None):
                directory=root/("offboard-"+mode)
                if not directory.exists():
                    directory.mkdir(mode=0o700);private(directory/"approval.json",json.dumps(actor_plan).encode())
                    stack.callback(lambda d=directory:subprocess.run(["sudo","chown","-R",str(os.getuid())+":"+str(os.getgid()),str(d)],capture_output=True,timeout=15))
                    call("sudo","chown","-R","0:"+str(uid),str(directory));call("sudo","chmod","0550",str(directory));call("sudo","chmod","0440",str(directory/"approval.json"))
                actual=as_uid if as_uid is not None else uid
                return call("docker","run","--rm","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user",f"{actual}:{actual}","-e","SMARTON_OFFBOARD_OPERATOR_APPROVED=1","-e","SMARTON_OFFBOARD_OPERATOR_ACTION="+mode,"-v",sock+":/var/run/postgresql","-v",str(ROOT)+":/review:ro","-v",str(directory)+":/run/customer-offboard:ro","--entrypoint","/usr/bin/python3",app_image,"-I","/review/deploy/smarton/customer_db_offboard_operator.py",mode,ok=ok)
            require("actual_offboard_unapproved_denied",json.loads(act("execute",1182))=={"offboarded":False})
            act("approve",1181,ok=False,as_uid=1182);require("actual_wrong_offboard_peer_denied",True)
            require("actual_independent_offboard_approval",json.loads(act("approve",1181))=={"approved":True})
            peer_sql(1182,"customer_offboard_runtime","UPDATE snapshot_v1.membership SET active=false",ok=False);require("actual_offboard_runtime_direct_table_denied",True)
            peer_sql(1182,"customer_offboard_runtime","SELECT snapshot_v1.ga4_core_execution_append(NULL,NULL,NULL)",ok=False);require("offboard_actor_cannot_ga4_append",True)
            require("actual_active_member_offboarded",json.loads(act("execute",1182))=={"offboarded":True})
            require("actual_offboard_replay_closed",json.loads(act("execute",1182))=={"offboarded":False})
            require("actual_independent_offboard_audit",json.loads(act("audit",1183))=={"committed":True})
            require("actual_active_session_invalidated",ask("/v1/session/status",headers=active_headers())[0]==401)
            require("actual_offboarded_key_route_denied",ask(kp+"status",headers=active_headers())[0]==403)
            login("customer",403,label="offboard_denied")
            stop(app);stop(keybox);stop(db)
        print(json.dumps({"scope":"native Keycloak/identity DB/edge + actual fresh combined vault/offboard/GA4 PG16 + customer app/key service; synthetic only",
            "checks":CHECKS,"passed":len(CHECKS),"failed":0,
            "canonical_versions":len(EXPECTED_HISTORY),"review_proposals":len(PROPOSALS),"provisioned_reader_roles":19,"provisioned_vault_writer":1,"configured_customer_read_roles":len(base),
            "actual_postgres_image":True,"actual_customer_image":True,"actual_key_service_image":True,"actual_synthetic_encrypted_vault":True,"actual_runtime_offboarding":True,"actual_native_keycloak_product_callback":True,"actual_private_ga4_schema":True,"actual_six_distinct_role_mtls":True,"ga4_network_roles":6,"ga4_review_proposals":3,"actual_google":False,"valid_fixture_oidc_exchange":True,
            "real_customer_login":False,"fixture_customer_login":True,"fixture_tenant_enrollment":True,"business_read_schema_subset":True,"approved_business_data":False,"gm_display_request_schema":False,
            "external_calls":0,"provider_calls":0,"customer_data":False,"production":False},
            sort_keys=True))
    finally:
        for name in (app,keybox,db,client):
            subprocess.run(["docker","rm","-f",name],capture_output=True,timeout=25)
        subprocess.run(["docker","network","disconnect","-f",net,front],capture_output=True,timeout=25)
        subprocess.run(["docker","network","rm",net],capture_output=True,timeout=25)
        for vol in (volume,sock,legacy):
            subprocess.run(["docker","volume","rm",vol],capture_output=True,timeout=25)

if __name__=="__main__":
    try:main()
    except BaseException as exc:
        reason=str(exc) if type(exc) is AssertionError and re.fullmatch(r"[A-Za-z0-9 _-]{1,120}",str(exc)) else "redacted"
        print("CUSTOMER PAIR FAILED stage "+STAGE+" exception "+type(exc).__name__+" reason "+reason+" completed "+",".join(CHECKS),file=sys.stderr)
        raise SystemExit(1)
