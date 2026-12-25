#!/usr/bin/env python3
"""Actual fresh GA4-enabled PG16 review product, isolated CI only.

Install the existing pinned GA4 consent, metadata and execution SQL in a new
separate product profile. Authenticate actual distinct DB mTLS peers and
deny all collection without a consent/grant. No real customer, Google,
external consent, provider call or credential.
"""
import base64
from hashlib import sha256
from datetime import datetime,timezone,timedelta
import http.client
import ipaddress
from contextlib import ExitStack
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
from urllib.parse import urlsplit,urlencode

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/"tests/deploy"))
sys.path.insert(0,str(ROOT/"tests/postgres"))
import railway_customer_pg_boundary_ci as boundary
from railway_customer_pg_boundary_ci import certs,private,call,CORE,PG,HOST as DB_HOST
from deploy.smarton.customer_db_ga4_core_operator import ROLES as GA4_ROLES
from signed_in_customer_flow import TestIdentityProvider,Authority,served,HOST,ORIGIN,IDP,ISSUER,CLIENT,ACR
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
    if os.environ.get("SMARTON_CUSTOMER_GA4_PAIR_DISPOSABLE_ONLY")!="1" or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("disposable CI only")
    db_image,app_image=sys.argv[1:]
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
        call("docker","network","create","--internal","--subnet","172.30.191.0/24","--gateway","172.30.191.1",net)
        require("internal_network",json.loads(call("docker","network","inspect",net))[0]["Internal"] is True)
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
               "SMARTON_CUSTOMER_PG_PHASE":phase,"SMARTON_CUSTOMER_PG_PROFILE":"business-key-ga4-v3","SMARTON_CUSTOMER_DB_HOST":DB_HOST,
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
        require("old_product_volume_marker_untouched",call("docker","run","--pull=never","--rm","-v",legacy+":/v:ro","--entrypoint","/bin/sh",PG,"-c","cat /v/.smarton-customer-enrollment-mtls-phase; test ! -e /v/.smarton-customer-ga4-mtls-phase").strip()==b"4")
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
        stop(db)
        STAGE="explicit enrollment before real private network runtime"
        start_db("runtime",ok=False)
        start_db("enrollment",ok=False,without_approval=True)
        start_db("enrollment");no_tcp();require("ga4_enrollment_no_network",True)
        ga4_operator(request,ok=False);require("ga4_schema_operator_closed_in_enrollment",True)
        stop(db)
        start_db("runtime")
        ga4_operator(request,ok=False);require("ga4_schema_operator_closed_in_runtime",True)
        local("smarton_admin","SELECT 1",ok=False);require("ga4_runtime_local_admin_denied",True)
        local("snapshot_owner","SELECT 1",ok=False);require("ga4_runtime_local_owner_denied",True)
        hba=call("docker","exec","--user","root",db,"cat","/run/smarton-customer-business-mtls/pg_hba.conf").decode().splitlines()
        roles={line.split()[2] for line in hba if line.startswith("hostssl smarton ")}
        require("runtime_exact_26_mtls_roles",roles==set(CUSTOMER_ROLES)|{"vault_writer"}|GA4_ROLES
            and sum(line.startswith("hostssl smarton ") for line in hba)==104 and not any("peer map=" in line for line in hba))
        require("ga4_nopublic_db_ports",(json.loads(call("docker","inspect",db))[0]["HostConfig"]["PortBindings"] or {})=={})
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
        stop(db)
        print(json.dumps({"scope":"actual fresh GA4 product DB, synthetic TLS only","checks":CHECKS,"passed":len(CHECKS),"failed":0,
          "canonical_versions":len(EXPECTED_HISTORY),"ga4_review_proposals":3,"ga4_network_roles":6,
          "actual_postgres_image":True,"actual_private_ga4_schema":True,"actual_six_distinct_role_mtls":True,
          "actual_google":False,"external_calls":0,"customer_data":False,"production":False},sort_keys=True))
    finally:
        for name in (app,keybox,db,client):
            subprocess.run(["docker","rm","-f",name],capture_output=True,timeout=25)
        subprocess.run(["docker","network","rm",net],capture_output=True,timeout=25)
        for vol in (volume,sock,legacy):
            subprocess.run(["docker","volume","rm",vol],capture_output=True,timeout=25)

if __name__=="__main__":
    try:main()
    except BaseException as exc:
        reason=str(exc) if type(exc) is AssertionError and re.fullmatch(r"[A-Za-z0-9 _-]{1,120}",str(exc)) else "redacted"
        print("GA4 PRODUCT FAILED stage "+STAGE+" exception "+type(exc).__name__+" reason "+reason+" completed "+",".join(CHECKS),file=sys.stderr)
        raise SystemExit(1)
