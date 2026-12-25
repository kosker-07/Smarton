#!/usr/bin/env python3
"""Actual fresh business-read PG16 and customer entry, isolated CI only.

No real customer, external consent or provider. Canonical 002–020 with actual
separate local migration admin, five pinned read/GA4 proof proposals, four
independent peer onboarding actors, enrolled synthetic viewer, actual business
read routes showing absence when no data/source/approval exists.
"""
import base64
from hashlib import sha256
from datetime import datetime,timezone,timedelta
import http.client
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
from railway_customer_pg_boundary_ci import certs,private,call,CORE,PG,HOST as DB_HOST
from signed_in_customer_flow import TestIdentityProvider,Authority,served,HOST,ORIGIN,IDP,ISSUER,CLIENT,ACR
from internal.runtime.launch import _ROLES
from internal.db.migration_authority import _PLAN
from deploy.smarton.customer_db_business_operator import (CUSTOMER_ROLES,ROLE_NAMES,DORMANT,POSTGRES_UID,ACTORS,MARKER_SCOPE,BUSINESS_UID,DEFERRED,PROFILE_DORMANT,PROPOSALS,EXPECTED_HISTORY)
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID

CHECKS=[]
STAGE="init"

def require(name,value):
    if not value or name in CHECKS:
        raise AssertionError(name)
    CHECKS.append(name)


def main():
    global STAGE
    if os.environ.get("SMARTON_CUSTOMER_BUSINESS_PAIR_DISPOSABLE_ONLY")!="1" or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("disposable CI only")
    db_image,app_image=sys.argv[1:]
    suffix=secrets.token_hex(5);net="customer-pair-"+suffix;db=net+"-db";client=net+"-client";app=net+"-app"
    volume=net+"-data";sock=net+"-socket";legacy=net+"-legacy"
    try:
      with tempfile.TemporaryDirectory(prefix="customer-db-pair-") as td:
        root=Path(td);root.chmod(0o700)
        certs(root)
        passwords={r:secrets.token_hex(32) for r in CUSTOMER_ROLES}
        nonce=secrets.token_hex(32);bootstrap={"version":1,"clusterNonce":nonce,"passwords":passwords}
        migration={"version":1,"clusterNonce":nonce}
        admin_pass=secrets.token_hex(32)
        call("docker","network","create","--internal",net)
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
               "SMARTON_CUSTOMER_PG_PHASE":phase,"SMARTON_CUSTOMER_PG_PROFILE":"business-read-v1","SMARTON_CUSTOMER_DB_HOST":DB_HOST,
               "SMARTON_CUSTOMER_DB_SERVER_CA_B64":b64("server-ca.pem"),
               "SMARTON_CUSTOMER_DB_SERVER_CERT_B64":b64("server.crt"),
               "SMARTON_CUSTOMER_DB_SERVER_KEY_B64":b64("server.key"),
               "SMARTON_CUSTOMER_DB_CLIENT_CA_B64":b64("customer-client-ca.pem"),
               "SMARTON_CUSTOMER_DB_CLIENT_CRL_B64":b64("client-crl.pem")}
            if phase=="bootstrap":e["SMARTON_CUSTOMER_DB_ADMIN_PASSWORD"]=admin_pass
            if phase=="runtime":e["SMARTON_CUSTOMER_PG_RUNTIME_APPROVED"]="1"
            if phase=="enrollment":e["SMARTON_CUSTOMER_PG_ENROLLMENT_APPROVED"]="1"
            if phase=="business":e["SMARTON_CUSTOMER_PG_BUSINESS_MIGRATION_APPROVED"]="1"
            return e
        def start_db(phase,vol=volume,ok=True,without_approval=False):
            values=db_env(phase)
            if without_approval:
                values.pop("SMARTON_CUSTOMER_PG_ENROLLMENT_APPROVED",None);values.pop("SMARTON_CUSTOMER_PG_BUSINESS_MIGRATION_APPROVED",None)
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
        def no_tcp():
            call("docker","exec",client,"pg_isready","-h",DB_HOST,"-p","5432","-t","2",ok=False)
        STAGE="reject previous product volume and profile adoption"
        call("docker","run","--pull=never","--rm","-v",legacy+":/v","--entrypoint","/bin/sh",PG,"-c","printf 4 >/v/.smarton-customer-enrollment-mtls-phase; chmod 400 /v/.smarton-customer-enrollment-mtls-phase")
        start_db("bootstrap",vol=legacy,ok=False)
        require("old_product_volume_marker_untouched",call("docker","run","--pull=never","--rm","-v",legacy+":/v:ro","--entrypoint","/bin/sh",PG,"-c","cat /v/.smarton-customer-enrollment-mtls-phase; test ! -e /v/.smarton-customer-business-mtls-phase").strip()==b"4")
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
        STAGE="explicit enrollment phase cannot be skipped or implicitly approved"
        start_db("runtime",ok=False)
        start_db("enrollment",ok=False,without_approval=True)
        start_db("enrollment");no_tcp();require("enrollment_tcp_denied",True)
        local("smarton_admin","SELECT 1",ok=False);require("enrollment_admin_denied",True)
        local("snapshot_owner","SELECT 1",ok=False);require("enrollment_migration_owner_denied",True)
        secret=secrets.token_urlsafe(32);idp=TestIdentityProvider(secret)
        authority=Authority()
        ca=private(root/"idp-ca.pem",authority.pem);ca.chmod(0o644)
        cert,key=authority.pair("pair-idp",ExtendedKeyUsageOID.SERVER_AUTH,(IDP,))
        certfile=private(root/"idp.pem",cert);keyfile=private(root/"idp.key",key)
        policy={"issuer":ISSUER,"authorization_endpoint":ISSUER+"/authorize","token_endpoint":ISSUER+"/token",
                "jwks_endpoint":ISSUER+"/jwks","client_id":CLIENT,"provider_ref":"smarton-customer",
                "keys":{"k1":idp.key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()},
                "bindings":{"customer":{"tenant":"pair-fixture-tenant","subject":"pair-approved-viewer"},
                            "other-tenant":{"tenant":"pair-fixture-other","subject":"pair-revoked-viewer"}},
                "mfa_acr":[ACR]}
        policybytes=json.dumps(policy,separators=(",",":"),sort_keys=True).encode()
        def approval(who):
            binding=policy["bindings"][who]
            return {"approval_nonce":secrets.token_hex(32),"external_subject":who,
                    "tenant":binding["tenant"],"subject":binding["subject"],"provider_ref":"smarton-customer",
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
            stop(db)
            STAGE="product runtime closes all local operator and enrollment roles"
            start_db("runtime")
            local("smarton_admin","SELECT 1",ok=False);require("runtime_local_admin_denied",True)
            local("snapshot_owner","SELECT 1",ok=False);require("runtime_local_owner_denied",True)
            operator("migrate",migration,ok=False);require("runtime_operator_denied",True)
            operator("business",business,ok=False);require("runtime_business_admin_peer_denied",True)
            hba=call("docker","exec","-u","root",db,"cat","/run/smarton-customer-business-mtls/pg_hba.conf").decode().splitlines()
            hostroles={line.split()[2] for line in hba if line.startswith("hostssl smarton ")}
            require("runtime_hba_exact_nineteen_only",hostroles==set(CUSTOMER_ROLES) and sum(line.startswith("hostssl smarton ") for line in hba)==76 and not any("peer map=" in line for line in hba))
            for mode in ACTORS:
                actor_call(mode,"approved",ok=False);require("runtime_enrollment_peer_denied_"+mode,True)
        finally:
            cleanup_actor_dirs()
        port_map=json.loads(call("docker","inspect",db))[0]["HostConfig"]["PortBindings"] or {}
        require("no_public_db_ports",port_map=={})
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
             "SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64":b64(secrets.token_bytes(32))}
        base=tuple(sorted(set(_ROLES)|{"oidc_challenge_runtime","browser_session_runtime","profile_reader","ga4_customer_reader","ga4_report_reader","customer_budget_reader"}))
        require("exact_fourteen_customer_business_roles",len(base)==14 and set(base)<set(CORE))
        for role in base:
            k=role.upper()
            env["SMARTON_RAILWAY_DB_CLIENT_"+k+"_CERT_B64"]=b64((root/(role+".crt")).read_bytes())
            env["SMARTON_RAILWAY_DB_CLIENT_"+k+"_KEY_B64"]=b64((root/(role+".key")).read_bytes())
            env["SMARTON_DB_"+k]=f"host={DB_HOST} port=5432 dbname=smarton user={role} password={passwords[role]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem"
        appenv=private(root/"app.env","".join(k+"="+v+"\n" for k,v in env.items()).encode())
        gateway=json.loads(call("docker","network","inspect",net))[0]["IPAM"]["Config"][0]["Gateway"]
        def start_app():
            global STAGE
            STAGE="actual customer Docker start"
            call("docker","run","-d","--pull=never","--name",app,"--network",net,
                 "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
                 "--tmpfs","/run/secrets:uid=65534,gid=65534,mode=0700","--tmpfs","/tmp:mode=1777",
                 "--add-host",IDP+":"+gateway,"-v",str(ca)+":/etc/ssl/certs/ca-certificates.crt:ro",
                 "--env-file",str(appenv),app_image)
            info=json.loads(call("docker","inspect",app))[0]
            h=info["HostConfig"]
            require("actual_app_nonroot_no_public_ports_"+str(len(CHECKS)),
                    info["Config"]["User"]=="65534:65534" and h["ReadonlyRootfs"] and h["CapDrop"]==["ALL"] and not h["PortBindings"])
            STAGE="actual customer private health"
            address=info["NetworkSettings"]["Networks"][net]["IPAddress"]
            def request(path,host=HOST,headers=None,method="GET"):
                headers={"Host":host,**({"X-Forwarded-Proto":"https","X-Forwarded-For":"192.0.2.1"} if host==HOST else {}),**(headers or {})}
                c=http.client.HTTPConnection(address,8080,timeout=10)
                try:
                    c.request(method,path,headers=headers)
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
        with served(gateway,idp,str(certfile),str(keyfile)):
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
            # Explicit fixture HTTPS destination, verified CA and hostname.
            context=ssl.create_default_context(cafile=str(ca))
            class FixtureHTTPS(http.client.HTTPSConnection):
                def connect(self):
                    self.sock=context.wrap_socket(socket.create_connection((gateway,443),timeout=8),server_hostname=IDP)
            def fixture(method,target,body=None):
                c=FixtureHTTPS(IDP,443,timeout=8,context=context)
                headers={"Content-Type":"application/x-www-form-urlencoded"} if body else {}
                try:
                    c.request(method,target,body=body,headers=headers)
                    r=c.getresponse();return r.status,r.getheaders(),r.read()
                finally:c.close()
            def login(who,wanted):
                global STAGE
                STAGE="actual customer fixture login "+who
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
                before=len(idp.exchanges)
                status,headers,_=ask("/login",headers=browser_headers("none"))
                require("actual_browser_generation_bootstrap_"+who,status==303 and next((v for k,v in headers if k.lower()=="location"),"")=="/login")
                remember(headers)
                status,headers,_=ask("/login",headers=browser_headers())
                location=next((v for k,v in headers if k.lower()=="location"),"")
                require("actual_oidc_challenge_"+who,status==303 and location.startswith(ISSUER+"/authorize?"))
                remember(headers)
                u=urlsplit(location);status,_,html=fixture("GET",u.path+"?"+u.query)
                ticket=re.search(rb'name="ticket" value="([A-Za-z0-9_-]+)"',html)
                require("isolated_idp_exact_pkce_authorize_"+who,status==200 and ticket is not None)
                status,h,_=fixture("POST","/approve",urlencode({"ticket":ticket.group(1).decode(),"who":who}))
                loc=next((v for k,v in h if k.lower()=="location"),"")
                require("fixture_approval_redirect_"+who,status==303 and loc.startswith(ORIGIN+"/oidc/callback?"))
                u=urlsplit(loc);target=u.path+"?"+u.query
                status,h,_=ask(target,headers=browser_headers("cross-site"))
                require("signed_callback_verdict_"+who,status==wanted)
                require("valid_pkce_exchange_no_cookie_to_idp_"+who,len(idp.exchanges)==before+1 and idp.exchanges[-1] is True and idp.visits[-1]==(True,False))
                status,_,body=ask("/v1/session/status",headers=browser_headers())
                value=json.loads(body)
                if wanted==303:
                    require("approved_fixture_session_authenticated",status==200 and value.get("authenticated") is True and isinstance(value.get("viewTag"),str))
                    require("approved_callback_redirect",next((v for k,v in h if k.lower()=="location"),"")=="/customer/")
                else:
                    require("revoked_fixture_session_unauthenticated",status==401 and value=={"authenticated":False})
                require("one_shot_callback_replay_"+who,ask(target,headers=browser_headers("cross-site"))[0] in (403,409) and len(idp.exchanges)==before+1)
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
            stop(app);stop(db)
            STAGE="actual product database and application restart; enrollment cannot reopen"
            start_db("business",ok=False)
            start_db("enrollment",ok=False)
            start_db("runtime");ask=start_app()
            require("customer_entry_ready_after_volume_restart",ask("/health","healthcheck.railway.app")[0]==200 and ask("/login/status")[0]==200)
            status,_,body=ask("/v1/session/status",headers=approved_headers())
            require("approved_fixture_session_persists_after_restart",status==200 and json.loads(body).get("authenticated") is True)
            persisted_tag=json.loads(body)["viewTag"]
            require("business_reader_after_same_volume_restart",ask("/v1/profiles/product/latest",headers={**approved_headers(),"X-Smarton-Session-View":persisted_tag})[0]==404)
            require("revoked_session_remains_closed_after_restart",ask("/v1/session/status",headers=revoked_headers())[0]==401)
            tag=json.loads(body)["viewTag"]
            status,_,body=ask("/v1/session/logout",headers={**approved_headers(),"Origin":ORIGIN,
                 "X-Smarton-CSRF":"1","X-Smarton-Session-View":tag},method="POST")
            require("actual_fixture_logout",status==200 and json.loads(body)=={"authenticated":False})
            require("fixture_session_closed_after_logout",ask("/v1/session/status",headers=approved_headers())[0]==401)
            stop(app);stop(db)
        print(json.dumps({"scope":"actual fresh business-read PG16 + actual customer app; enrolled fixture; no approved business source data",
            "checks":CHECKS,"passed":len(CHECKS),"failed":0,
            "canonical_versions":len(EXPECTED_HISTORY),"review_proposals":len(PROPOSALS),"provisioned_runtime_roles":19,"configured_customer_read_roles":len(base),
            "actual_postgres_image":True,"actual_customer_image":True,"valid_fixture_oidc_exchange":True,
            "real_customer_login":False,"fixture_customer_login":True,"fixture_tenant_enrollment":True,"business_read_schema_subset":True,"approved_business_data":False,"gm_display_request_schema":False,
            "external_calls":0,"provider_calls":0,"customer_data":False,"production":False},
            sort_keys=True))
    finally:
        for name in (app,db,client):
            subprocess.run(["docker","rm","-f",name],capture_output=True,timeout=25)
        subprocess.run(["docker","network","rm",net],capture_output=True,timeout=25)
        for vol in (volume,sock,legacy):
            subprocess.run(["docker","volume","rm",vol],capture_output=True,timeout=25)

if __name__=="__main__":
    try:main()
    except BaseException as exc:
        reason=str(exc) if type(exc) is AssertionError and re.fullmatch(r"[A-Za-z0-9 _-]{1,120}",str(exc)) else "redacted"
        print("CUSTOMER PAIR FAILED stage "+STAGE+" exception "+type(exc).__name__+" reason "+reason+" completed "+",".join(CHECKS),file=sys.stderr)
        raise SystemExit(1)
