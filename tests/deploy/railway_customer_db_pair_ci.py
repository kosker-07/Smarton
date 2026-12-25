#!/usr/bin/env python3
"""Real customer entry + actual new customer PG16 image, isolated CI only.

The canonical 002–018 migration runs unmodified through local Unix peer,
not remote admin or a generic fixture DB. Optional review proposals and
actual tenant onboarding remain closed. The valid fixture IdP identity is
not enrolled: a correct PKCE exchange must NOT authorize that customer.
"""
import base64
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
from deploy.smarton.customer_db_local_operator import CUSTOMER_ROLES,ROLE_NAMES,DORMANT,POSTGRES_UID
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
    if os.environ.get("SMARTON_CUSTOMER_PAIR_DISPOSABLE_ONLY")!="1" or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("disposable CI only")
    db_image,app_image=sys.argv[1:]
    suffix=secrets.token_hex(5);net="customer-pair-"+suffix;db=net+"-db";client=net+"-client";app=net+"-app"
    volume=net+"-data";sock=net+"-socket"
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
        for vol in (volume,sock):call("docker","volume","create",vol)
        call("docker","run","--pull=never","-d","--name",client,"--network",net,"--entrypoint","sleep",PG,"infinity")
        uid=call("docker","run","--rm","--network","none","--entrypoint","id",PG,"-u","postgres").strip().decode()
        require("exact_pg_image_peer_uid",uid==str(POSTGRES_UID))
        def stop(name):
            call("docker","stop","-t","20",name)
            call("docker","rm",name)
        def db_env(phase):
            b64=lambda f:base64.b64encode((root/f).read_bytes()).decode()
            e={"SMARTON_CUSTOMER_PG_ENABLE":"1","SMARTON_CUSTOMER_PG_FRESH_CLUSTER":"1",
               "SMARTON_CUSTOMER_PG_PHASE":phase,"SMARTON_CUSTOMER_DB_HOST":DB_HOST,
               "SMARTON_CUSTOMER_DB_SERVER_CA_B64":b64("server-ca.pem"),
               "SMARTON_CUSTOMER_DB_SERVER_CERT_B64":b64("server.crt"),
               "SMARTON_CUSTOMER_DB_SERVER_KEY_B64":b64("server.key"),
               "SMARTON_CUSTOMER_DB_CLIENT_CA_B64":b64("customer-client-ca.pem"),
               "SMARTON_CUSTOMER_DB_CLIENT_CRL_B64":b64("client-crl.pem")}
            if phase=="bootstrap":e["SMARTON_CUSTOMER_DB_ADMIN_PASSWORD"]=admin_pass
            if phase=="runtime":e["SMARTON_CUSTOMER_PG_RUNTIME_APPROVED"]="1"
            return e
        def start_db(phase):
            file=private(root/"db.env","".join(k+"="+v+"\n" for k,v in db_env(phase).items()).encode())
            try:
                call("docker","run","--pull=never","-d","--name",db,"--network",net,"--network-alias",DB_HOST,
                     "-v",volume+":/var/lib/postgresql/data","-v",sock+":/var/run/postgresql",
                     "--env-file",str(file),db_image)
            finally:file.unlink(missing_ok=True)
            for _ in range(100):
                state=call("docker","inspect","-f","{{.State.Status}}",db).strip()
                if state==b"exited":raise AssertionError("product database phase exit")
                ready=subprocess.run(["docker","exec",db,"/bin/sh","-c","test \"$(cat /proc/1/comm)\" = postgres && pg_isready -h /var/run/postgresql -U smarton_admin -d smarton >/dev/null"],capture_output=True,timeout=10)
                if ready.returncode==0:return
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
                        "--user",user or f"{POSTGRES_UID}:{POSTGRES_UID}",
                        "-e","SMARTON_CUSTOMER_DB_OPERATOR_APPROVED=1",
                        "-v",sock+":/var/run/postgresql","-v",str(ROOT)+":/review:ro",
                        "--entrypoint","/usr/bin/python3",app_image,"-I",
                        "/review/deploy/smarton/customer_db_local_operator.py",phase,
                        ok=ok,data=json.dumps(value,separators=(",",":")).encode())
        def no_tcp():
            call("docker","exec",client,"pg_isready","-h",DB_HOST,"-p","5432","-t","2",ok=False)
        STAGE="real bootstrap peer, exact fresh role provisioning"
        start_db("bootstrap");no_tcp();require("bootstrap_tcp_denied",True)
        require("bootstrap_local_identity",local("smarton_admin","SELECT current_user,inet_client_addr() IS NULL")=="smarton_admin|t")
        operator("bootstrap",bootstrap,ok=False,user="0:0");require("operator_root_denied",True)
        invalid={"version":1,"clusterNonce":nonce,"passwords":dict(passwords)}
        a,b=sorted(CUSTOMER_ROLES)[:2];invalid["passwords"][a]=invalid["passwords"][b]
        operator("bootstrap",invalid,ok=False);require("duplicate_role_secret_denied",True)
        result=json.loads(operator("bootstrap",bootstrap))
        require("exact_bootstrap_result",result=={"scope":"customer-local-bootstrap","roleCount":len(ROLE_NAMES),
                "runtimeRoleCount":19,"dormantWithNoPasswordOrConnect":len(DORMANT),"ownerClusterReuse":False})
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
        stop(db)
        STAGE="product runtime listening, admin and migration closed"
        start_db("runtime")
        local("smarton_admin","SELECT 1",ok=False);require("runtime_local_admin_denied",True)
        local("snapshot_owner","SELECT 1",ok=False);require("runtime_local_owner_denied",True)
        operator("migrate",migration,ok=False);require("runtime_operator_denied",True)
        port_map=json.loads(call("docker","inspect",db))[0]["HostConfig"]["PortBindings"] or {}
        require("no_public_db_ports",port_map=={})
        STAGE="actual branded customer app against actual customer DB image"
        secret=secrets.token_urlsafe(32);idp=TestIdentityProvider(secret)
        authority=Authority()
        ca=private(root/"idp-ca.pem",authority.pem);ca.chmod(0o644)
        cert,key=authority.pair("pair-idp",ExtendedKeyUsageOID.SERVER_AUTH,(IDP,))
        certfile=private(root/"idp.pem",cert);keyfile=private(root/"idp.key",key)
        policy={"issuer":ISSUER,"authorization_endpoint":ISSUER+"/authorize","token_endpoint":ISSUER+"/token",
                "jwks_endpoint":ISSUER+"/jwks","client_id":CLIENT,"provider_ref":"smarton-customer",
                "keys":{"k1":idp.key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()},
                "bindings":{"customer":{"tenant":"pair-fictitious-tenant","subject":"pair-not-enrolled"}},
                "mfa_acr":[ACR]}
        b64=lambda b:base64.b64encode(b).decode()
        env={"SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE":"1","SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE":"1",
             "SMARTON_ORIGIN":ORIGIN,"SMARTON_DATABASE":"smarton","SMARTON_OIDC_ENABLE":"1",
             "SMARTON_PROVIDER_MODE":"local_chatgpt","SMARTON_DELIVERY_AUTHORIZED":"0","SMARTON_GA4_ENABLE":"0",
             "SMARTON_PROFILE_ENABLE":"0","SMARTON_RAILWAY_DB_CA_B64":b64((root/"server-ca.pem").read_bytes()),
             "SMARTON_CUSTOMER_OIDC_POLICY_B64":b64(json.dumps(policy).encode()),
             "SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64":b64(secret.encode()),
             "SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64":b64(secrets.token_bytes(32)),
             "SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64":b64(secrets.token_bytes(32))}
        base=tuple(sorted(set(_ROLES)|{"oidc_challenge_runtime","browser_session_runtime"}))
        require("exact_ten_base_roles",len(base)==10 and set(base)<set(CORE))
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
            def request(path,host=HOST,headers=None):
                headers={"Host":host,**({"X-Forwarded-Proto":"https","X-Forwarded-For":"192.0.2.1"} if host==HOST else {}),**(headers or {})}
                c=http.client.HTTPConnection(address,8080,timeout=10)
                try:
                    c.request("GET",path,headers=headers)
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
            STAGE="actual customer local browser generation"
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
                # Browsers omit Cookie entirely for an empty jar; the strict
                # server correctly refuses the malformed empty header.
                return {"Sec-Fetch-Site":site,**({"Cookie":values} if values else {})}
            status,headers,_=ask("/login",headers=browser_headers("none"))
            print("PAIR browser bootstrap status",status,flush=True)
            require("actual_browser_generation_bootstrap",status==303 and next((v for k,v in headers if k.lower()=="location"),"")=="/login")
            remember(headers)
            status,headers,_=ask("/login",headers=browser_headers())
            location=next((v for k,v in headers if k.lower()=="location"),"")
            require("actual_oidc_challenge",status==303 and location.startswith(ISSUER+"/authorize?"))
            remember(headers)
            # Explicit fixture HTTPS destination: connect only to private
            # bridge gateway with normal CA+hostname validation.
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
            STAGE="actual fixture IdP PKCE authorization"
            u=urlsplit(location);status,_,html=fixture("GET",u.path+"?"+u.query)
            ticket=re.search(rb'name="ticket" value="([A-Za-z0-9_-]+)"',html)
            require("isolated_idp_exact_pkce_authorize",status==200 and ticket is not None)
            status,h,_=fixture("POST","/approve",urlencode({"ticket":ticket.group(1).decode(),"who":"customer"}))
            loc=next((v for k,v in h if k.lower()=="location"),"");require("fixture_approval_redirect",status==303 and loc.startswith(ORIGIN+"/oidc/callback?"))
            u=urlsplit(loc);target=u.path+"?"+u.query
            STAGE="actual app valid but unenrolled identity callback"
            status,_,_=ask(target,headers=browser_headers("cross-site"))
            print("PAIR unenrolled fixture callback status",status,"exchanges",len(idp.exchanges),flush=True)
            require("valid_fixture_identity_not_enrolled_denied",status==403)
            require("actual_valid_pkce_exchange_no_customer_cookie",idp.visits==[(True,False)] and idp.exchanges==[True])
            status,_,body=ask("/v1/session/status",headers=browser_headers())
            require("no_authenticated_session_created",status==401 and json.loads(body)=={"authenticated":False})
            require("protected_data_closed",ask("/v1/customer/connections/status",headers=browser_headers())[0]==401)
            require("one_shot_callback_replay_denied",ask(target,headers=browser_headers("cross-site"))[0] in (403,409) and idp.exchanges==[True])
            require("owner_provider_route_closed",ask("/v1/admin/provider-key/status")[0]==404)
            stop(app);stop(db)
            STAGE="actual product database and application restart"
            start_db("runtime");ask=start_app()
            require("customer_entry_ready_after_volume_restart",ask("/health","healthcheck.railway.app")[0]==200 and ask("/login/status")[0]==200)
            require("session_remains_closed_after_restart",ask("/v1/session/status",headers=browser_headers())[0]==401)
            stop(app);stop(db)
        print(json.dumps({"scope":"actual isolated new PG16 product + actual customer app entry; base canonical only",
            "checks":CHECKS,"passed":len(CHECKS),"failed":0,
            "canonical_versions":len(_PLAN),"provisioned_runtime_roles":19,"configured_base_roles":len(base),
            "actual_postgres_image":True,"actual_customer_image":True,"valid_fixture_oidc_exchange":True,
            "real_customer_login":False,"tenant_enrollment":False,"optional_business_schema":False,
            "external_calls":0,"provider_calls":0,"customer_data":False,"production":False},
            sort_keys=True))
    finally:
        for name in (app,db,client):
            subprocess.run(["docker","rm","-f",name],capture_output=True,timeout=25)
        subprocess.run(["docker","network","rm",net],capture_output=True,timeout=25)
        for vol in (volume,sock):
            subprocess.run(["docker","volume","rm",vol],capture_output=True,timeout=25)

if __name__=="__main__":
    try:main()
    except BaseException as exc:
        reason=str(exc) if type(exc) is AssertionError and re.fullmatch(r"[A-Za-z0-9 _-]{1,120}",str(exc)) else "redacted"
        print("CUSTOMER PAIR FAILED stage "+STAGE+" exception "+type(exc).__name__+" reason "+reason+" completed "+",".join(CHECKS),file=sys.stderr)
        raise SystemExit(1)
