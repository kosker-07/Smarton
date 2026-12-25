"""Actual 19-reader customer image on disposable prospective strategy schema.
No production startup, provider call, real customer or accepted fake draft.
Fresh scratch PG16 only; no reuse of prior product volume.
"""
import os, json, secrets, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
import psycopg
from psycopg import sql
from deploy.smarton.roles import CANONICAL
from deploy.smarton.customer_strategy_schema_plan import (
    A13_DEFERRED, PRE_CANONICAL_CUSTOMER_ROLES, STRATEGY_ROLES,
    ZERO_PARAMETER_LOGGING, source_inventory)
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile, _combined
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13
from internal.db.a13_source_migration import migrate_a13_source, verify_a13_source
from internal.runtime.customer_strategy_request import CustomerStrategyRequest
from internal.runtime.customer_strategy_dispatch import CustomerStrategyStart, CustomerStrategyDispatch
from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository
from internal.runtime.gm_readiness_repository import GMReadinessRepository
from internal.runtime.gm_final_status_repository import GMFinalStatusRepository
from internal.runtime.a13_customer_repository import CustomerA13ProjectionReader
from internal.auth.session import PostgresSessionAuthority, VerifiedIdentity, _digest

DB="smarton"
ADMIN="smarton_ci"
ADDR={"host":"127.0.0.1","port":55443,"sslmode":"disable"}
def install():
    if os.environ.get("SMARTON_ALL19_READER_DISPOSABLE_ONLY")!="yes":
        raise RuntimeError("disposable fixture only")
    sources=source_inventory()
    checks=[]
    def check(name,actual,expected=True):
        if actual!=expected:raise AssertionError((name,actual,expected))
        checks.append(name)
    passwords={r:secrets.token_hex(32) for r in (CUSTOMER_ROLES|A13_DEFERRED|{"profile_writer","profile_approver"})}
    def connect(role,dbname=DB,autocommit=False):
        return psycopg.connect(**ADDR,user=role,dbname=dbname,autocommit=autocommit)
    def admin():return connect(ADMIN)
    def factory(role):return lambda:connect(role)
    initial=frozenset(CANONICAL)-{"owner_password_runtime"}|PRE_CANONICAL_CUSTOMER_ROLES|{"snapshot_owner"}
    with connect(ADMIN,"postgres",True) as c:
        check("fixture_exact_actual_pg16",c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        check("fixture_cluster_has_only_initial_databases",c.execute("SELECT datname FROM pg_database ORDER BY datname").fetchall(),[("postgres",),("template0",),("template1",)])
        check("fixture_cluster_has_only_test_admin",c.execute("SELECT rolname FROM pg_roles WHERE left(rolname::text,3)<>'pg_' ORDER BY rolname").fetchall(),[(ADMIN,)])
        check("fixture_database_absent",c.execute("SELECT count(*) FROM pg_database WHERE datname=%s",(DB,)).fetchone(),(0,))
        check("fixture_roles_absent",c.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)",(sorted(initial|A13_DEFERRED|STRATEGY_ROLES),)).fetchone(),(0,))
        for r in sorted(initial):
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD {}").format(
                sql.Identifier(r),sql.Literal(passwords.get(r))))
        c.execute(sql.SQL("CREATE DATABASE {} OWNER snapshot_owner").format(sql.Identifier(DB)))
        c.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(DB)))
        for r in sorted(PRE_CANONICAL_CUSTOMER_ROLES|{"snapshot_owner"}):
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(DB),sql.Identifier(r)))
    with connect("snapshot_owner") as c:check("canonical_018",migrate(c,expected_database=DB)["applied"][-1],"018_tenant_onboarding")
    with admin() as c:check("canonical_019",migrate_profile(c,expected_database=DB,expected_admin=ADMIN,passwords={r:passwords[r] for r in ("profile_reader","profile_writer","profile_approver")})["current"],"019_profile")
    with admin() as c:
        for r in ("profile_writer","profile_approver"):
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(r)))
            c.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(sql.Identifier(DB),sql.Identifier(r)))
    with admin() as c:check("canonical_020",migrate_ga4_customer(c,expected_database=DB,expected_admin=ADMIN,password=passwords["ga4_customer_reader"])["current"],"020_ga4_customer")
    with admin() as c:
        check("a13_precreation_absent",c.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)",(sorted(A13_DEFERRED),)).fetchone(),(0,))
        check("020_still_exact_before_any_overlay",c.execute("SELECT catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version DESC LIMIT 1").fetchone(),(_combined(c),))
    with admin() as c:check("canonical_023",migrate_a13(c,expected_database=DB,expected_admin=ADMIN,passwords={r:passwords[r] for r in A13_DEFERRED})["current"],"023_a13_preapproved_claim")
    with admin() as c:check("canonical_024",migrate_a13_source(c,expected_database=DB,expected_admin=ADMIN)["current"],"024_a13_ga4_source_lineage")
    with connect("snapshot_owner") as c:check("exact_024_before_retirement",verify_a13_source(c,expected_database=DB)["current"],"024_a13_ga4_source_lineage")
    with admin() as c:
        ledger=c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
        for r in sorted(A13_DEFERRED-CUSTOMER_ROLES):
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(r)))
            c.execute(sql.SQL("REVOKE CONNECT ON DATABASE {} FROM {}").format(sql.Identifier(DB),sql.Identifier(r)))
        for r in sorted(STRATEGY_ROLES):
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL").format(sql.Identifier(r)))
        for r in sorted(ZERO_PARAMETER_LOGGING):
            for key in ("log_parameter_max_length","log_parameter_max_length_on_error"):
                c.execute(sql.SQL("ALTER ROLE {} SET {}=0").format(sql.Identifier(r),sql.Identifier(key)))
    for filename,pin,role,source in sources:
        print("SCHEMA_STAGE "+filename,flush=True)
        with (admin() if role=="smarton_admin" else connect("snapshot_owner")) as c:
            try:c.execute(source,prepare=False);c.commit()
            except Exception as exc:
                print("SCHEMA_STAGE_FAILURE",filename,exc.diag.message_primary,repr(exc.diag.message_detail)[:200],flush=True)
                raise
        checks.append("installed_pinned_"+filename)
    with admin() as c:
        check("24_ledger_unchanged_by_proposals",c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall(),ledger)
        dormant=sorted((STRATEGY_ROLES|A13_DEFERRED|{"profile_writer","profile_approver"})-CUSTOMER_ROLES)
        check("all_new_strategy_actors_dormant",c.execute("""SELECT rolname,rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                     rolpassword IS NULL,NOT has_database_privilege(rolname,current_database(),'CONNECT'),
                     NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                     FROM pg_authid r WHERE rolname=ANY(%s) ORDER BY rolname""",(dormant,)).fetchall(),[(r,True,True,True,True) for r in dormant])
        check("reader_inventory_exact",c.execute("SELECT rolname FROM pg_authid WHERE rolname=ANY(%s) AND has_database_privilege(rolname,current_database(),'CONNECT') ORDER BY rolname",(sorted(CUSTOMER_ROLES),)).fetchall(),[(r,) for r in sorted(CUSTOMER_ROLES)])
        check("no_provider_dispatches",c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch").fetchone(),(0,))
        check("managed_transport_deny_trigger_present",c.execute("SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgenabled='O' AND tgname LIKE '%manifest_transport%'").fetchone()[0]>0)
    return passwords,connect,admin,len(checks)
import base64,http.client,re,socket,ssl,subprocess,tempfile,time
from http.cookies import SimpleCookie
from urllib.parse import urlsplit,urlencode
from hashlib import sha256
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.x509.oid import ExtendedKeyUsageOID
sys.path.insert(0,str(ROOT/"tests/deploy"))
sys.path.insert(0,str(ROOT/"tests/postgres"))
from railway_customer_pg_boundary_ci import certs,private,call,PG,HOST as DB_HOST
import signed_in_customer_flow as identity
from signed_in_customer_flow import Authority,TestIdentityProvider,served,HOST,ORIGIN,ACR,CLIENT
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES

# Explicit fixture-only private TLS mapping for the exact branded issuer.
IDP="identity.smarton.4you-tech.com"; ISSUER="https://"+IDP
identity.IDP=IDP;identity.ISSUER=ISSUER
CHECKS=[]
def check(name,value):
    if not value or name in CHECKS:raise AssertionError(name)
    CHECKS.append(name)

def seed(connect,admin):
    tenant,subject,owner="strategy-fixture","synthetic-customer","synthetic-owner"
    # Synthetic fixture membership only, same exact role/limit functions used
    # by the isolated prospective strategy schema, never real deployment data.
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.tenant VALUES(%s)",(tenant,))
        for actor,kind in ((subject,"viewer"),(owner,"customer_strategy_owner")):
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(tenant,actor,kind))
        c.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,%s,true,clock_timestamp()+interval '6 hours')",(tenant,subject))
    with connect("snapshot_owner") as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES('POLICY',%s,%s)",(tenant,owner))
    with admin() as c:
        c.execute("GRANT CONNECT ON DATABASE smarton TO customer_strategy_limit_admin")
    try:
        with connect("customer_strategy_limit_admin") as c:
            check("fixture_independent_customer_limit",c.execute("SELECT snapshot_v1.set_customer_strategy_limit(1,3,clock_timestamp()+interval '1 day')").fetchone()==(1,))
    finally:
        with admin() as c:c.execute("REVOKE CONNECT ON DATABASE smarton FROM customer_strategy_limit_admin")
    return tenant,subject

def local_admin(db,sql_text,dbname="smarton"):
    return call("docker","exec","-u","postgres",db,"psql","-XAtw","-v","ON_ERROR_STOP=1",
                "-U",ADMIN,"-d",dbname,"-c",sql_text).decode().strip()

def main():
    if os.environ.get("SMARTON_ALL19_READER_DISPOSABLE_ONLY")!="yes" or os.environ.get("GITHUB_ACTIONS")!="true":
        raise RuntimeError("disposable review only")
    app_image=sys.argv[1]
    suffix=secrets.token_hex(5);net="all19-reader-"+suffix;db=net+"-db";app=net+"-app"
    try:
      with tempfile.TemporaryDirectory(prefix="all19-reader-") as td:
        root=Path(td);root.chmod(0o700);certs(root)
        # Bootstrap scratch DB on loopback only. Restore exact private network
        # HBA and remove bridge attachment before actual reader startup.
        call("docker","run","--pull=never","-d","--name",db,"--network","bridge",
             "--publish","127.0.0.1:55443:5432","-e","POSTGRES_USER="+ADMIN,
             "-e","POSTGRES_DB=postgres","-e","POSTGRES_HOST_AUTH_METHOD=trust",PG)
        for _ in range(120):
            try:
                with psycopg.connect(**ADDR,user=ADMIN,dbname="postgres",connect_timeout=1):pass
                break
            except psycopg.Error:time.sleep(.3)
        else:raise AssertionError("scratch PG setup timeout")
        passwords,connect,admin,setup_count=install()
        tenant,subject=seed(connect,admin)
        with admin() as c:
            check("actual_prospective_catalog_exact_19_connect_roles",c.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s) AND has_database_privilege(rolname,current_database(),'CONNECT')",(sorted(CUSTOMER_ROLES),)).fetchone()==(19,))
        call("docker","network","create","--internal","--subnet","172.30.194.0/24","--gateway","172.30.194.1",net)
        call("docker","network","connect","--alias",DB_HOST,net,db)
        # Private server/client certificate authority pinned by unchanged app.
        for name in ("server.crt","server.key","customer-client-ca.pem"):
            call("docker","cp",str(root/name),db+":/tmp/"+name)
        call("docker","exec",db,"/bin/sh","-ec","chown postgres:postgres /tmp/server.crt /tmp/server.key /tmp/customer-client-ca.pem; chmod 600 /tmp/server.key; chmod 644 /tmp/server.crt /tmp/customer-client-ca.pem")
        for param,value in (("ssl","on"),("ssl_cert_file","/tmp/server.crt"),("ssl_key_file","/tmp/server.key"),("ssl_ca_file","/tmp/customer-client-ca.pem")):
            local_admin(db,"ALTER SYSTEM SET "+param+"='"+value+"'","postgres")
        hba="local all all trust\n"+"".join("hostssl smarton "+r+" 172.30.194.0/24 scram-sha-256 clientcert=verify-full clientname=CN\n" for r in sorted(CUSTOMER_ROLES))+"host all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n"
        call("docker","exec","-i","-u","postgres",db,"/bin/sh","-ec",'f=$(psql -U "$POSTGRES_USER" -d postgres -Atc "SHOW hba_file"); cat > "$f"',data=hba.encode())
        local_admin(db,"SELECT pg_reload_conf()","postgres")
        for _ in range(60):
            if local_admin(db,"SHOW ssl","postgres")=="on":break
            time.sleep(.25)
        else:raise AssertionError("private scratch TLS not active")
        # Local admin remains disposable in-container only; no network admin.
        try:
            with psycopg.connect(**ADDR,user=ADMIN,dbname=DB,connect_timeout=3):pass
        except psycopg.Error:check("scratch_host_admin_tcp_closed",True)
        else:raise AssertionError("scratch host admin network remained open")
        call("docker","network","disconnect","-f","bridge",db)
        check("scratch_db_only_private_internal_network",set(json.loads(call("docker","inspect",db))[0]["NetworkSettings"]["Networks"])=={net})
        # Synthetic pinned issuer TLS, no external DNS resolution.
        secret=secrets.token_urlsafe(32);idp=TestIdentityProvider(secret);authority=Authority()
        ca=private(root/"issuer-ca.pem",authority.pem);ca.chmod(0o644)
        cert,key=authority.pair(IDP,ExtendedKeyUsageOID.SERVER_AUTH,(IDP,))
        certfile=private(root/"issuer.pem",cert);keyfile=private(root/"issuer.key",key)
        policy={"issuer":ISSUER,"authorization_endpoint":ISSUER+"/authorize","token_endpoint":ISSUER+"/token",
                "jwks_endpoint":ISSUER+"/jwks","client_id":CLIENT,"provider_ref":"smarton-customer",
                "keys":{"k1":idp.key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()},
                "bindings":{"customer":{"tenant":tenant,"subject":subject},"other-tenant":{"tenant":"unbound-fixture","subject":subject}},
                "mfa_acr":[ACR]}
        b64=lambda b:base64.b64encode(b).decode()
        env={"SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE":"1","SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE":"1",
             "SMARTON_ORIGIN":ORIGIN,"SMARTON_DATABASE":"smarton","SMARTON_OIDC_ENABLE":"1","SMARTON_PROVIDER_MODE":"local_chatgpt",
             "SMARTON_DELIVERY_AUTHORIZED":"0","SMARTON_GA4_ENABLE":"0","SMARTON_PROFILE_ENABLE":"1",
             "SMARTON_GA4_CUSTOMER_ENABLE":"1","SMARTON_GA4_CUSTOMER_READ_AUTHORIZED":"1",
             "SMARTON_GA4_EXTENDED_ENABLE":"1","SMARTON_GA4_EXTENDED_READ_AUTHORIZED":"1",
             "SMARTON_CUSTOMER_BUDGET_READ_ENABLE":"1","SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED":"1",
             "SMARTON_A13_CUSTOMER_ENABLE":"1","SMARTON_A13_CUSTOMER_READ_AUTHORIZED":"1",
             "SMARTON_GM_READINESS_ENABLE":"1","SMARTON_GM_READINESS_READ_AUTHORIZED":"1",
             "SMARTON_GM_FINAL_STATUS_ENABLE":"1","SMARTON_GM_FINAL_STATUS_READ_AUTHORIZED":"1",
             "SMARTON_GM_CUSTOMER_DRAFT_ENABLE":"1","SMARTON_GM_CUSTOMER_DRAFT_READ_AUTHORIZED":"1","SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1":"1",
             "SMARTON_CUSTOMER_STRATEGY_REQUEST_ENABLE":"1","SMARTON_CUSTOMER_STRATEGY_REQUEST_AUTHORIZED":"1",
             "SMARTON_RAILWAY_DB_CA_B64":b64((root/"server-ca.pem").read_bytes()),
             "SMARTON_CUSTOMER_OIDC_POLICY_B64":b64(json.dumps(policy,separators=(",",":")).encode()),
             "SMARTON_CUSTOMER_OIDC_CLIENT_SECRET_B64":b64(secret.encode()),
             "SMARTON_CUSTOMER_OIDC_COOKIE_KEY_B64":b64(secrets.token_bytes(32)),
             "SMARTON_CUSTOMER_SESSION_VIEW_KEY_B64":b64(secrets.token_bytes(32)),
             "SMARTON_CUSTOMER_KEY_GATEWAY_ENABLE":"0"}
        for role in sorted(CUSTOMER_ROLES):
            r=role.upper()
            env["SMARTON_RAILWAY_DB_CLIENT_"+r+"_CERT_B64"]=b64((root/(role+".crt")).read_bytes())
            env["SMARTON_RAILWAY_DB_CLIENT_"+r+"_KEY_B64"]=b64((root/(role+".key")).read_bytes())
            env["SMARTON_DB_"+r]=f"host={DB_HOST} port=5432 dbname=smarton user={role} password={passwords[role]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem"
        check("actual_role_dsn_inventory_exact_19",len([k for k in env if k.startswith("SMARTON_DB_")])==19 and len([k for k in env if k.startswith("SMARTON_RAILWAY_DB_CLIENT_")])==38)
        appenv=private(root/"app.env","".join(k+"="+v+"\n" for k,v in env.items()).encode())
        gateway="172.30.194.1"
        with served(gateway,idp,str(certfile),str(keyfile)):
            call("docker","run","-d","--pull=never","--name",app,"--network",net,"--read-only","--cap-drop","ALL",
                 "--security-opt","no-new-privileges","--tmpfs","/run/secrets:uid=65534,gid=65534,mode=0700",
                 "--tmpfs","/tmp:mode=1777","--add-host",IDP+":"+gateway,"-v",str(ca)+":/etc/ssl/certs/ca-certificates.crt:ro",
                 "--env-file",str(appenv),app_image)
            info=json.loads(call("docker","inspect",app))[0]
            check("actual_nonroot_private_customer_image",info["Config"]["User"]=="65534:65534" and info["HostConfig"]["ReadonlyRootfs"] and not info["HostConfig"]["PortBindings"] and set(info["NetworkSettings"]["Networks"])=={net})
            address=info["NetworkSettings"]["Networks"][net]["IPAddress"]
            def ask(path,host=HOST,headers=None,method="GET",body=None):
                c=http.client.HTTPConnection(address,8080,timeout=10)
                try:
                    c.request(method,path,body=body,headers={"Host":host,**({"X-Forwarded-Proto":"https","X-Forwarded-For":"192.0.2.1"} if host==HOST else {}),**(headers or {})});r=c.getresponse();return r.status,r.getheaders(),r.read()
                finally:c.close()
            for _ in range(150):
                try:
                    if ask("/health","healthcheck.railway.app")[0]==200:break
                except OSError:pass
                if not json.loads(call("docker","inspect",app))[0]["State"]["Running"]:raise AssertionError("actual all19 reader failed startup")
                time.sleep(.3)
            else:raise AssertionError("all19 reader health timeout")
            check("actual_all19_unchanged_reader_health",True)
            check("actual_all19_unchanged_reader_ready",ask("/ready")[0]==200)
            check("native_brand_exact_private_dns_mapping",call("docker","exec",app,"/usr/bin/python3","-Ic","import socket;print(socket.gethostbyname('identity.smarton.4you-tech.com'))").decode().strip()==gateway)
            check("actual_no_session_before_login",ask("/v1/session/status")[0]==401)
            ctx=ssl.create_default_context(cafile=str(ca))
            class FixtureHTTPS(http.client.HTTPSConnection):
                def connect(self):self.sock=ctx.wrap_socket(socket.create_connection((gateway,443),timeout=8),server_hostname=IDP)
            def fixture(method,target,body=None):
                c=FixtureHTTPS(IDP,443,timeout=8,context=ctx)
                try:
                    c.request(method,target,body=body,headers={"Content-Type":"application/x-www-form-urlencoded"} if body else {});r=c.getresponse();return r.status,r.getheaders(),r.read()
                finally:c.close()
            def login(who,wanted):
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
                check("actual_browser_generation_bootstrap_"+who,status==303 and next((v for k,v in headers if k.lower()=="location"),"")=="/login")
                remember(headers)
                status,headers,_=ask("/login",headers=browser_headers())
                location=next((v for k,v in headers if k.lower()=="location"),"")
                check("actual_oidc_challenge_"+who,status==303 and location.startswith(ISSUER+"/authorize?"))
                remember(headers)
                u=urlsplit(location);status,_,html=fixture("GET",u.path+"?"+u.query)
                ticket=re.search(rb'name="ticket" value="([A-Za-z0-9_-]+)"',html)
                check("isolated_idp_exact_pkce_authorize_"+who,status==200 and ticket is not None)
                status,h,_=fixture("POST","/approve",urlencode({"ticket":ticket.group(1).decode(),"who":who}))
                loc=next((v for k,v in h if k.lower()=="location"),"")
                check("fixture_approval_redirect_"+who,status==303 and loc.startswith(ORIGIN+"/oidc/callback?"))
                u=urlsplit(loc);target=u.path+"?"+u.query
                status,h,_=ask(target,headers=browser_headers("cross-site"))
                check("signed_callback_verdict_"+who,status==wanted)
                check("valid_pkce_exchange_no_cookie_to_idp_"+who,len(idp.exchanges)==before+1 and idp.exchanges[-1] is True and idp.visits[-1]==(True,False))
                status,_,body=ask("/v1/session/status",headers=browser_headers())
                value=json.loads(body)
                if wanted==303:
                    check("approved_fixture_session_authenticated",status==200 and value.get("authenticated") is True and isinstance(value.get("viewTag"),str))
                    check("approved_callback_redirect",next((v for k,v in h if k.lower()=="location"),"")=="/customer/")
                else:
                    check("revoked_fixture_session_unauthenticated",status==401 and value=={"authenticated":False})
                check("one_shot_callback_replay_"+who,ask(target,headers=browser_headers("cross-site"))[0] in (403,409) and len(idp.exchanges)==before+1)
                return browser_headers,value.get("viewTag")
            approved_headers,tag=login("customer",303)
            revoked_headers,_=login("other-tenant",403)

            check("actual_wrong_subject_denied",ask("/v1/customer/strategy/request-status",headers=revoked_headers())[0]==401)
            read_headers={**approved_headers(),"X-Smarton-Session-View":tag}
            def read(path):
                result=ask(path,headers=read_headers)
                return result[0],json.loads(result[2])
            state="/v1/customer/strategy/request-status";draft="/v1/customer/strategy/approved-draft"
            check("customer_actual_request_none",read(state)==(200,{"state":"NONE"}))
            check("customer_actual_no_accepted_draft",read(draft)==(404,{}))
            status,value=read("/v1/customer/strategy/final-status")
            check("customer_actual_final_status_not_accepted",status==200 and value.get("state")!="ACCEPTED_SHOWN" and value.get("generationAuthorized") is False and value.get("executionAuthorized") is False)
            status,value=read("/v1/observations/gm/readiness")
            check("customer_actual_gm_readiness_not_ready",status==200 and value.get("allEvidenceReady") is False and value.get("generationAuthorized") is False)
            check("customer_actual_a13_read_no_approved_evidence",read("/v1/observations/a13/latest")==(404,{}))
            req="/v1/customer/strategy/request";key=secrets.token_hex(24)
            request_headers={**read_headers,"Origin":ORIGIN,"X-Smarton-CSRF":"1","X-Smarton-Request-Key":key}
            response=ask(req,headers=request_headers,method="POST")
            check("customer_actual_strategy_request_committed",response[0]==202 and json.loads(response[2])=={"status":"QUEUED"})
            check("customer_actual_strategy_request_queued",read(state)==(200,{"state":"QUEUED"}))
            check("customer_actual_no_fake_draft_after_request",read(draft)==(404,{}))
            check("customer_actual_other_subject_still_denied",ask(state,headers=revoked_headers())[0]==401)
            check("actual_no_provider_or_queue_jobs",local_admin(db,"SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch)::text||'|'||(SELECT count(*) FROM snapshot_v1.queue_job)::text")=="0|0")
            check("actual_no_activated_strategy_worker_roles",local_admin(db,"SELECT count(*) FROM pg_roles WHERE rolname IN ('customer_strategy_starter','customer_strategy_dispatcher','customer_strategy_limit_admin','gm_display_approver','role_attempt_runtime') AND has_database_privilege(rolname,current_database(),'CONNECT')")=="0")
        print(json.dumps({"passed":len(CHECKS),"checks":CHECKS,"failed":0,"schemaSetupChecksSeparate":setup_count,
                          "actualReaderImage":True,"configuredReaderRoles":19,"actualScopedRequest":True,
                          "actualAcceptedDraft":False,"actualNativeIdp":False,"privatePinnedBrandedIssuerFixture":True,
                          "actualManagedDBProfile":False,"actualProvider":False,"realCustomer":False,
                          "externalCalls":0,"providerCalls":0,"production":False},sort_keys=True))
    finally:
        for name in (app,db):subprocess.run(["docker","rm","-f",name],capture_output=True,timeout=30)
        subprocess.run(["docker","network","rm",net],capture_output=True,timeout=30)
if __name__=="__main__":main()
