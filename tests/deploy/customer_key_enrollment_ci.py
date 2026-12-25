"""Actual disposable PG16 + separate customer key enrollment image/TLS.
All credentials and signed identities are local fixture-only. No provider send.
"""
import hashlib
import http.client
import json
import os
import secrets
import re
import inspect
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from contextlib import closing

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/"tests/postgres"))
import psycopg
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.auth.session import PostgresSessionAuthority,_digest
from internal.auth.browser_generation import BrowserGenerations
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.vault.customer_keys import VaultAdminRepository,VaultCipher,VaultSessionBinding,EncryptedSecret,ProviderMode
from internal.contracts.service import Context,Response
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request
from internal.runtime.customer_key_gateway import KeyGateway,SNI
from internal.runtime.railway_customer_mtls_main import CustomerEdge

PG_IMAGE="postgres:16@sha256:ecbbbb0453093dc78b6b392958709fe7a7c631c1e860f0123ef4938c2c5246ea"
APP_IMAGE="smarton-key-enrollment:local"
DB_HOST="smarton-customer-db.railway.internal"
ORIGIN="https://smarton.4you-tech.com";HOST=ORIGIN[8:]
PREFIX="/customer/keys/"
COOKIE="__Host-smarton-browser-session"
SUFFIX=secrets.token_hex(5)
NET="key-net-"+SUFFIX; DB="key-db-"+SUFFIX; APP="key-app-"+SUFFIX
SUBNET="172.31.119.0/24";APP_IP="172.31.119.3"
CHECKS=[];STAGE="startup"
def expect(name,x,y=True):
    if x!=y or name in CHECKS:raise AssertionError(name)
    CHECKS.append(name)
def cmd(*args,ok=True,timeout=90,data=None):
    p=subprocess.run(args,input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if (p.returncode==0)!=ok:
        # Report only the fixed invocation location, command category and
        # exit code. Never echo args, stdout/stderr, SQL or credential values.
        caller=inspect.currentframe().f_back.f_lineno
        category=args[0]+("-"+args[1] if args[0]=="docker" else "")
        raise AssertionError(f"fixture subprocess {category} line {caller} exit {p.returncode}")
    return p.stdout
def write(path,data):
    path.write_bytes(data);path.chmod(0o600)
def ca(root,name):
    cmd("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN="+name,
        "-addext","basicConstraints=critical,CA:true","-addext","keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",str(root/(name+".key")),"-out",str(root/(name+".pem")))
def leaf(root,name,cn,issuer,kind,san=None):
    p=root/name
    cmd("openssl","req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+cn,
        "-keyout",str(p)+".key","-out",str(p)+".csr")
    ext="basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage="+kind+"\n"
    if san:ext+="subjectAltName="+san+"\n"
    write(root/(name+".ext"),ext.encode())
    cmd("openssl","x509","-req","-days","1","-in",str(p)+".csr","-CA",str(root/(issuer+".pem")),
        "-CAkey",str(root/(issuer+".key")),"-set_serial",str(secrets.randbits(96)+1),"-extfile",str(root/(name+".ext")),"-out",str(p)+".pem")
    return x509.load_pem_x509_certificate((root/(name+".pem")).read_bytes())

def main():
    global STAGE
    if os.environ.get("SMARTON_KEY_ENROLLMENT_DISPOSABLE_ONLY")!="1" or os.environ.get("GITHUB_ACTIONS")!="true":raise RuntimeError("disposable CI only")
    pg.DB="smarton";pg.HOST="172.31.119.2";pg.PORT="5432"
    # The existing harness connect() default was bound at definition time to
    # smarton_w07_service. Keep its helpers, but explicitly use this new fixture DB.
    old_connect=pg.connect
    def fixture_connect(user,password,db=None,autocommit=False):
        return old_connect(user,password,db=pg.DB if db is None else db,autocommit=autocommit)
    pg.connect=fixture_connect
    fixture_roles="queue_runtime queue_reviewer session_issuer session_resolver session_revoker connector_reader connector_seed connector_revoker connector_audit connector_audit_review budget_runtime budget_receipt_issuer budget_reconciler budget_audit_review oidc_challenge_runtime artifact_writer artifact_evidence_writer artifact_reviewer artifact_reader artifact_audit_review recovery_operator recovery_auditor role_attempt_runtime role_attempt_fixture_seed role_attempt_revoker role_attempt_audit_review budget_report_reader budget_read_fixture_seed budget_read_revoker production_grant_issuer production_provider_approver production_provider_revoker production_usage_reviewer ga4_binding_approver ga4_observation_writer ga4_strategy_reader browser_session_runtime vault_writer vault_admin_issuer vault_admin_revoker vault_audit_reviewer owner_spend_approver tenant_onboarding_issuer tenant_onboarding_revoker tenant_onboarding_runtime tenant_onboarding_auditor"
    pg.ROLES.update({r:"fixture_"+secrets.token_urlsafe(36) for r in fixture_roles.split()})
    # Keep all fixture passwords in memory/files and never log command diagnostics.
    with tempfile.TemporaryDirectory(prefix="smarton-key-enrollment-fixture-") as td:
      root=Path(td);root.chmod(0o755)
      private=root/"service-private";private.mkdir()
      edge=None
      try:
        STAGE="private fixture PKI"
        ca(root,"db-ca");ca(root,"gateway-ca")
        leaf(root,"db-server",DB_HOST,"db-ca","serverAuth","DNS:"+DB_HOST)
        leaf(root,"db-client","vault_writer","db-ca","clientAuth")
        service_cert=leaf(root,"server",SNI,"gateway-ca","serverAuth","DNS:"+SNI+",IP:"+APP_IP)
        gateway=leaf(root,"gateway","customer-key-gateway","gateway-ca","clientAuth")
        leaf(root,"wrong-gateway","fixture-gateway","gateway-ca","clientAuth")
        master=secrets.token_bytes(32);view=secrets.token_bytes(32)
        scope={"tenant":"Lale","subject":"Okur","masterKeyVersion":"fixture-v1","privateBind":APP_IP,
               "gatewayCertificateSha256":hashlib.sha256(gateway.public_bytes(ser.Encoding.DER)).hexdigest()}
        write(private/"scope.json",json.dumps(scope).encode());write(private/"db-password",pg.ROLES["vault_writer"].encode())
        write(private/"master.key",master);write(private/"view.key",view)
        for name in ("db-client.pem","db-client.key","db-ca.pem","gateway-ca.pem","server.pem","server.key"):
            write(private/name,(root/name).read_bytes())
        cmd("sudo","chown","-R","0:65534",str(private))
        cmd("sudo","chmod","0750",str(private))
        for name in ("scope.json","db-password","master.key","view.key","db-client.pem","db-client.key","db-ca.pem","gateway-ca.pem","server.pem","server.key"):
            cmd("sudo","chmod","0440",str(private/name))
        STAGE="actual disposable PG16 TLS"
        cmd("docker","network","create","--internal","--subnet",SUBNET,NET)
        cmd("docker","run","--pull=never","-d","--name",DB,"--network",NET,"--network-alias",DB_HOST,
            "--ip","172.31.119.2",
            "-e","POSTGRES_USER="+pg.ADMIN_USER,"-e","POSTGRES_PASSWORD="+pg.ADMIN_PASSWORD,"-e","POSTGRES_DB=postgres",PG_IMAGE)
        def ready_pg():
            for _ in range(50):
                r=subprocess.run(["docker","exec",DB,"pg_isready","-h","127.0.0.1","-U",pg.ADMIN_USER],capture_output=True)
                if r.returncode==0:return
                time.sleep(.25)
            raise AssertionError("DB startup")
        ready_pg()
        for name in ("db-server.pem","db-server.key","db-ca.pem"):
            cmd("docker","cp",str(root/name),DB+":/tmp/"+name)
        cmd("docker","exec","-u","root",DB,"sh","-ec","chown postgres:postgres /tmp/db-server.pem /tmp/db-server.key /tmp/db-ca.pem; chmod 600 /tmp/db-server.key; chmod 644 /tmp/db-server.pem /tmp/db-ca.pem")
        for setting in ("ssl_cert_file='/tmp/db-server.pem'","ssl_key_file='/tmp/db-server.key'","ssl_ca_file='/tmp/db-ca.pem'","ssl=on"):
            cmd("docker","exec","-u","postgres",DB,"psql","-U",pg.ADMIN_USER,"-d","postgres","-v","ON_ERROR_STOP=1","-qc","ALTER SYSTEM SET "+setting)
        write(root/"hba-prefix",("hostssl smarton vault_writer "+SUBNET+" scram-sha-256 clientcert=verify-full clientname=CN\nhost all vault_writer all reject\n").encode())
        cmd("docker","cp",str(root/"hba-prefix"),DB+":/tmp/hba-prefix")
        cmd("docker","exec","-u","root",DB,"chmod","0644","/tmp/hba-prefix")
        cmd("docker","exec","-u","postgres",DB,"sh","-ec","cat /tmp/hba-prefix \"$PGDATA/pg_hba.conf\" > \"$PGDATA/pg_hba.fixture\"; mv \"$PGDATA/pg_hba.fixture\" \"$PGDATA/pg_hba.conf\"")
        cmd("docker","restart",DB);ready_pg()
        STAGE="private network role and database bootstrap"
        pg.ensure_roles_and_database()
        def factory(role):return lambda:pg.connect(role,pg.ROLES[role])
        STAGE="exact canonical migrations"
        with factory("snapshot_owner")() as db:
            expect("canonical_migrated_018",migrate(db,expected_database=pg.DB)["applied"][-1],"018_tenant_onboarding")
        STAGE="fixture seed and scoped SQL proposal"
        pg.seed()
        with closing(pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"],autocommit=True)) as db:
            db.execute((ROOT/"internal/db/vault_enrollment_binding.proposal.sql").read_text(),prepare=False)
        session=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database=pg.DB)
        browsers=BrowserGenerations(factory("browser_session_runtime"),expected_database=pg.DB)
        STAGE="independent signed synthetic identity and current pointer"
        private_sign=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        nonce_pool=set()
        def consume(n):
            if n not in nonce_pool:return False
            nonce_pool.remove(n);return True
        verifier=OIDCIdentityVerifier(issuer="https://fixture-idp.invalid",audience="fixture-enrollment",keys={"fixture":private_sign.public_key()},
               bindings={"fixture-approved":SubjectBinding("Lale","Okur"),"fixture-other":SubjectBinding("Çam","Okur")},
               mfa_acr={"fixture-mfa"},redeem_nonce=consume)
        def issue(sub):
            now=int(time.time());nonce=secrets.token_urlsafe(32);nonce_pool.add(nonce)
            claims={"iss":"https://fixture-idp.invalid","aud":"fixture-enrollment","sub":sub,"nonce":nonce,
                    "acr":"fixture-mfa","amr":["pwd","mfa"],"exp":now+120,"iat":now,"auth_time":now}
            identity=verifier.verify(jwt.encode(claims,private_sign,algorithm="RS256",headers={"kid":"fixture"}),expected_nonce=nonce)
            assert identity is not None and identity.mfa
            token=session.issue(identity);assert token
            return token
        def bind_new(sub,reuse=None):
            token=issue(sub)
            if reuse is None:binding=browsers.bootstrap();expected=0
            else:binding=reuse;expected=browsers.read(binding).generation
            pointer=browsers.begin(binding,expected)
            pointer=browsers.commit(binding,pointer.generation,_digest(token))
            assert pointer.session_digest==_digest(token)
            return binding,pointer,token
        a,bp,token=bind_new("fixture-approved");other,op,other_token=bind_new("fixture-other")
        expect("actual_signed_fixture_mfa_session",session.verify(token)==Context("Lale","Okur",True,False))
        STAGE="actual private nonroot image"
        # Image inventory has no execution/owner/queue modules and starts closed.
        expect("default_off",subprocess.run(["docker","run","--pull=never","--rm","--network","none",APP_IMAGE],capture_output=True,timeout=20).returncode!=0)
        expect("root_denied",subprocess.run(["docker","run","--pull=never","--rm","--network","none","--user","0:0","-e","SMARTON_KEY_ENROLLMENT_ENABLE=1",APP_IMAGE],capture_output=True,timeout=20).returncode!=0)
        image_user=cmd("docker","image","inspect","--format","{{.Config.User}}",APP_IMAGE).decode().strip()
        expect("image_nonroot",image_user,"65534:65534")
        cmd("docker","run","--pull=never","-d","--name",APP,"--network",NET,"--ip",APP_IP,
            "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
            "-e","SMARTON_KEY_ENROLLMENT_ENABLE=1","-v",str(private)+":/run/secrets/smarton-key-enrollment:ro",APP_IMAGE)
        def request(path=PREFIX+"status",method="GET",cookie=a,data=None,tag=None,origin=None,site="same-origin",client="gateway",host=HOST,extras=None,raw=None):
            tls=ssl.create_default_context(cafile=str(root/"gateway-ca.pem"))
            if client:tls.load_cert_chain(str(root/(client+".pem")),str(root/(client+".key")))
            c=http.client.HTTPSConnection(APP_IP,8444,context=tls,timeout=10)
            headers={"Host":host,"Sec-Fetch-Site":site}
            if cookie is not None:headers["Cookie"]=COOKIE+"="+cookie
            if origin is not None:headers["Origin"]=origin
            if tag is not None:headers["X-SMARTON-Key-View"]=tag
            if method=="POST":headers.update({"Content-Type":"application/json","X-SMARTON-Key-CSRF":"1"})
            if extras:headers.update(extras)
            payload=raw if raw is not None else (None if data is None else json.dumps(data).encode())
            try:
                c.request(method,path,payload,headers)
                response=c.getresponse();return response.status,response.read(),dict(response.getheaders())
            finally:c.close()
        def code(*args,**kwargs):return request(*args,**kwargs)[0]
        for _ in range(60):
            try:
                if code(cookie=None)==403:break
            except (OSError,http.client.HTTPException):pass
            time.sleep(.4)
        else:
            # First exact catalog check may reject startup. Report only stage/status.
            raise AssertionError("actual private service not ready")
        expect("private_service_running",code(cookie=None),403)
        for cl in (None,"wrong-gateway"):
            try:code(client=cl)
            except (OSError,http.client.HTTPException):expect("untrusted_gateway_peer_denied_"+str(cl),True)
            else:raise AssertionError("untrusted peer admitted")
        expect("wrong_host",code(host="owner.fixture.invalid"),403)
        expect("missing_admin_grant",code(),403)
        expect("wrong_cookie",code(cookie=secrets.token_urlsafe(32)),403)
        expect("reader_route_not_exposed",code("/v1/jobs/status"),404)
        expect("generic_admin_route_not_exposed",code("/v1/admin/provider-key/status"),404)
        # Independently approve admin in each synthetic tenant; this does not activate provider.
        with factory("vault_admin_issuer")() as db:
            pg.bind(db,"Lale");db.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES('Lale','Okur',clock_timestamp()+interval '1 hour',true)")
        with factory("vault_admin_issuer")() as db:
            pg.bind(db,"Çam");db.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES('Çam','Okur',clock_timestamp()+interval '1 hour',true)")
        # Actual branded edge forwards only the separate authenticated key service.
        edge_tls=ssl.create_default_context(cafile=str(root/"gateway-ca.pem"));edge_tls.minimum_version=ssl.TLSVersion.TLSv1_2
        edge_tls.load_cert_chain(str(root/"gateway.pem"),str(root/"gateway.key"))
        pin=hashlib.sha256(service_cert.public_bytes(ser.Encoding.DER)).hexdigest()
        gateway_route=KeyGateway(APP_IP,edge_tls,pin)
        edge=CustomerEdge(("127.0.0.1",0),ORIGIN,9999,edge_tls,(),key_gateway=gateway_route)
        threading.Thread(target=edge.serve_forever,daemon=True).start()
        def edge_request(path=PREFIX+"status",method="GET",cookie=None,data=None,tag=None,origin=None,extra=None):
            c=http.client.HTTPConnection("127.0.0.1",edge.server_port,timeout=10)
            h={"Host":HOST,"Sec-Fetch-Site":"same-origin"}
            if cookie is not None:h["Cookie"]=COOKIE+"="+cookie
            if tag is not None:h["X-SMARTON-Key-View"]=tag
            if origin is not None:h["Origin"]=origin
            if method=="POST":h.update({"Content-Type":"application/json","X-SMARTON-Key-CSRF":"1"})
            h.update(extra or {})
            try:
                c.request(method,path,None if data is None else json.dumps(data).encode(),h)
                r=c.getresponse();return r.status,r.read()
            finally:c.close()
        expect("edge_missing_cookie_denied",edge_request()[0],403)
        expect("edge_wrong_customer_denied",edge_request(cookie=other)[0],403)
        expect("edge_unknown_path_denied",edge_request(PREFIX+"unknown",cookie=a)[0],404)
        expect("edge_wrong_host_denied",edge_request(cookie=a,extra={"Host":"wrong.invalid"})[0],421)
        expect("edge_authenticated_settings",edge_request(PREFIX,cookie=a)[0],200)
        edge_status,edge_body=edge_request(cookie=a)
        expect("edge_actual_vault_status",edge_status,200)
        expect("edge_exact_initial_status",json.loads(edge_body)["configured"],False)
        gateway_route.pin="0"*64
        expect("edge_wrong_server_pin_denied",edge_request(cookie=a)[0],503)
        gateway_route.pin=pin
        # Hostname verification from host must use the real service alias with explicit hostaddr.
        def writer():
            return psycopg.connect(host=DB_HOST,hostaddr=pg.HOST,port=pg.PORT,dbname=pg.DB,user="vault_writer",password=pg.ROLES["vault_writer"],
                sslmode="verify-full",sslrootcert=str(root/"db-ca.pem"),sslcert=str(root/"db-client.pem"),sslkey=str(root/"db-client.key"))
        with writer() as db:
            expect("actual_exact_helper_binding",db.execute("SELECT * FROM snapshot_v1.vault_enrollment_binding(%s,%s,%s)",("Lale","Okur",_digest(a))).fetchall(),[(bp.generation,bp.session_digest)])
        auth_repo=VaultAdminRepository(writer,VaultCipher(lambda _:master,"fixture-v1"),expected_database=pg.DB,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
        expect("actual_canonical_status_same_binding",auth_repo.handle(Context("Lale","Okur",True),"status",None,VaultSessionBinding(_digest(a),bp.generation,bp.session_digest)),Response(200,{"deliveryAuthorized":True,"configured":False,"monthlyCapMinor":None}))
        expect("other_admin_tenant_denied",code(cookie=other),403)
        expect("cross_origin_get_denied",code(origin="https://evil.invalid",site="cross-site"),403)
        st,body,h=request();initial=json.loads(body)
        expect("actual_authorized_vault_status_http_"+str(st),st,200);expect("initial_not_configured",initial["configured"],False)
        expect("no_cached_response",h["Cache-Control"],"no-store, private")
        tag=initial["viewTag"]
        expect("status_exact_safe_projection",set(initial),{"configured","monthlyCapMinor","viewTag"})
        st,body,h=request(PREFIX)
        expect("actual_authenticated_settings_page",st,200);expect("no_form_secret_submission",b'type="password"' in body and b"<form" not in body)
        expect("static_script_no_browser_storage", b"localStorage" not in request(PREFIX+"app.mjs")[1] and b"sessionStorage" not in request(PREFIX+"app.mjs")[1])
        expect("page_csp", "form-action 'none'" in h["Content-Security-Policy"])
        STAGE="actual canonical encryption allocation consent and revocation"
        fake="sk-fixture-"+secrets.token_urlsafe(35);other_fake="sk-fixture-"+secrets.token_urlsafe(35)
        def post(op,data,**kw):
            return code(PREFIX+op,"POST",data=data,tag=kw.pop("tag",tag),origin=kw.pop("origin",ORIGIN),**kw)
        def stored(tenant="Lale"):
            with pg.admin_connect(pg.DB) as db:
                return db.execute("SELECT key_ref,generation,encryption_key_version,nonce,ciphertext,active,monthly_cap_minor FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s",(tenant,)).fetchone()
        rotate=lambda cap:{"apiKey":fake,"monthlyCapMinor":cap,"consent":True}
        expect("missing_view_denied",post("rotate",rotate(5000),tag=None),409)
        expect("wrong_view_denied",post("rotate",rotate(5000),tag="a"*64),409)
        expect("cross_site_mutation_denied",post("rotate",rotate(5000),origin="https://evil.invalid",site="cross-site"),403)
        expect("missing_csrf_denied",post("rotate",rotate(5000),extras={"X-SMARTON-Key-CSRF":"0"}),403)
        expect("no_explicit_consent_denied",post("rotate",{**rotate(5000),"consent":False}),400)
        expect("null_cap_denied",post("rotate",rotate(None)),400)
        expect("spoof_tenant_denied",post("rotate",{**rotate(5000),"tenant":"Çam"}),400)
        expect("spoof_header_denied",post("rotate",rotate(5000),extras={"X-Tenant":"Çam"}),403)
        expect("no_verified_owner_server_cost_denied",post("rotate",rotate(5000)),403)
        expect("no_vault_row_before_real_policy",stored(),None)
        with pg.admin_connect(pg.DB) as db:
            month=db.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
        with factory("owner_spend_approver")() as db:
            db.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES(%s,3000,%s)",(month,hashlib.sha256(b"fixture measured server bill").hexdigest()))
            expect("actual_owner_default_usd100",db.execute("SELECT cap_minor FROM snapshot_v1.owner_monthly_spend_policy").fetchone(),(10000,))
        # Independently valid other tenant allocation, through the same canonical repository.
        cipher=VaultCipher(lambda _:master,"fixture-v1")
        other_repo=VaultAdminRepository(writer,cipher,expected_database=pg.DB,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True)
        expect("actual_other_tenant_allocation",other_repo.handle(Context("Çam","Okur",True),"rotate",{"apiKey":other_fake,"monthlyCapMinor":2000},VaultSessionBinding(_digest(other),op.generation,op.session_digest)),Response(200,{"configured":True}))
        expect("aggregate_with_server_and_other_tenant_denied",post("rotate",rotate(5001)),403)
        expect("edge_no_cross_origin_write",edge_request(PREFIX+"rotate","POST",cookie=a,data=rotate(5000),tag=tag,origin="https://evil.invalid")[0],403)
        expect("edge_missing_verified_view_denied",edge_request(PREFIX+"rotate","POST",cookie=a,data=rotate(5000),origin=ORIGIN)[0],403)
        expect("edge_overcap_denied",edge_request(PREFIX+"rotate","POST",cookie=a,data=rotate(5001),tag=tag,origin=ORIGIN)[0],403)
        expect("actual_current_headroom_accepted",edge_request(PREFIX+"rotate","POST",cookie=a,data=rotate(5000),tag=tag,origin=ORIGIN)[0],200)
        row=stored();expect("stored_actual_limit",row[-1],5000);expect("cipher_not_plaintext",fake.encode() not in row[4])
        expect("cipher_tenant_correct",cipher.decrypt("Lale",EncryptedSecret(*row[:5])),fake)
        latest=json.loads(request()[1]);expect("status_real_cap_and_configured",(latest["configured"],latest["monthlyCapMinor"]),(True,5000))
        expect("status_never_returns_secret",fake.encode() not in request()[1] and row[0].encode() not in request()[1])
        st,edge_after=edge_request(cookie=a)
        expect("edge_cipher_status_only",st==200 and fake.encode() not in edge_after and row[0].encode() not in edge_after and json.loads(edge_after)["monthlyCapMinor"]==5000)
        expect("cap_over_owner_ceiling_denied",post("cap",{"monthlyCapMinor":5001,"consent":True}),403)
        expect("cap_valid_update",post("cap",{"monthlyCapMinor":4000,"consent":True}),200)
        # Explicit local fixture hold through canonical authority. No provider.
        with factory("snapshot_seed")() as db:
            pg.bind(db,"Lale")
            db.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES('Lale','operating',%s,'USD',5000) ON CONFLICT DO NOTHING",(month,))
        budget=BudgetAuthority(factory("budget_runtime"),factory("budget_receipt_issuer"),factory("budget_reconciler"),expected_database=pg.DB)
        expect("actual_fixture_budget_hold",budget.reserve(Context("Lale","Okur",True),Request("enrollment-fixture-hold","operating",month,"USD",10),enabled=True).reason,"reserved")
        expect("held_obligation_reduction_denied",post("cap",{"monthlyCapMinor":1,"consent":True}),403)
        expect("rejected_cap_preserved",stored()[-1],4000)
        # Independently rotate the browser session; old tag must no longer authorize.
        a,bp2,token2=bind_new("fixture-approved",reuse=a)
        expect("stale_generation_view_denied",post("revoke",{"confirmRevoke":True}),409)
        tag2=json.loads(request()[1])["viewTag"];expect("new_generation_tag_differs",tag2!=tag)
        expect("no_revoke_without_confirmation",post("revoke",{"confirmRevoke":False},tag=tag2),400)
        expect("actual_revoke_current_encrypted_key",post("revoke",{"confirmRevoke":True},tag=tag2),200)
        expect("revoked_cipher_erased",stored(),(None,row[1]+1,None,None,None,False,None))
        with factory("vault_audit_reviewer")() as db:
            pg.bind(db,"Lale");expect("sanitized_atomic_audit",db.execute("SELECT operation,generation FROM snapshot_v1.vault_admin_audit ORDER BY recorded_at").fetchall(),[("rotate",1),("cap",1),("revoke",2)])
        with factory("vault_admin_revoker")() as db:
            pg.bind(db,"Lale");db.execute("UPDATE snapshot_v1.vault_admin_grant SET active=false WHERE subject='Okur'")
        expect("independent_admin_grant_revocation",code(),403)
        expect("revoked_admin_write_denied",post("rotate",rotate(4000),tag=tag2),403)
        expect("edge_revoked_admin_status_denied",edge_request(cookie=a)[0],403)
        STAGE="actual privilege and drift denial"
        # Reader cannot invoke helper; vault_writer has no table plaintext access.
        with factory("snapshot_reader")() as db:
            try:db.execute("SELECT * FROM snapshot_v1.vault_enrollment_binding('Lale','Okur',%s)",(_digest(a),))
            except psycopg.errors.InsufficientPrivilege:db.rollback();expect("reader_no_vault_lookup_grant",True)
            else:raise AssertionError("reader grant leaked")
        with writer() as db:
            try:db.execute("SELECT * FROM snapshot_v1.customer_api_vault")
            except psycopg.errors.InsufficientPrivilege:db.rollback();expect("writer_no_direct_table_acl",True)
            else:raise AssertionError("writer table grant")
        with closing(pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"],autocommit=True)) as db:
            db.execute("GRANT EXECUTE ON FUNCTION snapshot_v1.recovery_is_open() TO vault_writer")
        expect("unexpected_writer_acl_fails_closed",code(),503)
        log=b""
        for container in (APP,DB):
            result=subprocess.run(["docker","logs",container],capture_output=True,timeout=15)
            log+=result.stdout+result.stderr
        expect("no_key_cookie_password_diagnostic",all(x not in log for x in (fake.encode(),other_fake.encode(),a.encode(),token.encode(),pg.ROLES["vault_writer"].encode())))
        print(json.dumps({"actual_pg16":True,"actual_nonroot_key_image":True,"actual_private_gateway_mtls":True,
          "actual_fixture_signed_mfa_session":True,"actual_brand_edge_route":True,"actual_customer_key":False,"actual_customer_identity":False,
          "provider_calls":0,"external_calls":0,"production":False,"passed":len(CHECKS),"failed":0,"checks":CHECKS}))
      finally:
        if edge is not None:edge.shutdown();edge.server_close()
        for n in (APP,DB):subprocess.run(["docker","rm","-f",n],capture_output=True,timeout=30)
        subprocess.run(["docker","network","rm",NET],capture_output=True,timeout=30)
        subprocess.run(["sudo","chown","-R",str(os.getuid())+":"+str(os.getgid()),str(private)],capture_output=True,timeout=15)
        subprocess.run(["chmod","0700",str(private)],capture_output=True,timeout=10)
if __name__=="__main__":
    try:main()
    except Exception as exc:
        # Assert labels are fixed, no raw wire/driver/credential values.
        label=exc.args[0] if type(exc) is AssertionError and exc.args and isinstance(exc.args[0],str) and re.fullmatch(r'[A-Za-z0-9_ -]{1,100}',exc.args[0]) else ""
        print("FAIL stage="+STAGE+" class="+type(exc).__name__+" sqlstate="+str(getattr(exc,"sqlstate",None))+" checked="+str(len(CHECKS))+" label="+label,file=sys.stderr)
        raise SystemExit(1)

