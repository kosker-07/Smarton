"""Actual combined prospective PG16 strategy catalog + split key image/mTLS.

Disposable hosted review only. Synthetic signed identities, server receipt,
caps and ciphertext. No real provider/customer/production or deploy.
"""
import hashlib,http.client,json,os,secrets,ssl,subprocess,sys,tempfile,time,socket,socketserver,select,threading
from pathlib import Path
from contextlib import closing
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tests/postgres"))
import psycopg
from psycopg import sql
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization as ser
from customer_key_enrollment_ci import ca,leaf,cmd,write
import provider_vault_writer_split_case as split
from internal.auth.session import PostgresSessionAuthority,_digest
from internal.auth.browser_generation import BrowserGenerations
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.contracts.service import Context
from internal.vault.customer_keys import VaultSessionBinding
from internal.vault.deepseek_keys import DeepSeekCipher
from internal.runtime.customer_key_enrollment import _exact_catalog as old_exact
from internal.runtime.provider_vault_split_catalog import verify_openai_writer,verify_deepseek_writer,SplitVaultUnavailable
from internal.runtime.strategy_deepseek_vault_admin import SplitDeepSeekVaultAdminRepository,Scope
from internal.runtime.customer_key_gateway import SNI

PG_IMAGE="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
APP_IMAGE="smarton-strategy-key-enrollment:review"
DB_HOST="smarton-customer-db.railway.internal"
ORIGIN="https://smarton.4you-tech.com";HOST=ORIGIN[8:]
PREFIX="/customer/keys/";COOKIE="__Host-smarton-browser-session"
SUBNET="172.31.122.0/24";DB_IP="172.31.122.2";APP_IP="172.31.122.3"
SUFFIX=secrets.token_hex(4); NET="split-key-net-"+SUFFIX; DB="split-key-db-"+SUFFIX; APP="split-key-app-"+SUFFIX
ADMIN="smarton_ci";TENANT="strategy-fixture";SUBJECT="synthetic-customer"
CHECKS=[]
# The private Docker network is deliberately internal. Publish nothing; this
# fixture-only host relay preserves raw bytes/TLS to one exact DB container IP.
class _DbRelay(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with socket.create_connection((DB_IP,5432),timeout=8) as upstream:
                self.request.settimeout(30);upstream.settimeout(30)
                peers={self.request:upstream,upstream:self.request}
                while peers:
                    readable,_,_=select.select(list(peers),[],[],30)
                    if not readable:break
                    for src in readable:
                        dst=peers[src];chunk=src.recv(65536)
                        if chunk:dst.sendall(chunk)
                        else:
                            try:dst.shutdown(socket.SHUT_WR)
                            except OSError:pass
                            peers.pop(src)
        except OSError:pass
class _RelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address=True;daemon_threads=True
def expect(name,got,want=True):
    if got!=want or name in CHECKS:raise AssertionError(name)
    CHECKS.append(name)
def denied(name,call):
    try:
        x=call()
        if hasattr(x,"close"):x.close()
    except (psycopg.Error,ValueError,SplitVaultUnavailable,OSError,http.client.HTTPException):
        CHECKS.append(name)
    else:raise AssertionError(name)

def main():
    if os.getenv("SMARTON_STRATEGY_PRODUCT_DISPOSABLE_ONLY")!="yes" or os.getenv("GITHUB_ACTIONS")!="true":raise RuntimeError("disposable only")
    with tempfile.TemporaryDirectory(prefix="smarton-strategy-split-") as td:
      root=Path(td);root.chmod(0o755);private=root/"openai-private";private.mkdir();relay=None
      try:
        cmd("docker","network","create","--internal","--subnet",SUBNET,NET)
        cmd("docker","run","--pull=never","-d","--name",DB,"--network",NET,"--network-alias",DB_HOST,"--ip",DB_IP,
          "-e","POSTGRES_USER="+ADMIN,"-e","POSTGRES_DB=postgres","-e","POSTGRES_HOST_AUTH_METHOD=trust",PG_IMAGE)
        def ready():
            for _ in range(50):
                if subprocess.run(["docker","exec",DB,"pg_isready","-h","127.0.0.1","-U",ADMIN,"-d","postgres"],capture_output=True).returncode==0:return
                time.sleep(.3)
            raise AssertionError("PG fixture startup")
        ready()
        relay=_RelayServer(("127.0.0.1",55443),_DbRelay);threading.Thread(target=relay.serve_forever,daemon=True).start()
        # Exact previously reviewed combined schema and actual role split SQL.
        split.main()
        def admin(dbname="smarton",ac=False):
            return psycopg.connect(host="127.0.0.1",port=55443,user=ADMIN,dbname=dbname,sslmode="disable",autocommit=ac)
        with admin("postgres",True) as db:db.execute("ALTER DATABASE smarton_strategy_fixture RENAME TO smarton")
        passwords={r:secrets.token_urlsafe(48) for r in ("vault_writer","deepseek_vault_writer")}
        with admin() as db:
            for role,password in passwords.items():
                db.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role),sql.Literal(password)))
                db.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(role)))
        # Separate fixture PKIs, per-role leaf CN and pinned private gateway.
        ca(root,"db-ca");ca(root,"gateway-ca")
        leaf(root,"db-server",DB_HOST,"db-ca","serverAuth","DNS:"+DB_HOST)
        openai_cert=leaf(root,"openai-db-client","vault_writer","db-ca","clientAuth")
        deepseek_cert=leaf(root,"deepseek-db-client","deepseek_vault_writer","db-ca","clientAuth")
        service_cert=leaf(root,"server",SNI,"gateway-ca","serverAuth","DNS:"+SNI+",IP:"+APP_IP)
        gateway=leaf(root,"gateway","customer-key-gateway","gateway-ca","clientAuth")
        leaf(root,"wrong-gateway","fixture-wrong-gateway","gateway-ca","clientAuth")
        for name in ("db-server.pem","db-server.key","db-ca.pem"):cmd("docker","cp",str(root/name),DB+":/tmp/"+name)
        cmd("docker","exec","-u","root",DB,"sh","-ec","chown postgres:postgres /tmp/db-server.pem /tmp/db-server.key /tmp/db-ca.pem; chmod 600 /tmp/db-server.key; chmod 644 /tmp/db-server.pem /tmp/db-ca.pem")
        for setting in ("ssl_cert_file='/tmp/db-server.pem'","ssl_key_file='/tmp/db-server.key'","ssl_ca_file='/tmp/db-ca.pem'","ssl=on"):
            cmd("docker","exec","-u","postgres",DB,"psql","-U",ADMIN,"-d","postgres","-v","ON_ERROR_STOP=1","-qc","ALTER SYSTEM SET "+setting)
        hba="".join("hostssl smarton "+r+" "+SUBNET+" scram-sha-256 clientcert=verify-full clientname=CN\nhost all "+r+" all reject\n" for r in passwords)
        write(root/"hba-prefix",hba.encode());cmd("docker","cp",str(root/"hba-prefix"),DB+":/tmp/hba-prefix");cmd("docker","exec","-u","root",DB,"chmod","0644","/tmp/hba-prefix")
        cmd("docker","exec","-u","postgres",DB,"sh","-ec","cat /tmp/hba-prefix \"$PGDATA/pg_hba.conf\" > \"$PGDATA/pg_hba.fixture\"; mv \"$PGDATA/pg_hba.fixture\" \"$PGDATA/pg_hba.conf\"")
        cmd("docker","restart",DB);ready()
        def tlsconn(role,cert=None,ac=True,omit_cert=False):
            cert=cert or ("openai-db-client" if role=="vault_writer" else "deepseek-db-client")
            args=dict(host=DB_HOST,hostaddr="127.0.0.1",port=55443,dbname="smarton",user=role,password=passwords[role],
                sslmode="verify-full",sslrootcert=str(root/"db-ca.pem"),autocommit=ac,connect_timeout=4)
            if not omit_cert:args.update(sslcert=str(root/(cert+".pem")),sslkey=str(root/(cert+".key")))
            return psycopg.connect(**args)
        with closing(tlsconn("vault_writer")) as db:
            verify_openai_writer(db,openai_cert.serial_number);expect("actual_openai_exact_mtls_catalog",True)
        with closing(tlsconn("deepseek_vault_writer")) as db:
            verify_deepseek_writer(db,deepseek_cert.serial_number);expect("actual_deepseek_exact_mtls_catalog",True)
        denied("actual_openai_rejects_deepseek_cert",lambda:tlsconn("vault_writer","deepseek-db-client"))
        denied("actual_deepseek_rejects_openai_cert",lambda:tlsconn("deepseek_vault_writer","openai-db-client"))
        denied("actual_openai_rejects_missing_cert",lambda:tlsconn("vault_writer",omit_cert=True))
        denied("actual_deepseek_rejects_missing_cert",lambda:tlsconn("deepseek_vault_writer",omit_cert=True))
        with closing(tlsconn("vault_writer")) as db:
            denied("actual_openai_wrong_serial",lambda:verify_openai_writer(db,openai_cert.serial_number+1))
            denied("actual_old_profile_exact_catalog_rejects_split",lambda:old_exact(db,openai_cert.serial_number))
        with closing(tlsconn("deepseek_vault_writer")) as db:
            denied("actual_deepseek_wrong_serial",lambda:verify_deepseek_writer(db,deepseek_cert.serial_number+1))
        # Fail-closed actual catalog drift before the service starts.
        with admin() as db:db.execute("GRANT EXECUTE ON FUNCTION snapshot_v1.deepseek_admin_generation(text,text) TO vault_writer")
        with closing(tlsconn("vault_writer")) as db:denied("actual_extra_rpc_pin_rejected",lambda:verify_openai_writer(db,openai_cert.serial_number))
        with admin() as db:db.execute("REVOKE EXECUTE ON FUNCTION snapshot_v1.deepseek_admin_generation(text,text) FROM vault_writer")
        # Guard all raw user schemas and all relation kinds without evaluating
        # sequence/table privilege functions on incompatible catalog objects.
        with admin() as db:
            db.execute("CREATE SEQUENCE snapshot_v1.split_fixture_only_sequence")
            db.execute("GRANT USAGE ON SEQUENCE snapshot_v1.split_fixture_only_sequence TO vault_writer")
        with closing(tlsconn("vault_writer")) as db:denied("actual_sequence_grant_pin_rejected",lambda:verify_openai_writer(db,openai_cert.serial_number))
        with admin() as db:db.execute("DROP SEQUENCE snapshot_v1.split_fixture_only_sequence")
        with admin() as db:db.execute("ALTER POLICY provider_split_openai_update ON snapshot_v1.customer_api_vault USING(true) WITH CHECK(true)")
        with closing(tlsconn("deepseek_vault_writer")) as db:denied("actual_cross_provider_rls_drift_rejected",lambda:verify_deepseek_writer(db,deepseek_cert.serial_number))
        with admin() as db:db.execute("ALTER POLICY provider_split_openai_update ON snapshot_v1.customer_api_vault USING(true) WITH CHECK(session_user<>'deepseek_vault_writer')")
        with closing(tlsconn("vault_writer")) as db:
            verify_openai_writer(db,openai_cert.serial_number);expect("actual_restored_exact_split",True)
        # Signed synthetic IdP response verified before minting a real fixture
        # browser pointer. Neither role sees raw identity provider secrets.
        def simple(role):return lambda:psycopg.connect(host="127.0.0.1",port=55443,user=role,dbname="smarton",sslmode="disable")
        authority=PostgresSessionAuthority(simple("session_resolver"),simple("session_issuer"),simple("session_revoker"),expected_database="smarton")
        browsers=BrowserGenerations(simple("browser_session_runtime"),expected_database="smarton")
        signer=rsa.generate_private_key(public_exponent=65537,key_size=2048);nonces=set()
        def consume(n):
            if n not in nonces:return False
            nonces.remove(n);return True
        verifier=OIDCIdentityVerifier(issuer="https://split-fixture-idp.invalid",audience="split-fixture",keys={"fixture":signer.public_key()},bindings={"fixture-approved":SubjectBinding(TENANT,SUBJECT)},mfa_acr={"fixture-mfa"},redeem_nonce=consume)
        def fresh_binding():
            now=int(time.time());nonce=secrets.token_urlsafe(32);nonces.add(nonce)
            claims=dict(iss="https://split-fixture-idp.invalid",aud="split-fixture",sub="fixture-approved",nonce=nonce,acr="fixture-mfa",amr=["pwd","mfa"],exp=now+120,iat=now,auth_time=now)
            identity=verifier.verify(jwt.encode(claims,signer,algorithm="RS256",headers={"kid":"fixture"}),expected_nonce=nonce)
            if identity is None or not identity.mfa:raise AssertionError("fixture signed identity")
            token=authority.issue(identity);cookie=browsers.bootstrap();pointer=browsers.begin(cookie,0)
            pointer=browsers.commit(cookie,pointer.generation,_digest(token))
            return cookie,VaultSessionBinding(_digest(cookie),pointer.generation,pointer.session_digest)
        cookie,binding=fresh_binding();expect("actual_signed_synthetic_customer_binding",binding.generation>0)
        master=secrets.token_bytes(32);view=secrets.token_bytes(32);ds_master=secrets.token_bytes(32)
        scope={"tenant":TENANT,"subject":SUBJECT,"masterKeyVersion":"split-http-fixture","privateBind":APP_IP,"gatewayCertificateSha256":hashlib.sha256(gateway.public_bytes(ser.Encoding.DER)).hexdigest()}
        write(private/"scope.json",json.dumps(scope).encode());write(private/"db-password",passwords["vault_writer"].encode())
        write(private/"master.key",master);write(private/"view.key",view)
        for src,dest in (("openai-db-client.pem","db-client.pem"),("openai-db-client.key","db-client.key"),("db-ca.pem","db-ca.pem"),("gateway-ca.pem","gateway-ca.pem"),("server.pem","server.pem"),("server.key","server.key")):
            write(private/dest,(root/src).read_bytes())
        cmd("sudo","chown","-R","0:65534",str(private));cmd("sudo","chmod","0750",str(private))
        for name in ("scope.json","db-password","master.key","view.key","db-client.pem","db-client.key","db-ca.pem","gateway-ca.pem","server.pem","server.key"):cmd("sudo","chmod","0440",str(private/name))
        expect("actual_image_default_off",subprocess.run(["docker","run","--pull=never","--rm","--network","none",APP_IMAGE],capture_output=True,timeout=20).returncode!=0)
        expect("actual_image_root_denied",subprocess.run(["docker","run","--pull=never","--rm","--network","none","--user","0:0","-e","SMARTON_STRATEGY_KEY_ENROLLMENT_ENABLE=1",APP_IMAGE],capture_output=True,timeout=20).returncode!=0)
        expect("actual_image_nonroot",cmd("docker","image","inspect","--format","{{.Config.User}}",APP_IMAGE).decode().strip(),"65534:65534")
        cmd("docker","run","--pull=never","-d","--name",APP,"--network",NET,"--ip",APP_IP,"--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
            "-e","SMARTON_STRATEGY_KEY_ENROLLMENT_ENABLE=1","-v",str(private)+":/run/secrets/smarton-strategy-key-enrollment:ro",APP_IMAGE)
        def request(path=PREFIX+"status",method="GET",token=cookie,body=None,tag=None,client="gateway"):
            tls=ssl.create_default_context(cafile=str(root/"gateway-ca.pem"))
            if client:tls.load_cert_chain(str(root/(client+".pem")),str(root/(client+".key")))
            conn=http.client.HTTPSConnection(APP_IP,8444,context=tls,timeout=10)
            headers={"Host":HOST,"Sec-Fetch-Site":"same-origin"}
            if token:headers["Cookie"]=COOKIE+"="+token
            if method=="POST":
                headers.update({"Content-Type":"application/json","Origin":ORIGIN,"X-SMARTON-Key-CSRF":"1"})
                if tag:headers["X-SMARTON-Key-View"]=tag
            try:
                conn.request(method,path,None if body is None else json.dumps(body).encode(),headers)
                response=conn.getresponse();return response.status,response.read()
            finally:conn.close()
        for _ in range(60):
            try:
                if request(token=None)[0]==403:break
            except (OSError,http.client.HTTPException):pass
            time.sleep(.4)
        else:raise AssertionError("actual split key service not ready")
        expect("actual_image_started_and_requires_cookie",request(token=None)[0],403)
        denied("actual_private_gateway_mtls_no_cert",lambda:request(client=None))
        denied("actual_private_gateway_wrong_pin",lambda:request(client="wrong-gateway"))
        expect("actual_deepseek_not_exposed_by_openai_gateway",request(PREFIX+"deepseek/rotate","POST")[0],404)
        code,raw=request();expect("actual_gateway_status",code,200);status=json.loads(raw);tag=status["viewTag"]
        expect("actual_gateway_initial_unconfigured",status["configured"],False)
        fake="sk-synthetic-openai-mtls-key-never-sent"
        def post(op,value,viewtag=tag):return request(PREFIX+op,"POST",body=value,tag=viewtag)
        expect("actual_gateway_overcap_denied",post("rotate",{"apiKey":fake,"monthlyCapMinor":7001,"consent":True})[0],403)
        expect("actual_gateway_rotate_allowed",post("rotate",{"apiKey":fake,"monthlyCapMinor":7000,"consent":True})[0],200)
        code,raw=request();status=json.loads(raw);tag=status["viewTag"]
        expect("actual_gateway_status_configured", (code,status["configured"],status["monthlyCapMinor"]),(200,True,7000))
        expect("actual_gateway_status_secret_free",fake.encode() not in raw)
        ds=SplitDeepSeekVaultAdminRepository(lambda:tlsconn("deepseek_vault_writer"),DeepSeekCipher(lambda _:ds_master,"split-mtls-ds"),
            scope=Scope(TENANT,SUBJECT,"split-mtls-ds"),serial=deepseek_cert.serial_number,enabled=True)
        ctx=Context(TENANT,SUBJECT,True)
        payload={"apiKey":"synthetic-deepseek-mtls-never-sent","monthlyCapMinor":7000}
        expect("actual_deepseek_wrong_tenant_scope_denied",ds.handle(Context("other-fixture",SUBJECT,True),"rotate",payload,binding).status,403)
        expect("actual_deepseek_wrong_binding_denied",ds.handle(ctx,"rotate",payload,VaultSessionBinding(b'x'*32,binding.generation,binding.session_digest)).status,403)
        expect("actual_deepseek_shared_cap_mismatch_denied",ds.handle(ctx,"rotate",{**payload,"monthlyCapMinor":7001},binding).status,403)
        expect("actual_deepseek_distinct_mtls_rotate",ds.handle(ctx,"rotate",payload,binding).status,200)
        expect("actual_gateway_cap_cannot_break_shared_budget",post("cap",{"monthlyCapMinor":6999,"consent":True},tag)[0],403)
        with admin() as db:
            expect("actual_combined_single_cost_allocation",db.execute("SELECT allocation_minor FROM snapshot_v1.tenant_model_allocation WHERE tenant_id=%s",(TENANT,)).fetchone(),(7000,))
            expect("actual_cipher_rows_isolated",db.execute("SELECT (SELECT active FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s),(SELECT active FROM snapshot_v1.deepseek_vault WHERE tenant_id=%s)",(TENANT,TENANT)).fetchone(),(True,True))
        for role,statement in (("vault_writer","SELECT snapshot_v1.deepseek_admin_generation('strategy-fixture','synthetic-customer')"),("deepseek_vault_writer","SELECT snapshot_v1.vault_admin_status('strategy-fixture','synthetic-customer')"),("deepseek_vault_writer","SELECT ciphertext FROM snapshot_v1.customer_api_vault"),("vault_writer","SELECT ciphertext FROM snapshot_v1.deepseek_vault")):
            with closing(tlsconn(role)) as db:denied("actual_cross_provider_db_denied_"+str(len(CHECKS)),lambda:db.execute(statement))
        expect("actual_gateway_revocation_keeps_deepseek",post("revoke",{"confirmRevoke":True},tag)[0],200)
        with admin() as db:expect("actual_shared_allocation_preserved",db.execute("SELECT allocation_minor FROM snapshot_v1.tenant_model_allocation WHERE tenant_id=%s",(TENANT,)).fetchone(),(7000,))
        expect("actual_deepseek_revoke",ds.handle(ctx,"revoke",{},binding).status,200)
        with admin() as db:
            expect("actual_no_active_provider_allocation_zero",db.execute("SELECT allocation_minor FROM snapshot_v1.tenant_model_allocation WHERE tenant_id=%s",(TENANT,)).fetchone(),(0,))
            expect("actual_no_provider_grant_or_dispatch",db.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(0,0))
        print(json.dumps({"passed":len(CHECKS),"failed":0,"checks":CHECKS,"actual_combined_pg16":True,"actual_strategy_openai_image":True,"actual_distinct_provider_mtls":True,"provider_calls":0,"external_calls":0,"real_customer":False,"production":False},sort_keys=True))
      finally:
        if relay is not None:relay.shutdown();relay.server_close()
        for name in (APP,DB):subprocess.run(["docker","rm","-f",name],capture_output=True,timeout=20)
        subprocess.run(["docker","network","rm",NET],capture_output=True,timeout=20)
        subprocess.run(["sudo","chown","-R",str(os.getuid())+":"+str(os.getgid()),str(private)],capture_output=True,timeout=20)
        private.chmod(0o700)
if __name__=="__main__":main()
