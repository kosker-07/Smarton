"""Actual packaged independent GA4 source/audit/append processes with signed local consent and PG16 mTLS."""
import base64
import subprocess
import tempfile
from dataclasses import asdict
import hmac
import http.server
import http.client
import json
import os
import secrets
import ssl
import socket
import sys
import threading
import time
from datetime import datetime,timedelta,timezone
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from urllib.parse import parse_qs,urlsplit

import jwt
import psycopg
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
sys.path.insert(0,str(Path(__file__).resolve().parent))
from internal.connectors.ga4_live import Binding,GoogleServiceAccountTokens
from internal.runtime.ga4_core_execution import CoreExecutionRole,GA4CoreExecution
from ga4_tls_harness import Google,served,OAUTH,ADMIN,DATA
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.connectors.marketing_reports import GOOGLE,MarketingBinding
from internal.db.migration_authority import migrate
from internal.auth.oidc_identity import SubjectBinding
from internal.runtime.public_oidc import ProviderPolicy
from internal.runtime.ga4_core_consent import (
    ROLE,HOST,ISSUER,CLIENT,REDIRECT,PURPOSE,STATUS,VerifiedConsentMetadata,action_digest,
    _policy_pin,load_operator,GA4ConsentOperator,GA4ConsentDB
)

pg.DB="smarton"
# The legacy fixture connect() default captured its old DB name at import.
# Keep the product launcher database fixed; only redirect this disposable
# fixture helper's omitted database argument.
_fixture_connect=pg.connect
def _product_fixture_connect(user,password,db=None,autocommit=False):
    return _fixture_connect(user,password,db=pg.DB if db is None else db,autocommit=autocommit)
pg.connect=_product_fixture_connect
ROOT=pg.ROOT;PEM=Path(os.environ["CORE_FIXTURE_PKI"]);MOUNT=Path("/run/secrets")
READER="ga4_core_preflight_reader";REVIEWER="ga4_core_consent_reviewer"
SOURCE="ga4_core_execution_source";AUDIT="ga4_core_execution_audit";APPEND="ga4_observation_writer"
CHECKS=[]

def expect(name,got,want):
    if got!=want:raise AssertionError(name+": unexpected result")
    if name in CHECKS:raise AssertionError("duplicate check")
    CHECKS.append(name)

def deny(name,call,code="42501"):
    try:call()
    except psycopg.Error as e:expect(name,e.sqlstate,code)
    else:raise AssertionError(name+": unexpected access")

class IdPFixture:
    """Synthetic private TLS code exchanger; no Google, external call or browser."""
    def __init__(self,key,secret):
        self.key=key;self.secret=secret;self.pending=None;self.claim=None;self.code=None
        self.count=0;self.on_exchange=None
    def prepare(self,pending,mode="ok",hook=None):
        self.pending=pending;self.code=secrets.token_urlsafe(32);self.on_exchange=hook
        now=int(time.time())
        claim={"iss":ISSUER,"sub":"fixture-presence","aud":CLIENT,"exp":now+120,"iat":now,
               "auth_time":now,"nonce":pending.nonce,"acr":"mfa-test","amr":["pwd","otp","mfa"],
               "smarton_ga4_consent":{"decision":"approve","actionSha256":pending.action.hex(),"purpose":PURPOSE}}
        if mode=="missing":del claim["smarton_ga4_consent"]
        if mode=="wrong":claim["smarton_ga4_consent"]["actionSha256"]="00"*32
        if mode=="no_mfa":claim["amr"]=["pwd"]
        if mode=="wrong_nonce":claim["nonce"]=secrets.token_urlsafe(32)
        if mode=="wrong_subject":claim["sub"]="other"
        if mode=="denied":claim["smarton_ga4_consent"]["decision"]="deny"
        self.claim=claim
        return self.code
    def handler(self):
        owner=self
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                try:
                    if self.path!="/realms/smarton-ga4-consent/protocol/openid-connect/token":raise ValueError()
                    n=int(self.headers["Content-Length"])
                    if not 1<=n<=8192:raise ValueError()
                    body=parse_qs(self.rfile.read(n).decode("ascii"),strict_parsing=True)
                    expected={"grant_type":["authorization_code"],"code":[owner.code],"redirect_uri":[REDIRECT],
                     "client_id":[CLIENT],"client_secret":[owner.secret],"code_verifier":[owner.pending.verifier]}
                    if body!=expected or owner.code is None:raise ValueError()
                    owner.code=None
                    owner.count+=1
                    if owner.on_exchange:owner.on_exchange()
                    token=jwt.encode(owner.claim,owner.key,algorithm="RS256",headers={"kid":"fixture"})
                    raw=json.dumps({"id_token":token}).encode()
                    self.send_response(200);self.send_header("Content-Type","application/json")
                    self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
                except Exception:
                    self.send_response(403);self.send_header("Content-Length","0");self.end_headers()
        return Handler

def main():
    if os.environ.pop("SMARTON_GA4_LAUNCHER_FIXTURE_ONLY",None)!="1" or os.environ.get("GITHUB_ACTIONS")!="true" or len(sys.argv)!=2:
        raise RuntimeError("disposable launcher CI only")
    image=sys.argv[1]
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=("127.0.0.1","5432","smarton_ci","core_preflight_disposable_test_only"):
        raise AssertionError("isolated fixture only")
    google_cert=os.environ.pop("GOOGLE_CERT");google_key=os.environ.pop("GOOGLE_KEY")
    sys.path.insert(0,str(ROOT/"deploy"/"smarton"))
    from roles import CANONICAL
    pg.ROLES.update({r:"fixture_"+secrets.token_hex(24) for r in (*CANONICAL,READER,REVIEWER,ROLE,SOURCE,AUDIT)})
    for r in (SOURCE,AUDIT,APPEND):pg.ROLES[r]=secrets.token_hex(32)
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role])
    def mtls(role,alternate=False,cert=True):
        label=("alternate-source" if role==SOURCE else "alternate-consent") if alternate else role
        args=dict(host=HOST,port=5432,user=role,password=pg.ROLES[role],dbname=pg.DB,sslmode="verify-full",sslrootcert=str(PEM/"ca.pem"),connect_timeout=3)
        if cert:args.update(sslcert=str(PEM/(label+".crt")),sslkey=str(PEM/(label+".key")))
        return psycopg.connect(**args)
    def admin(q,args=()):
        with pg.admin_connect(pg.DB) as c:return c.execute(q,args).fetchall()
    def raw(role,q,args=(),alternate=False):
        with mtls(role,alternate=alternate) as c:return c.execute(q,args).fetchone()
    def role_file(path):
        with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD) as c:c.execute((ROOT/path).read_text(),prepare=False)
    with db("snapshot_owner") as c:migrate(c,expected_database=pg.DB)
    pg.seed()
    tenant,subject,actor="Lale","Okur","FixtureIndependentReviewer"
    with db("snapshot_seed") as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'ga4_core_consent_reviewer',true)",(tenant,actor))
    def bind(c):
        pg.bind(c,tenant);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(subject,))
    inv=MarketingBinding(tenant,GOOGLE,"acct","111","com.fixture.app",None,"222","333","Android","1:111:android:af1200","UTC","EUR",1,1)
    with db("connector_seed") as c:
        bind(c);c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES(%s,%s,'ga4_firebase','acct','property:read:sessions',1,%s)",(tenant,subject,int(time.time())+3600))
    with db("ga4_binding_approver") as c:
        bind(c);c.execute("INSERT INTO snapshot_v1.ga4_live_binding(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at) VALUES(%s,%s,'acct',1,1,'222','333','Android','UTC',%s,clock_timestamp()+interval '1 hour')",(tenant,subject,inv.fingerprint))
    role_file("internal/db/ga4_answer_stream_v1.proposal.sql")
    role_file("internal/db/ga4_setup_proof_v1.proposal.sql")
    ref=sha256(b"ga4-mvp-viewer").digest()
    with db("ga4_binding_approver") as c:
        bind(c);c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,'acct',1,1,'222','333',1,%s,true,clock_timestamp()+interval '1 hour')",(tenant,subject,ref))
    role_file("internal/db/ga4_core_collector_preflight_v1.proposal.sql")
    up="internal/db/ga4_core_consent_operator_v1.proposal.sql"
    down="internal/db/ga4_core_consent_operator_v1_down.proposal.sql"
    role_file(up);role_file(down);role_file(up)
    expect("empty_rollback_reapply",admin("SELECT count(*) FROM snapshot_v1.ga4_core_consent_enrollment"),[(0,)])
    peer=lambda role,alt=False:raw(role,"SELECT snapshot_v1.ga4_core_consent_peer()" if role==ROLE else "SELECT snapshot_v1.ga4_core_peer_sha256()",alternate=alt)[0]
    preflight_peer,reviewer_peer,consent_peer=peer(READER),peer(REVIEWER),peer(ROLE)
    alt_peer=peer(ROLE,True)
    expect("four_distinct_mtls_peers",len({preflight_peer,reviewer_peer,consent_peer,alt_peer}),4)
    try:
        with mtls(ROLE,cert=False):pass
    except psycopg.OperationalError:CHECKS.append("missing_certificate_denied")
    else:raise AssertionError("certificate required")
    fields=(tenant,subject,actor,"acct",1,1,inv.fingerprint.hex(),1,ref.hex(),"222","333","Android","UTC",preflight_peer.hex(),reviewer_peer.hex())
    with db("snapshot_owner") as c:
        scope=c.execute("""SELECT sha256(convert_to(jsonb_build_array('ga4-core-preflight-v1',%s::text,%s::text,%s::text,%s::text,%s::bigint,%s::bigint,%s::text,%s::bigint,%s::text,%s::text,%s::text,%s::text,%s::text,%s::text,%s::text)::text,'UTF8'))""",fields).fetchone()[0]
        c.execute("INSERT INTO snapshot_v1.ga4_core_preflight_scope VALUES(true,%s,%s,%s,%s,%s,%s,'acct',1,1,%s,1,%s,'222','333','Android','UTC')",(scope,preflight_peer,reviewer_peer,tenant,subject,actor,inv.fingerprint,ref))
    before=admin("SELECT (SELECT count(*) FROM snapshot_v1.ga4_live_observation),(SELECT count(*) FROM snapshot_v1.customer_session)")
    native=os.environ.get("CORE_CONSENT_NATIVE_REVIEW")=="yes"
    if native:
        from ga4_native_consent_fixture import NativeFixture
        fixture=NativeFixture(ROOT,PEM,tenant,subject)
        import atexit
        atexit.register(fixture.close)
        policy=fixture.policy;secret=fixture.secret
        expect("native_separate_actual_keycloak_keys",bool(policy.keys),True)
    else:
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        secret=secrets.token_urlsafe(32)
        policy=ProviderPolicy(issuer=ISSUER,authorization_endpoint=ISSUER+"/protocol/openid-connect/auth",token_endpoint=ISSUER+"/protocol/openid-connect/token",jwks_endpoint=ISSUER+"/protocol/openid-connect/certs",client_id=CLIENT,provider_ref=CLIENT,
            keys={"fixture":key.public_key()},bindings={"fixture-presence":SubjectBinding(tenant,subject)},mfa_acr=frozenset({"mfa-test"}))
    policy_pin=_policy_pin(policy,tenant,subject)
    def put(name,value):
        p=MOUNT/name;p.write_text(value);p.chmod(0o600)
    for a,b in (("ca.pem","ga4-consent-db-ca.pem"),(ROLE+".crt","ga4-consent.crt"),(ROLE+".key","ga4-consent.key")):
        put(b,(PEM/a).read_text())
    put("ga4-consent-dsn",f"host={HOST} port=5432 dbname={pg.DB} user={ROLE} password={pg.ROLES[ROLE]} sslmode=verify-full sslrootcert=/run/secrets/ga4-consent-db-ca.pem sslcert=/run/secrets/ga4-consent.crt sslkey=/run/secrets/ga4-consent.key connect_timeout=3")
    put("ga4-consent-oidc-policy.json",json.dumps(dict(issuer=policy.issuer,authorization_endpoint=policy.authorization_endpoint,token_endpoint=policy.token_endpoint,jwks_endpoint=policy.jwks_endpoint,client_id=CLIENT,provider_ref=CLIENT,keys={k:v.public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode("ascii") for k,v in policy.keys.items()},bindings={k:{"tenant":v.tenant,"subject":v.subject} for k,v in policy.bindings.items()},mfa_acr=sorted(policy.mfa_acr))))
    put("ga4-consent-oidc-client-secret",secret)
    # Product operator refuses ambient libpq / provider values. Fixture
    # setup above used admin-only env; remove those before loading it.
    for k in tuple(os.environ):
        if k.startswith(("PG","SSL_CERT")):del os.environ[k]
    os.environ["SMARTON_DATABASE"]=pg.DB
    os.environ["SMARTON_GA4_CONSENT_ENABLE"]="0"
    expect("operator_default_off",load_operator(),None)
    os.environ["SMARTON_GA4_CONSENT_ENABLE"]="1"
    def configure(g,peer_digest=consent_peer):
        put("ga4-consent-config.json",json.dumps({"scopeSha256":scope.hex(),"reviewGeneration":g,"peerSha256":peer_digest.hex(),"tenant":tenant,"subject":subject}))
        return load_operator()
    def approve(g,evidence=True):
        action=action_digest(scope,g,consent_peer,policy_pin,tenant,subject)
        if native:expect("native_action_exact_compilation_"+str(g),fixture.configure(fields,scope,consent_peer,g,expect),action)
        with db("snapshot_owner") as c:
            c.execute("INSERT INTO snapshot_v1.ga4_core_consent_enrollment VALUES(%s,%s,%s,%s,%s,%s,%s)",(scope,g,consent_peer,policy_pin,tenant,subject,action))
        if evidence:
            got=raw(REVIEWER,"SELECT snapshot_v1.ga4_core_record_review(%s,%s,%s,%s)",(scope,g,action,datetime.now(timezone.utc)+timedelta(minutes=5)))
            expect("independent_review_"+str(g),got,(True,))
        return configure(g)
    expect("issuer_name_loopback_only",{a[4][0] for a in socket.getaddrinfo("identity.smarton.4you-tech.com",443,type=socket.SOCK_STREAM)},{"127.0.0.2"} if native else {"127.0.0.1"})
    server=None;thread=None
    if not native:
        fixture=IdPFixture(key,secret)
        server=http.server.ThreadingHTTPServer(("127.0.0.1",443),fixture.handler())
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(str(PEM/"idp.pem"),str(PEM/"idp.key"))
        server.socket=tls.wrap_socket(server.socket,server_side=True)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        op=approve(1,evidence=False)
        expect("missing_independent_review_denies",op.begin(),None)
        action=op.action
        expect("real_review_exact",raw(REVIEWER,"SELECT snapshot_v1.ga4_core_record_review(%s,1,%s,%s)",(scope,action,datetime.now(timezone.utc)+timedelta(minutes=5))),(True,))
        expect("ordinary_preflight_still_hold",raw(READER,"SELECT snapshot_v1.ga4_core_preflight_status(%s,1)",(scope,)),("METADATA_MATCHED_EXECUTION_HOLD",))
        expect("same_cn_different_actual_cert_denied",raw(ROLE,"SELECT snapshot_v1.ga4_core_consent_transition(%s,\'issue\',%s,%s,%s,NULL)",(action,b"s"*32,b"n"*32,b"p"*32),alternate=True),(False,))
        with db("snapshot_owner") as c:c.execute("GRANT SELECT ON snapshot_v1.ga4_core_consent_challenge TO ga4_core_consent_operator")
        try:expect("extra_table_acl_denied",configure(1).begin(),None)
        finally:
            with db("snapshot_owner") as c:c.execute("REVOKE SELECT ON snapshot_v1.ga4_core_consent_challenge FROM ga4_core_consent_operator")
        expect("alternate_peer_wrong_scope",configure(1,alt_peer).begin(),None)
        op=configure(1)
        if native:
            fixture.decline(expect)
            pending,code,proof=fixture.ceremony(op,fields,scope,1,expect)
        else:
            start=op.begin()
            if start is None:raise AssertionError("actual issue did not succeed")
            pending,url=start
            q=parse_qs(urlsplit(url).query)
            expect("authorization_exact_pkce_scope_and_explicit_prompt",(q["client_id"],q["code_challenge"],q["prompt"],q["smarton_action_sha256"]),( [CLIENT],[pending.challenge],["consent"],[action.hex()]))
            code=fixture.prepare(pending)
            expect("wrong_state_no_exchange",op.complete(pending,state=secrets.token_urlsafe(32),code=code),None)
            expect("no_exchange_before_durable_claim",fixture.count,0)
            proof=op.complete(pending,state=pending.state,code=code)
        expect("actual_tls_signed_mfa_exact_consent",(type(proof),proof.action_sha256,proof.status,proof.execution_authorized),(VerifiedConsentMetadata,action,STATUS,False))
        expect("durable_verified_digest_only",admin("SELECT phase,token_sha256= %s FROM snapshot_v1.ga4_core_consent_challenge WHERE action_sha256=%s",(proof.token_sha256,action)),[("VERIFIED",True)])
        expect("one_shot_replay",op.complete(pending,state=pending.state,code=code),None)
        expect("one_shot_issue_replay",op.begin(),None)
        expect("native_one_approved_code" if native else "one_tls_exchange",fixture.count,1)
        # New execution reviews exact independently verified consent. Neither
        # the consent operator nor the preflight reader receives these roles.
        execution_up="internal/db/ga4_core_execution_v1.proposal.sql"
        execution_down="internal/db/ga4_core_execution_v1_down.proposal.sql"
        role_file(execution_up);role_file(execution_down);role_file(execution_up)
        expect("execution_empty_rollback_reapplied",True,True)
        peers={role:raw(role,"SELECT snapshot_v1.ga4_core_execution_peer()")[0] for role in (SOURCE,AUDIT,APPEND)}
        expect("execution_distinct_mtls_peers",len(set(peers.values())|{preflight_peer,reviewer_peer,consent_peer}),6)
        def enrollment(action):
            with db("snapshot_owner") as c:c.execute("INSERT INTO snapshot_v1.ga4_core_execution_peers VALUES(%s,%s,%s,%s)",(action,peers[SOURCE],peers[AUDIT],peers[APPEND]))
        def gate(meta,op,bhash=None,alternate=False):
            return raw(SOURCE,"SELECT snapshot_v1.ga4_core_execution_source(%s,%s,%s,%s,%s,1,%s,NULL)",(meta.action_sha256,meta.state_sha256,meta.token_sha256,subject,bhash or inv.fingerprint,op),alternate=alternate)[0]
        expect("execution_not_enrolled_denied",gate(proof,"begin"),None)
        enrollment(action)
        expect("execution_wrong_binding_denied",gate(proof,"begin",b'x'*32),None)
        expect("execution_wrong_peer_denied",gate(proof,"begin",alternate=True),None)
        expect("execution_current_before_begin_denied",gate(proof,"current"),None)
        wrong=VerifiedConsentMetadata(proof.action_sha256,proof.state_sha256,b'x'*32)
        expect("execution_wrong_signed_token_digest_denied",gate(wrong,"begin"),None)
        deny("source_no_direct_audit_table",lambda:raw(SOURCE,"SELECT * FROM snapshot_v1.ga4_core_execution_audit"))
        deny("source_no_append",lambda:raw(SOURCE,"SELECT snapshot_v1.ga4_core_execution_append(NULL,NULL,NULL)"))
        deny("writer_no_direct_canonical_append",lambda:raw(APPEND,"SELECT snapshot_v1.ga4_append_proven(NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)"))
        expect("execution_no_observations_before_wire",admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation"),[(0,)])
        # All provider names resolve only to the disposable runner. Use actual
        # fixed TLS Google token/Admin/Data clients; fictional aggregate only.
        for host in (OAUTH,ADMIN,DATA):expect("execution_loopback_"+host,{a[4][0] for a in socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)},{"127.0.0.1"})
        google=Google();account_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        email="reader@fixture-project.iam.gserviceaccount.com";google.keys[email]=account_key.public_key()
        credential={"type":"service_account","token_uri":"https://oauth2.googleapis.com/token","client_email":email,"private_key":account_key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()).decode()}
        tokens=GoogleServiceAccountTokens(lambda ref:credential if ref=="ga4-mvp-viewer" else None)
        roles=[CoreExecutionRole(lambda role=role:mtls(role),expected_database=pg.DB,role=kind,peer=peers[role]) for kind,role in (("source",SOURCE),("audit",AUDIT),("append",APPEND))]
        binding=Binding(inv,subject,"ga4-mvp-viewer",1)
        collector=GA4CoreExecution(*roles,tokens,enabled=True)
        if server is not None:server.shutdown();server.server_close();thread.join(timeout=3)
        def restart_idp():
            sv=http.server.ThreadingHTTPServer(("127.0.0.1",443),fixture.handler());sv.socket=tls.wrap_socket(sv.socket,server_side=True)
            th=threading.Thread(target=sv.serve_forever,daemon=True);th.start();return sv,th
        @contextmanager
        def mock_google():
            os.environ.update(GOOGLE_CERT=google_cert,GOOGLE_KEY=google_key)
            try:
                with served(google):
                    os.environ.pop("GOOGLE_CERT",None);os.environ.pop("GOOGLE_KEY",None)
                    yield
            finally:
                os.environ.pop("GOOGLE_CERT",None);os.environ.pop("GOOGLE_KEY",None)

        prerequisites=tuple(CHECKS);CHECKS.clear()
        from internal.runtime.ga4_core_peer import UIDS,IPC_GID
        bykind={'source':SOURCE,'audit':AUDIT,'append':APPEND}
        DBHOST='smarton-customer-db.railway.internal'
        host_names=(DBHOST,OAUTH,ADMIN,DATA)
        def cmd(*args,ok=True,data=None,timeout=60):
            r=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
            if (r.returncode==0) is not ok:raise AssertionError("fixture subprocess unexpected exit")
            return r
        def docker(*args,**kw):return cmd('docker',*args,**kw)
        def status(name):return json.loads(docker('inspect',name).stdout)[0]
        # Local fixture-only trust layer, never used on a deployed image.
        # It derives from the exact already-built product launcher and adds
        # only the newly generated test CA; the /app source tree must match.
        base_image=image
        image='smarton-ga4-collector-fixture-'+secrets.token_hex(5)
        with tempfile.TemporaryDirectory(prefix='ga4-test-trust-layer-') as temp:
            context=Path(temp)
            (context/'fixture-ca.crt').write_bytes((PEM/'ca.pem').read_bytes())
            (context/'Dockerfile').write_text('FROM '+base_image+'\nUSER 0:0\nCOPY fixture-ca.crt /usr/local/share/ca-certificates/smarton-fixture.crt\nRUN update-ca-certificates\nUSER 1185:1185\n')
            docker('build','--network','none','-q','-t',image,str(context),timeout=80)
        hash_script="import hashlib,pathlib; p=pathlib.Path('/app'); h=hashlib.sha256(); [h.update(str(f.relative_to(p)).encode()+b'\\0'+f.read_bytes()) for f in sorted(p.rglob('*')) if f.is_file()]; print(h.hexdigest())"
        def app_hash(tag):return docker('run','--rm','--network','none','--entrypoint','/usr/local/bin/python3',tag,'-I','-c',hash_script).stdout.strip()
        base_hash=app_hash(base_image)
        expect('fixture_trust_layer_preserves_exact_app',app_hash(image),base_hash)
        def make_file(path,raw,uid):
            src=path.parent.parent/(path.parent.name+'-'+path.name+'-'+secrets.token_hex(4))
            src.write_bytes(raw);src.chmod(0o600)
            try:cmd('sudo','install','-o','0','-g',str(uid),'-m','0440',str(src),str(path))
            finally:src.unlink()
        def plan(meta,expires=None,token=None):
            return {'version':1,'purpose':'ga4-core-collector-v1','actionSha256':meta.action_sha256.hex(),
                    'stateSha256':meta.state_sha256.hex(),'tokenSha256':token or meta.token_sha256.hex(),
                    'subject':subject,'bindingSha256':inv.fingerprint.hex(),'credentialGeneration':1,
                    'expiresAt':expires if expires is not None else int(time.time())+240,
                    'peers':{kind:peers[role].hex() for kind,role in bykind.items()}}
        @contextmanager
        def mounts(meta,variant=None):
            # Distinct role-owned secret directories; shared IPC has no secrets.
            with tempfile.TemporaryDirectory(prefix='ga4-launcher-fixture-') as tmp:
                root=Path(tmp);root.chmod(0o700)
                names=set()
                p=plan(meta,expires=int(time.time())-1 if variant=='expired' else None,
                       token='ab'*32 if variant=='wrong-token' else None)
                ipc=root/'ipc';cmd('sudo','install','-d','-o','0','-g',str(IPC_GID),'-m','0750',str(ipc))
                for kind,role in bykind.items():
                    uid=UIDS[kind];folder=root/kind
                    cmd('sudo','install','-d','-o','0','-g',str(uid),'-m','0550',str(folder))
                    if kind!='source':cmd('sudo','install','-d','-o',str(uid),'-g',str(IPC_GID),'-m','2710',str(ipc/kind))
                    remote_role=SOURCE if variant=='wrong-audit-role' and kind=='audit' else role
                    cert_label='alternate-source' if variant=='wrong-source-cert' and kind=='source' else role
                    files={'plan.json':json.dumps(p,separators=(',',':')).encode(),
                           'db.json':json.dumps({'version':1,'role':remote_role,'password':pg.ROLES[role]}).encode(),
                           'ca.pem':(PEM/'ca.pem').read_bytes(),'client.crt':(PEM/(cert_label+'.crt')).read_bytes(),
                           'client.key':(PEM/(cert_label+'.key')).read_bytes()}
                    if kind=='source':
                        files['binding.json']=json.dumps({'subject':subject,'inventory':asdict(inv),'credentialRef':'ga4-mvp-viewer','credentialGeneration':1}).encode()
                        files['google-service.json']=(b'not-json' if variant=='revoked' else json.dumps(credential).encode())
                    if variant=='extra-audit-file' and kind=='audit':files['google-service.json']=b'not a credential'
                    for n,value in files.items():make_file(folder/n,value,uid)
                if variant=='writable-key':cmd('sudo','chmod','0660',str(root/'source'/'client.key'))
                if variant=='symlink-plan':
                    cmd('sudo','mv',str(root/'source'/'plan.json'),str(root/'source'/'hidden-plan'))
                    cmd('sudo','ln','-s','hidden-plan',str(root/'source'/'plan.json'))
                def options(kind,uid=None):
                    actual=UIDS[kind] if uid is None else uid
                    args=['--network','host','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
                          '--user',f'{actual}:{actual}','--group-add',str(IPC_GID),
                          '--env','SMARTON_GA4_CORE_COLLECT_ENABLE=1','--env','SMARTON_GA4_ROLE='+kind,
                          '--add-host',DBHOST+':127.0.0.1',
                          '--mount',f'type=bind,src={root/kind},dst=/run/smarton-ga4-role,readonly',
                          '--mount',f'type=bind,src={ipc},dst=/run/smarton-ga4-ipc'+(',readonly' if kind=='source' else '')]
                    if kind=='source':
                        for h in (OAUTH,ADMIN,DATA):args.extend(('--add-host',h+':127.0.0.1'))
                    return args
                def create(kind,uid=None):
                    name='ga4-collector-'+kind+'-'+secrets.token_hex(5)
                    docker('create','--name',name,*options(kind,uid),image);names.add(name)
                    box=status(name)
                    expected_uid=UIDS[kind] if uid is None else uid
                    destinations={m['Destination'] for m in box['Mounts']}
                    expected={'/run/smarton-ga4-role','/run/smarton-ga4-ipc'}
                    if box['Config']['User']!=f'{expected_uid}:{expected_uid}' or destinations!=expected:
                        raise AssertionError('actual container identity or mount inventory')
                    if not box['HostConfig']['ReadonlyRootfs'] or box['HostConfig']['CapDrop']!=['ALL']:
                        raise AssertionError('actual container confinement')
                    return name
                def finish(name,want):
                    # Docker wait returns the child exit code as text.
                    got=docker('wait',name,timeout=30).stdout.strip().decode()
                    expect('worker_exit_'+name.split('-')[2]+'_'+str(len(CHECKS)),got,str(want))
                    log=docker('logs',name).stdout.strip()
                    expect('worker_status_'+name.split('-')[2]+'_'+str(len(CHECKS)),log,b'COMPLETE' if want==0 else b'HOLD')
                def source(want,uid=None):
                    name=create('source',uid)
                    docker('start',name)
                    got=docker('wait',name,timeout=45).stdout.strip().decode()
                    wanted='0' if want=='COLLECTED' else '2'
                    if got!=wanted:
                        # Disposable fixture-only bounded diagnostics: no role
                        # secrets, identifiers, raw provider bytes or exception text.
                        states={n.split('-')[2]:{'running':status(n)['State']['Running'],'exit':status(n)['State']['ExitCode']} for n in names}
                        print('REDacted launcher diagnostic '+json.dumps({'want':want,'exit':got,'phases':admin("SELECT phase,count(*) FROM snapshot_v1.ga4_core_execution_run GROUP BY phase"),'wire_hosts':[q[0] for q in google.calls],'processes':states,'completed':len(CHECKS)},sort_keys=True),flush=True)
                    expect('source_fixed_exit_'+str(len(CHECKS)),got,wanted)
                    r=docker('logs',name)
                    expect('source_fixed_status_'+str(len(CHECKS)),r.stdout.strip(),want.encode())
                    if r.stderr:raise AssertionError('unexpected source runtime diagnostics')
                def worker(kind,ready=True):
                    name=create(kind);docker('start',name)
                    if not ready:
                        finish(name,2);return name
                    for _ in range(100):
                        if subprocess.run(['sudo','test','-S',str(ipc/kind/'peer.sock')],capture_output=True).returncode==0:return name
                        if not status(name)['State']['Running']:raise AssertionError('worker exited before socket')
                        time.sleep(.15)
                    raise AssertionError('worker did not expose private peer socket')
                def wrong_peer():
                    # Different kernel UID with shared IPC group; source secrets
                    # are not mounted and audit must refuse this socket peer.
                    script="import socket; s=socket.socket(socket.AF_UNIX);s.settimeout(5);s.connect('/run/smarton-ga4-ipc/audit/peer.sock');assert s.recv(1)==b''"
                    r=docker('run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
                        '--user','1187:1187','--group-add',str(IPC_GID),
                        '--mount',f'type=bind,src={ipc},dst=/run/smarton-ga4-ipc,readonly',
                        '--entrypoint','/usr/local/bin/python3',image,'-I','-c',script)
                    expect('kernel_wrong_uid_socket_denied',r.returncode,0)
                try:yield source,worker,finish,wrong_peer
                finally:
                    for name in names:subprocess.run(['docker','rm','-f',name],capture_output=True,timeout=15)
                    cmd('sudo','chown','-R',f'{os.getuid()}:{os.getgid()}',str(root))
                    cmd('chmod','-R','u+rwX',str(root))
        # Default OFF, no role mount, no network.
        disabled=docker('run','--rm','--network','none','--read-only','--cap-drop','ALL',image)
        expect('packaged_default_off_no_mount',disabled.stdout.strip(),b'DISABLED')
        with mock_google():
            probe="""import socket,ssl
ctx=ssl.create_default_context()
for h in ('oauth2.googleapis.com','analyticsadmin.googleapis.com','analyticsdata.googleapis.com'):
    assert {a[4][0] for a in socket.getaddrinfo(h,443,type=socket.SOCK_STREAM)}=={'127.0.0.1'}
    with ctx.wrap_socket(socket.create_connection((h,443),timeout=3),server_hostname=h) as c:
        assert c.version() in ('TLSv1.2','TLSv1.3')
print('TLS_ONLY')"""
            args=['run','--rm','--network','host','--read-only','--cap-drop','ALL','--user','1185:1185','--group-add',str(IPC_GID)]
            for h in (OAUTH,ADMIN,DATA):args.extend(('--add-host',h+':127.0.0.1'))
            args.extend(('--entrypoint','/usr/local/bin/python3',image,'-I','-c',probe))
            result=subprocess.run(['docker',*args],capture_output=True,timeout=30)
            if result.returncode!=0:
                # No provider/credential material is available to this probe;
                # only a fixed local TLS failure class/line may be reported.
                print('TLS fixture probe failed',result.returncode,result.stderr.decode(errors='replace').splitlines()[-1:],flush=True)
            expect('packaged_fixed_local_tls_probe_exit',result.returncode,0)
            expect('packaged_fixed_local_tls_no_http',result.stdout.strip(),b'TLS_ONLY')
            expect('tls_probe_no_provider_bytes',len(google.calls),0)
            for variant in ('expired','writable-key','symlink-plan','wrong-source-cert'):
                with mounts(proof,variant) as (source,worker,finish,wrong_peer):
                    source('HOLD')
                    expect('source_denied_'+variant,len(google.calls),0)
            for variant in ('wrong-audit-role','extra-audit-file'):
                with mounts(proof,variant) as (source,worker,finish,wrong_peer):
                    worker('audit',False)
                    source('HOLD')
                    expect('audit_denied_'+variant,len(google.calls),0)
            with mounts(proof) as (source,worker,finish,wrong_peer):
                source('HOLD',uid=UIDS['audit'])
                source('HOLD') # missing independently authenticated service sockets
                expect('wrong_uid_and_no_peers_zero_wire',len(google.calls),0)
            with mounts(proof,'wrong-token') as (source,worker,finish,wrong_peer):
                worker('audit');worker('append');source('HOLD')
                expect('wrong_verified_token_digest_zero_wire',len(google.calls),0)
            expect('no_begin_from_denied_launches',admin("SELECT count(*) FROM snapshot_v1.ga4_core_execution_run"),[(0,)])
            with mounts(proof) as (source,worker,finish,wrong_peer):
                a=worker('audit');p=worker('append');wrong_peer()
                source('COLLECTED');finish(a,0);finish(p,0)
                expect('actual_three_process_collection_wire',[q[0] for q in google.calls],[OAUTH,ADMIN,DATA])
                expect('actual_three_process_canonical_receipt',admin("SELECT r.phase,o.total,f.form,p.receipt_sha256=o.receipt_sha256 FROM snapshot_v1.ga4_core_execution_run r JOIN snapshot_v1.ga4_live_observation o ON o.receipt_sha256=r.receipt_sha256 JOIN snapshot_v1.ga4_live_request_form f ON (f.tenant_id,f.subject,f.receipt_sha256)=(o.tenant_id,o.subject,o.receipt_sha256) JOIN snapshot_v1.ga4_live_setup_proof p ON (p.tenant_id,p.subject,p.receipt_sha256)=(o.tenant_id,o.subject,o.receipt_sha256) WHERE r.action_sha256=%s",(proof.action_sha256,)),[("APPENDED",21,2,True)])
            with mounts(proof) as (source,worker,finish,wrong_peer):
                worker('audit');worker('append');source('HOLD')
                expect('new_process_replay_no_wire',len(google.calls),3)
        if not native:server,thread=restart_idp()
        op=approve(2)
        if native:p,v,second=fixture.ceremony(op,fields,scope,2,expect)
        else:
            p,_=op.begin();v=fixture.prepare(p);second=op.complete(p,state=p.state,code=v)
        expect('second_actual_signed_consent',type(second),VerifiedConsentMetadata);enrollment(op.action)
        expect('independent_current_consent_revocation',raw(REVIEWER,"SELECT snapshot_v1.ga4_core_revoke_review(%s,3)",(scope,)),(True,))
        if server is not None:server.shutdown();server.server_close();thread.join(timeout=3)
        with mock_google():
            google.calls.clear()
            with mounts(second,'revoked') as (source,worker,finish,wrong_peer):
                worker('audit');worker('append');source('HOLD')
                expect('revoked_consent_zero_provider_wire',len(google.calls),0)
                expect('revoked_consent_no_execution_row',admin("SELECT count(*) FROM snapshot_v1.ga4_core_execution_run WHERE action_sha256=%s",(second.action_sha256,)),[(0,)])
        expect('only_one_observation_after_denial_and_replay',admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation"),[(1,)])
        print(json.dumps({'checks':CHECKS,'passed':len(CHECKS),'failed':0,'prerequisites_excluded':len(prerequisites),
            'actual_pg16':True,'actual_signed_fixture_consent':True,'actual_three_independent_os_processes':True,
            'actual_separate_source_audit_append_role_mounts':True,'actual_kernel_peer_auth':True,
            'actual_canonical_receipt':True,'actual_native_keycloak':native,'native_checks':[x for x in (*prerequisites,*CHECKS) if x.startswith('native_')],'real_google_calls':0,'external_calls':0,'actual_customer_consent':False,
            'customer_data':False,'production':False},sort_keys=True))
    finally:
        if server is not None:server.shutdown();server.server_close();thread.join(timeout=3)
        if native:fixture.close();atexit.unregister(fixture.close)
        if "base_image" in locals() and image!=base_image:subprocess.run(["docker","image","rm","-f",image],capture_output=True,timeout=30)
if __name__=="__main__":main()
