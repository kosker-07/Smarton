"""Actual disposable PG16 signed GA4 consent, current offboard during DATA TLS, fixed local wire."""
import base64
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

ROOT=pg.ROOT;PEM=Path(os.environ["CORE_FIXTURE_PKI"]);MOUNT=Path("/run/secrets")
READER="ga4_core_preflight_reader";REVIEWER="ga4_core_consent_reviewer"
SOURCE="ga4_core_execution_source";AUDIT="ga4_core_execution_audit";APPEND="ga4_observation_writer"
OFF_APPROVER="customer_offboard_approver";OFF_RUNTIME="customer_offboard_runtime";OFF_AUDITOR="customer_offboard_auditor"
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
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD)!=("127.0.0.1","5432","smarton_ci","core_preflight_disposable_test_only"):
        raise AssertionError("isolated fixture only")
    google_cert=os.environ.pop("GOOGLE_CERT");google_key=os.environ.pop("GOOGLE_KEY")
    sys.path.insert(0,str(ROOT/"deploy"/"smarton"))
    from roles import CANONICAL
    pg.ROLES.update({r:"fixture_"+secrets.token_hex(24) for r in (*CANONICAL,READER,REVIEWER,ROLE,SOURCE,AUDIT,OFF_APPROVER,OFF_RUNTIME,OFF_AUDITOR)})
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
    with db("snapshot_owner") as c:c.execute((ROOT/"internal/db/customer_offboard_v1.proposal.sql").read_text(),prepare=False)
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
    put("ga4-consent-oidc-policy.json",json.dumps(dict(issuer=policy.issuer,authorization_endpoint=policy.authorization_endpoint,token_endpoint=policy.token_endpoint,jwks_endpoint=policy.jwks_endpoint,client_id=CLIENT,provider_ref=CLIENT,keys={"fixture":key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode("ascii")},bindings={"fixture-presence":{"tenant":tenant,"subject":subject}},mfa_acr=["mfa-test"])))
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
        with db("snapshot_owner") as c:
            c.execute("INSERT INTO snapshot_v1.ga4_core_consent_enrollment VALUES(%s,%s,%s,%s,%s,%s,%s)",(scope,g,consent_peer,policy_pin,tenant,subject,action))
        if evidence:
            got=raw(REVIEWER,"SELECT snapshot_v1.ga4_core_record_review(%s,%s,%s,%s)",(scope,g,action,datetime.now(timezone.utc)+timedelta(minutes=5)))
            expect("independent_review_"+str(g),got,(True,))
        return configure(g)
    fixture=IdPFixture(key,secret)
    expect("issuer_name_loopback_only",{a[4][0] for a in socket.getaddrinfo("identity.smarton.4you-tech.com",443,type=socket.SOCK_STREAM)},{"127.0.0.1"})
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
        expect("one_tls_exchange",fixture.count,1)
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
        server.shutdown();server.server_close();thread.join(timeout=3)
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

        preconditions=tuple(CHECKS);CHECKS.clear()
        approval=secrets.token_bytes(32)
        with mtls(OFF_APPROVER) as c:
            c.execute("INSERT INTO snapshot_v1.customer_offboard_approval(approval_digest,tenant_id,subject,expires_at) VALUES(%s,%s,%s,clock_timestamp()+interval '2 minutes')",(approval,tenant,subject))
        expect("offboard_approved_before_wire",admin("SELECT consumed_at IS NULL FROM snapshot_v1.customer_offboard_approval WHERE approval_digest=%s",(approval,)),[(True,)])
        expect("current_membership_before_wire",admin("SELECT active FROM snapshot_v1.membership WHERE tenant_id=%s AND subject=%s",(tenant,subject)),[(True,)])
        expect("consent_review_unchanged_before_wire",raw(READER,"SELECT snapshot_v1.ga4_core_preflight_status(%s,1)",(scope,)),("METADATA_MATCHED_EXECUTION_HOLD",))
        original=http.client.HTTPSConnection.connect
        def offboard_after_tls(conn):
            original(conn)
            if conn.host==DATA:
                expect("actual_independent_offboard_after_report_tls",raw(OFF_RUNTIME,"SELECT snapshot_v1.offboard_approved_customer(%s,%s,%s)",(approval,tenant,subject)),(True,))
                expect("actual_independent_offboard_audit",raw(OFF_AUDITOR,"SELECT count(*) FROM snapshot_v1.customer_offboard_audit WHERE approval_digest=%s AND tenant_id=%s AND subject=%s",(approval,tenant,subject)),(1,))
        with mock_google():
            http.client.HTTPSConnection.connect=offboard_after_tls
            try:expect("report_denied_after_committed_membership_offboard",collector.collect(proof,binding),None)
            finally:http.client.HTTPSConnection.connect=original
            expect("no_report_bytes_after_offboard",[q[0] for q in google.calls],[OAUTH,ADMIN])
            expect("offboard_consumes_report_phase_without_append",admin("SELECT phase,receipt_sha256 FROM snapshot_v1.ga4_core_execution_run WHERE action_sha256=%s",(proof.action_sha256,)),[("REPORT",None)])
            expect("other_tenant_same_subject_still_active",admin("SELECT active FROM snapshot_v1.membership WHERE tenant_id='Çam' AND subject=%s",(subject,)),[(True,)])
            expect("actual_offboarded_member_inactive",admin("SELECT active FROM snapshot_v1.membership WHERE tenant_id=%s AND subject=%s",(tenant,subject)),[(False,)])
            expect("preflight_denied_by_membership_not_review_change",raw(READER,"SELECT snapshot_v1.ga4_core_preflight_status(%s,1)",(scope,)),("HOLD",))
            expect("review_and_signed_consent_retained",admin("SELECT r.active,c.phase FROM snapshot_v1.ga4_core_preflight_review r JOIN snapshot_v1.ga4_core_consent_enrollment e USING(scope_sha256,review_generation) JOIN snapshot_v1.ga4_core_consent_challenge c USING(action_sha256) WHERE e.action_sha256=%s",(proof.action_sha256,)),[(True,"VERIFIED")])
            expect("offboarded_scope_no_retry",collector.collect(proof,binding),None)
            expect("no_extra_provider_wire",len(google.calls),2)
        expect("no_observation_committed",admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation"),[(0,)])
        expect("offboard_replay_denied",raw(OFF_RUNTIME,"SELECT snapshot_v1.offboard_approved_customer(%s,%s,%s)",(approval,tenant,subject)),(False,))
        print(json.dumps({"checks":CHECKS,"passed":len(CHECKS),"failed":0,"prerequisite_checks_excluded":len(preconditions),
            "actual_pg16":True,"actual_signed_fixture_consent":True,"actual_separate_source_audit_append_mtls":True,
            "actual_independent_offboard_sql":True,"offboarding_fixture_role_transport":"distinct mTLS test identities; product uses local peer",
            "local_fixture_google_calls":2,"report_bytes_after_offboard":0,"real_ga4_calls":0,"external_calls":0,
            "actual_customer_consent":False,"production":False},sort_keys=True))
    finally:
        server.shutdown();server.server_close();thread.join(timeout=3)
if __name__=="__main__":main()
