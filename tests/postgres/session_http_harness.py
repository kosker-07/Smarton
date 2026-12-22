"""Real disposable PostgreSQL and local HTTPS cookie bridge, no actual IdP calls."""
import http.client,ipaddress,json,os,secrets,ssl,sys,time
from datetime import datetime,timezone,timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import quote
from wsgiref.simple_server import make_server,WSGIRequestHandler
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_callback import AuthorizationCoordinator,ExchangeResult
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.db.migration_authority import migrate,_PLAN
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity
from unittest.mock import patch
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.session_http import SessionCookieBridge,SESSION_COOKIE
from internal.recovery.quarantine import RecoveryQuarantine


class TLSQuiet(WSGIRequestHandler):
    def log_message(self,*_):pass
    def get_environ(self):
        env=super().get_environ();env["HTTPS"]="on";return env


def pem_files(directory):
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"127.0.0.1")])
    now=datetime.now(timezone.utc)
    cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(
        x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(minutes=10)).add_extension(
        x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False).sign(key,hashes.SHA256())
    certfile=Path(directory)/"cert.pem";keyfile=Path(directory)/"key.pem"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return str(certfile),str(keyfile)


def main():
    pg.ROLES.update({r:"fixture_"+r for r in (
        "queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
        "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review",
        "budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime",
        "artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor")})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role])
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    # Run the exact pinned 002–009 plan first; 010 only appends to historical
    # authority logic, then prove old ledger and sessions persist through upgrade.
    with patch("internal.db.migration_authority._PLAN",_PLAN[:-2]):
        with db("snapshot_owner") as conn:
            versions=migrate(conn,expected_database=pg.DB)["applied"]
            historical=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    expect("canonical_prior_009",versions[-1],"009_artifact_receipts")
    pg.seed()
    prior=PostgresSessionAuthority(lambda:db("session_resolver"),lambda:db("session_issuer"),
                                   lambda:db("session_revoker"),expected_database=pg.DB)
    historical_token=prior.issue(VerifiedIdentity("Lale","Okur",True))
    expect("prior_session_issued",type(historical_token) is str,True)
    with patch("internal.db.migration_authority._PLAN",_PLAN[:-1]):
        with db("snapshot_owner") as conn:
            expect("upgrade_only_010",migrate(conn,expected_database=pg.DB)["applied"],["010_session_digest_revoke"])
            ledger_010=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
            expect("prior_ledger_preserved",ledger_010[:-1],historical)
    expect("prior_session_preserved_at_010",prior.verify(historical_token) is not None,True)
    with db("snapshot_owner") as conn:
        expect("upgrade_only_011",migrate(conn,expected_database=pg.DB)["applied"],["011_recovery_quarantine"])
        expect("prior_010_ledger_preserved",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:-1],ledger_010)
    with db("snapshot_owner") as conn:
        expect("canonical_011_idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    expect("prior_session_preserved",prior.verify(historical_token) is not None,True)
    expect("prior_session_digest_revocation",prior.revoke_token(historical_token),True)
    expect("prior_session_denied",prior.verify(historical_token),None)
    with db("snapshot_seed") as conn:
        pg.bind(conn,"Lale")
        conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES ('Lale','Okur',true,statement_timestamp()+interval '1 hour')")
    with TemporaryDirectory() as directory:
        cert,keyfile=pem_files(directory)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,keyfile)
        client_tls=ssl.create_default_context(cafile=cert)
        # Test-only route closes over server-produced callback result; no such
        # route exists in shipping bridge, runtime or launcher.
        pending=[None];bridge_ref=[]
        def fixture_app(env,start):
            bridge=bridge_ref[0]
            if env.get("PATH_INFO")=="/__fixture_callback":
                result=pending.pop() if pending else None
                return bridge.complete_callback(result,env,start)
            return bridge(env,start)
        with make_server("127.0.0.1",0,fixture_app,handler_class=TLSQuiet) as server:
            server.socket=tls.wrap_socket(server.socket,server_side=True)
            origin="https://127.0.0.1:"+str(server.server_port)
            signing=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            issuer="https://fixture-idp.example.invalid";audience="smarton-fixture"
            policy=dict(issuer=issuer,audience=audience,keys={"fixture":signing.public_key()},
                bindings={"ext-lale":SubjectBinding("Lale","Okur")},mfa_acr={"fixture:mfa"})
            def factory(role):return lambda:db(role)
            active=[True]
            verifier=OIDCIdentityVerifier(**policy,redeem_nonce=lambda _:False)
            runtime=CustomerRuntime(ConnectionFactories(**{r:factory(r) for r in ConnectionFactories.__dataclass_fields__}),
                expected_database=pg.DB,allowed_origin=origin,identity_provider_ready=lambda:active[0],
                oidc_verifier=verifier,snapshot_clock=lambda:1000)
            bridge=SessionCookieBridge(runtime,origin=origin,enabled=lambda:active[0],view_key=secrets.token_bytes(32));bridge_ref.append(bridge)
            store=PostgresAuthorizationChallenges(factory("oidc_challenge_runtime"),expected_database=pg.DB)
            signed_nonce=[];exchange_calls=[]
            def exchange(req):
                exchange_calls.append("fixture")
                expect("fixture_exact_redirect",req.redirect_uri,origin+"/oidc/callback")
                expect("fixture_code",req.code,"synthetic-code")
                now=int(time.time())
                token=jwt.encode(dict(iss=issuer,aud=audience,sub="ext-lale",nonce=signed_nonce[-1],
                    iat=now-1,auth_time=now-2,exp=now+120,acr="fixture:mfa",amr=["pwd","mfa"]),
                    signing,algorithm="RS256",headers={"kid":"fixture"})
                return ExchangeResult(token)
            coordinator=AuthorizationCoordinator(store,cookie_key=secrets.token_bytes(32),origin=origin,
                callback_path="/oidc/callback",provider_ref="fixture",**policy,exchange=exchange,
                issue_session=runtime._authority.issue)
            binding=secrets.token_urlsafe(32);authorization=coordinator.begin(browser_binding=binding,request_origin=origin)
            expect("actual_start",authorization is not None,True);signed_nonce.append(authorization.nonce)
            args=dict(browser_binding=binding,request_origin=origin,cookie_value=authorization.set_cookie.split(";",1)[0].split("=",1)[1],
                      state=authorization.state,code="synthetic-code")
            result=coordinator.callback(**args)
            expect("actual_callback_session",type(result.session_token) is str,True)
            expect("callback_replay_denied",coordinator.callback(**args).session_token,None)
            expect("single_fixture_exchange",exchange_calls,["fixture"])
            pending[0]=result
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def request(method,path,cookie=None,body=None,extra=None):
                h=dict(extra or {})
                if cookie is not None:h["Cookie"]=cookie
                if body is not None:h["Content-Type"]="application/json"
                client=http.client.HTTPSConnection("127.0.0.1",server.server_port,timeout=10,context=client_tls)
                try:
                    client.request(method,path,body=body,headers=h)
                    res=client.getresponse()
                    expect("security_no_store_"+path,res.getheader("Cache-Control"),"no-store")
                    return res.status,res.getheaders(),res.read()
                finally:client.close()
            try:
                code,headers,body=request("GET","/__fixture_callback")
                expect("callback_fixed_redirect",code,303);expect("callback_body_empty",body,b"")
                cookies=[v for k,v in headers if k.lower()=="set-cookie"]
                expect("callback_two_cookies",len(cookies),2)
                session=next(c for c in cookies if c.startswith(SESSION_COOKIE+"="))
                expect("host_cookie_attrs",all(x in session for x in ("Path=/","Secure","HttpOnly","SameSite=Strict","Max-Age=300")) and "Domain=" not in session,True)
                expect("clear_challenge_cookie",any(c.startswith("__Host-smarton-oidc=;") and "Max-Age=0" in c for c in cookies),True)
                cookie=session.split(";",1)[0]
                path="/v1/snapshots/"+quote("özet")+"/versions/1"
                code,_,body=request("GET","/v1/session/status",cookie)
                value=json.loads(body);tag=value.get("viewTag")
                expect("session_status",(code,value.get("authenticated"),type(tag) is str and len(tag)==64),(200,True,True))
                view={"X-SMARTON-Session-View":tag}
                expect("tag_missing_denied",request("GET",path,cookie)[0],409)
                expect("tag_wrong_denied",request("GET",path,cookie,extra={"X-SMARTON-Session-View":"0"*64})[0],409)
                code,_,body=request("GET",path,cookie,extra=view)
                expect("protected_exact_snapshot",(code,json.loads(body)),(200,{"name":"özet","version":1,"total":12}))
                expect("cross_tenant_hidden",request("GET","/v1/snapshots/"+quote("yalnız")+"/versions/1",cookie,extra=view)[0],404)
                expect("duplicate_cookie_denied",request("GET","/v1/session/status",cookie+"; "+cookie)[0],400)
                expect("duplicate_query_denied",request("GET","/v1/session/status?x=a&x=b",cookie)[0],400)
                expect("raw_bearer_denied",request("GET",path,cookie,extra={"Authorization":"Bearer "+result.session_token})[0],400)
                job=b'{"kind":"strategy_draft","request_key":"cookie-fixture"}'
                expect("csrf_required",request("POST","/v1/jobs",cookie,body=job)[0],403)
                expect("foreign_origin",request("POST","/v1/jobs",cookie,body=job,extra={"Origin":"https://evil.invalid","X-SMARTON-CSRF":"1"})[0],403)
                same={**view,"Origin":origin,"X-SMARTON-CSRF":"1","Sec-Fetch-Site":"same-origin"}
                expect("cookie_job_admitted",request("POST","/v1/jobs",cookie,job,same)[0],202)
                expect("cookie_job_duplicate",request("POST","/v1/jobs",cookie,job,same)[0],409)
                expect("no_public_login",request("GET","/oidc/callback")[0],404)
                # Membership inactivity hides a still-live session from the
                # resolver. Digest-only logout must revoke it anyway.
                with db("snapshot_revoke") as conn:
                    pg.bind(conn,"Lale")
                    conn.execute("UPDATE snapshot_v1.membership SET active=false WHERE subject='Okur'")
                code,headers,_=request("POST","/v1/session/logout",cookie,extra=same)
                expect("inactive_member_logout_success",code,200)
                expect("inactive_member_logout_no_cookie_mutation",not any(k.lower()=="set-cookie" for k,v in headers),True)
                code,headers,_=request("GET","/v1/session/status",cookie)
                expect("inactive_member_status_denied",code,401)
                expect("inactive_status_retry_cookie_preserved",not any(k.lower()=="set-cookie" for k,v in headers),True)
                with pg.admin_connect(pg.DB) as admin:
                    admin.execute("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id='Lale' AND subject='Okur'")
                expect("retained_token_denied_after_membership_restore",request("GET",path,cookie,extra=view)[0],401)
                # A second verified session B exists before delayed/repeated A
                # logout response. Neither A's bound request nor response can
                # revoke or overwrite B's browser cookie.
                replacement=runtime._authority.issue(VerifiedIdentity("Lale","Okur",True))
                expect("replacement_session_issued",type(replacement) is str,True)
                replacement_cookie=SESSION_COOKIE+"="+replacement
                code,_,body=request("GET","/v1/session/status",replacement_cookie)
                replacement_tag=json.loads(body).get("viewTag")
                expect("replacement_tag_distinct",code==200 and type(replacement_tag) is str and replacement_tag!=tag,True)
                code,headers,_=request("POST","/v1/session/logout",replacement_cookie,extra=same)
                expect("stale_a_cannot_revoke_b",code,409)
                expect("stale_a_cannot_clear_b_cookie",not any(k.lower()=="set-cookie" for k,v in headers),True)
                code,headers,_=request("GET","/__fixture_callback",replacement_cookie)
                expect("failed_callback_does_not_clear_replacement",code==403 and not any(k.lower()=="set-cookie" and v.startswith(SESSION_COOKIE+"=") for k,v in headers),True)
                expect("replacement_verified_after_failed_callback",request("GET","/v1/session/status",replacement_cookie)[0],200)

                active[0]=False
                expect("provider_hold_protected",request("GET",path,cookie,extra=view)[0],503)
                code,headers,body=request("POST","/v1/session/logout",cookie,extra=same)
                expect("idempotent_logout_while_provider_down",(code,json.loads(body)),(200,{"authenticated":False}))
                expect("logout_no_cookie_mutation",not any(k.lower()=="set-cookie" for k,v in headers),True)
                active[0]=True
                expect("replacement_verified_after_old_logout",request("GET",path,replacement_cookie,extra={"X-SMARTON-Session-View":replacement_tag})[0],200)
                expect("revoked_cookie_denied",request("GET",path,cookie,extra=view)[0],401)
                expect("revoked_db_session",runtime._authority.verify(result.session_token),None)
                expect("unknown_digest_same_ack",runtime._authority.revoke_token(secrets.token_urlsafe(32)),True)
                expect("already_revoked_same_ack",runtime._authority.revoke_token(result.session_token),True)
                with pg.admin_connect(pg.DB) as admin:
                    from hashlib import sha256
                    expect("actual_revocation_persisted",admin.execute("""SELECT revoked_at IS NOT NULL
                        FROM snapshot_v1.customer_session WHERE token_digest=%s""",
                        (sha256(result.session_token.encode("ascii")).digest(),)).fetchone(),(True,))
                for role,statement,args_sql in (
                    ("session_resolver","SELECT snapshot_v1.revoke_customer_session_by_digest(%s)",(b"a"*32,)),
                    ("session_issuer","SELECT snapshot_v1.revoke_customer_session_by_digest(%s)",(b"a"*32,)),
                    ("session_revoker","SELECT * FROM snapshot_v1.customer_session",()),
                    ("session_revoker","UPDATE snapshot_v1.customer_session SET revoked_at=NULL",()),
                ):
                    with db(role) as conn:
                        try:conn.execute(statement,args_sql)
                        except Exception as error:
                            expect("restricted_"+role+"_"+statement.split()[0],getattr(error,"sqlstate",None),"42501");conn.rollback()
                        else:raise AssertionError("unexpected_session_acl")

                # Final irreversible transition on this isolated disposable DB.
                # Do not conflate this with a backup restore or production reopen.
                guard=RecoveryQuarantine(factory("recovery_operator"),expected_database=pg.DB)
                expect("explicit_recovery_quarantine",guard.quarantine(),True)
                expect("quarantine_readiness_hold",request("GET","/ready")[0],503)
                expect("quarantine_replacement_status_denied",request("GET","/v1/session/status",replacement_cookie)[0],401)
                expect("quarantine_protected_denied",request("GET",path,replacement_cookie,extra={"X-SMARTON-Session-View":replacement_tag})[0],401)
                replacement_headers={**same,"X-SMARTON-Session-View":replacement_tag}
                expect("quarantine_job_denied",request("POST","/v1/jobs",replacement_cookie,job,replacement_headers)[0],401)
                code,headers,_=request("POST","/v1/session/logout",replacement_cookie,extra=replacement_headers)
                expect("quarantine_logout_no_cookie_mutation",code==200 and not any(k.lower()=="set-cookie" for k,v in headers),True)


            finally:
                server.shutdown();thread.join(10)
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"failed":[],"checks":checks}))
if __name__=="__main__":main()
