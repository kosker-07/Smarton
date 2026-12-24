"""Real disposable PostgreSQL and local HTTPS cookie bridge, no actual IdP calls."""
import http.client,ipaddress,json,os,secrets,ssl,sys,time
from datetime import datetime,timezone,timedelta,date
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import quote,urlsplit,parse_qs,urlencode
from wsgiref.simple_server import make_server,WSGIRequestHandler
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.runtime.public_oidc import GenerationOIDC,ProviderPolicy
from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
from internal.auth.session import _digest
from internal.runtime.launch import UnconfiguredIdentityRuntime
from internal.budget.http_adapter import BudgetHttpAdapter
from internal.budget.report import ReportScope
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.auth.oidc_callback import AuthorizationCoordinator,ExchangeResult
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.db.migration_authority import migrate,_PLAN
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity
from unittest.mock import patch
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.runtime.session_http import SessionCookieBridge,SESSION_COOKIE
from internal.recovery.quarantine import RecoveryQuarantine
from internal.contracts.service import Context, Submission, JOB_STATES
from internal.queue.postgres import PostgresQueue, Lease, QueueStorageError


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
    pg.ROLES.update({r:"synthetic_"+r for r in ("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})

    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role])
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    # Run the exact pinned 002–009 plan first; 010 only appends to historical
    # authority logic, then prove old ledger and sessions persist through upgrade.
    with patch("internal.db.migration_authority._PLAN",tuple(item for item in _PLAN if item[0][:3]<="009")):
        with db("snapshot_owner") as conn:
            versions=migrate(conn,expected_database=pg.DB)["applied"]
            historical=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    expect("canonical_prior_009",versions[-1],"009_artifact_receipts")
    pg.seed()
    prior=PostgresSessionAuthority(lambda:db("session_resolver"),lambda:db("session_issuer"),
                                   lambda:db("session_revoker"),expected_database=pg.DB)
    historical_token=prior.issue(VerifiedIdentity("Lale","Okur",True))
    expect("prior_session_issued",type(historical_token) is str,True)
    with patch("internal.db.migration_authority._PLAN",tuple(item for item in _PLAN if item[0][:3]<="010")):
        with db("snapshot_owner") as conn:
            expect("upgrade_only_010",migrate(conn,expected_database=pg.DB)["applied"],["010_session_digest_revoke"])
            ledger_010=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
            expect("prior_ledger_preserved",ledger_010[:-1],historical)
    expect("prior_session_preserved_at_010",prior.verify(historical_token) is not None,True)
    with patch("internal.db.migration_authority._PLAN",tuple(item for item in _PLAN if item[0][:3]<="011")):
        with db("snapshot_owner") as conn:
            expect("upgrade_only_011",migrate(conn,expected_database=pg.DB)["applied"],["011_recovery_quarantine"])
            ledger_011=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
            expect("prior_010_ledger_preserved",ledger_011[:-1],ledger_010)
    with patch("internal.db.migration_authority._PLAN",tuple(item for item in _PLAN if item[0][:3]<="012")), db("snapshot_owner") as conn:
        expect("upgrade_only_012",migrate(conn,expected_database=pg.DB)["applied"],["012_role_attempt_authority"])
        expect("prior_011_ledger_preserved",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:-1],ledger_011)
        ledger_012=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    # psycopg SELECT starts a transaction. The canonical migration
    # authority deliberately rejects non-idle connections; historical
    # ledger reads use different connections, never weaken that gate.
    def read_ledger():
        with db("snapshot_owner") as conn:
            return conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    for version in ("013_budget_read_authority","014_production_provider_authority","015_ga4_observation"):
        before=read_ledger()
        with patch("internal.db.migration_authority._PLAN",tuple(item for item in _PLAN if item[0]<=version)), db("snapshot_owner") as conn:
            expect("upgrade_only_"+version[:3],migrate(conn,expected_database=pg.DB)["applied"],[version])
        expect("previous_ledger_preserved_"+version[:3],read_ledger()[:-1],before)
    generations=BrowserGenerations(lambda:db("browser_session_runtime"),expected_database=pg.DB)
    expect("pre_016_production_hold",generations.ready(),False)
    generation_source=(pg.ROOT/"internal/db/016_browser_session_generation_up.sql").read_bytes()
    from hashlib import sha256 as generation_sha
    expect("browser_016_exact_source",generation_sha(generation_source).hexdigest(),"8abe3877031fc493cde9811c112b641eebd90dc6b60bfaf99daa8012828d8eee")
    for version in ("016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"):
        before=read_ledger()
        with patch("internal.db.migration_authority._PLAN",tuple(item for item in _PLAN if item[0]<=version)), db("snapshot_owner") as conn:
            expect("upgrade_only_"+version[:3],migrate(conn,expected_database=pg.DB)["applied"],[version])
        expect("previous_ledger_preserved_"+version[:3],read_ledger()[:len(before)],before)
    with db("snapshot_owner") as conn:
        expect("canonical_017_idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    expect("canonical_016_ready",generations.ready(),True)
    browser=generations.bootstrap();expect("browser_016_bootstrap",type(browser) is str,True)
    ga=generations.begin(browser,0);gb=generations.begin(browser,ga.generation)
    expect("browser_generation_monotonic",(ga.generation,gb.generation),(1,2))
    old_digest=_digest(prior.issue(VerifiedIdentity("Lale","Okur",True)))
    current_digest=_digest(prior.issue(VerifiedIdentity("Lale","Okur",True)))
    expect("browser_stale_commit_denied",generations.commit(browser,ga.generation,old_digest),None)
    expect("browser_current_commit",generations.commit(browser,gb.generation,current_digest),BrowserPointer(2,current_digest))
    expect("browser_old_clear_denied",generations.clear(browser,ga.generation,old_digest),None)
    expect("browser_pointer_unchanged",generations.read(browser),BrowserPointer(2,current_digest))
    with db("browser_session_runtime") as conn:
        try:conn.execute("SELECT * FROM snapshot_v1.browser_session_binding")
        except Exception as error:
            expect("browser_no_direct_table",getattr(error,"sqlstate",None),"42501");conn.rollback()
        else:raise AssertionError("unexpected_browser_acl")
    expect("prior_session_preserved",prior.verify(historical_token) is not None,True)
    expect("prior_session_digest_revocation",prior.revoke_token(historical_token),True)
    expect("prior_session_denied",prior.verify(historical_token),None)
    with db("snapshot_seed") as conn:
        pg.bind(conn,"Lale")
        conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES ('Lale','Okur',true,statement_timestamp()+interval '1 hour')")
    with db("snapshot_seed") as conn:
        pg.bind(conn,"Lale")
        conn.execute("INSERT INTO snapshot_v1.membership VALUES ('Lale','Other','viewer',true)")
        conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES ('Lale','Other',true,statement_timestamp()+interval '1 hour')")
    with db("snapshot_seed") as conn:
        pg.bind(conn,"Çam")
        conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES ('Çam','Okur',true,statement_timestamp()+interval '1 hour')")
    fixture_queue=PostgresQueue(lambda:db("queue_runtime"),lambda:db("queue_reviewer"))
    expect("other_subject_job",fixture_queue.submit(Context("Lale","Other",True,True),"other-subject"),Submission.COMMITTED)
    expect("other_tenant_job",fixture_queue.submit(Context("Çam","Okur",True,True),"other-tenant"),Submission.COMMITTED)
    expect("other_tenant_running",fixture_queue.claim("Çam","Okur","other-tenant","fixture",seconds=60),Lease(1))
    # Exercise actual PostgreSQL aggregate before transport. Report only
    # fixed status or SQLSTATE on failure, not driver messages/SQL/credentials.
    try:
        direct=fixture_queue.status(Context("Lale","Okur",True,True))
    except QueueStorageError as error:
        sqlstate=getattr(error.__context__,"sqlstate",None)
        if type(sqlstate) is not str or len(sqlstate)!=5 or not sqlstate.isalnum():
            sqlstate="unavailable"
        raise AssertionError("queue_status_direct_sqlstate_"+sqlstate) from None
    expect("direct_authorized_zero", (direct.status,direct.body),
           (200,{"counts":{state:0 for state in JOB_STATES}}))
    budget_scope=ReportScope("Lale","Okur","https-budget",1,"operating",date(2026,12,1),"USD")
    with db("budget_read_fixture_seed") as conn:
        pg.bind(conn,"Lale")
        conn.execute("""INSERT INTO snapshot_v1.budget_read_grant
            (tenant_id,subject,grant_id,generation,kind,period_start,currency,expires_at,fixture_only)
            VALUES('Lale','Okur','https-budget',1,'operating','2026-12-01','USD',clock_timestamp()+interval '10 minutes',true)""")
    with TemporaryDirectory() as directory:
        cert,keyfile=pem_files(directory)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,keyfile)
        client_tls=ssl.create_default_context(cafile=cert)
        # Test-only route closes over server-produced callback result; no such
        # route exists in shipping bridge, runtime or launcher.
        pending=[None];bridge_ref=[];app_ref=[]
        def fixture_app(env,start):
            bridge=bridge_ref[0]
            if env.get("PATH_INFO")=="/__fixture_callback":
                result=pending.pop() if pending else None
                return bridge.complete_callback(result,env,start)
            return app_ref[0](env,start)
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
                oidc_verifier=verifier,snapshot_clock=lambda:1000,budget_adapter=BudgetHttpAdapter(
                  factory("budget_report_reader"),lambda ctx,kind,period,currency:budget_scope
                  if (ctx.tenant,ctx.subject,kind,period,currency)==("Lale","Okur","operating",date(2026,12,1),"USD") else None,
                  expected_database=pg.DB,fixture_mode=True))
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
            public=GenerationOIDC(runtime,generations=generations,policy=ProviderPolicy(issuer,issuer+"/authorize",issuer+"/token",issuer+"/jwks",
                audience,"fixture-public",policy["keys"],policy["bindings"],frozenset(policy["mfa_acr"])),
                challenges=store,cookie_key=secrets.token_bytes(32),view_key=secrets.token_bytes(32),exchange=exchange,enabled=lambda:active[0])
            app_ref.append(UnconfiguredIdentityRuntime(runtime))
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
                expect("unconfigured_public_login_denied",request("GET","/login")[0],404)
                app_ref[0]=public
                expect("public_login_available",request("GET","/login/status")[0],200)
                expect("public_login_cross_site_denied",request("GET","/login",extra={"Sec-Fetch-Site":"cross-site"})[0],403)
                code,headers,body=request("GET","/login",extra={"Sec-Fetch-Site":"same-origin"})
                expect("public_login_redirect_no_body",(code,body),(303,b""))
                expect("bootstrap_empty_redirect",dict(headers)["Location"],"/login")
                boot_headers=[v for k,v in headers if k.lower()=="set-cookie"]
                expect("strict_browser_credential",any(v.startswith("__Host-smarton-browser-session=") and "SameSite=Strict" in v and "HttpOnly" in v for v in boot_headers),True)
                boot_cookie="; ".join(v.split(";",1)[0] for v in boot_headers)
                code,headers,body=request("GET","/login",boot_cookie,extra={"Sec-Fetch-Site":"same-origin"})
                expect("public_challenge_redirect",code,303)
                redirect=dict(headers)["Location"]
                u=urlsplit(redirect);params=parse_qs(u.query)
                expect("public_exact_authorization_endpoint",u.scheme+"://"+u.netloc+u.path,issuer+"/authorize")
                expect("public_login_pkce",params["code_challenge_method"],["S256"])
                signed_nonce.append(params["nonce"][0])
                browser_cookie=boot_cookie+"; "+"; ".join(v.split(";",1)[0] for k,v in headers if k.lower()=="set-cookie")
                callback="/oidc/callback?"+urlencode({"state":params["state"][0],"code":"synthetic-code","iss":issuer})
                expect("public_callback_missing_binding",request("GET",callback)[0],403)
                expect("public_callback_wrong_state",request("GET","/oidc/callback?"+urlencode({"state":"x"*43,"code":"synthetic-code"}),browser_cookie)[0],403)
                expect("public_callback_duplicate_code",request("GET",callback+"&code=again",browser_cookie)[0],400)
                expect("public_callback_wrong_issuer",request("GET","/oidc/callback?"+urlencode({"state":params["state"][0],"code":"synthetic-code","iss":"https://wrong.invalid"}),browser_cookie)[0],403)
                code,headers,body=request("GET",callback,browser_cookie,extra={"Sec-Fetch-Site":"cross-site"})
                expect("public_callback_session_redirect",(code,body),(303,b""))
                expect("callback_has_no_cookie_mutation",not any(k.lower()=="set-cookie" for k,v in headers),True)
                public_cookie=next(v.split(";",1)[0] for v in boot_headers if v.startswith("__Host-smarton-browser-session="))
                code,_,body=request("GET","/v1/session/status",public_cookie)
                expect("public_session_authenticated",code,200)
                public_tag=json.loads(body)["viewTag"]
                expect("public_generation_snapshot",request("GET","/v1/snapshots/"+quote("özet")+"/versions/1",public_cookie,
                    extra={"X-SMARTON-Session-View":public_tag})[0],200)
                expect("public_callback_replay",request("GET",callback,browser_cookie)[0],409)
                old_headers={"X-SMARTON-Session-View":public_tag,"X-SMARTON-CSRF":"1","Origin":origin}
                expect("public_generation_logout",request("POST","/v1/session/logout",public_cookie,extra=old_headers)[0],200)
                app_ref[0]=bridge
                expect("exactly_one_public_exchange",exchange_calls,["fixture","fixture"])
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
                budget_path="/v1/budgets/operating/2026-12-01/USD"
                code,headers,body=request("GET",budget_path,cookie,extra=view)
                expect("actual_budget_cookie_report",(code,json.loads(body)),(200,{"schemaVersion":1,"kind":"operating",
                    "periodStart":"2026-12-01","currency":"USD","unit":"minor_currency_unit",
                    "capMinor":100,"heldMinor":0,"settledMinor":0,"unknownHeldMinor":0,"unknownHoldCount":0,"availableMinor":100}))
                expect("actual_budget_response_tag",dict(headers).get("X-SMARTON-Session-View"),tag)
                expect("budget_missing_tag_denied",request("GET",budget_path,cookie)[0],409)
                expect("budget_wrong_tag_denied",request("GET",budget_path,cookie,extra={"X-SMARTON-Session-View":"0"*64})[0],409)
                for bad_path in (budget_path,"/v1/budgets/malformed"):
                    expect("budget_bearer_bypass_denied",request("GET",bad_path,extra={"Authorization":"Bearer "+result.session_token})[0],400)
                expect("budget_scope_denied",request("GET","/v1/budgets/ads/2026-12-01/USD",cookie,extra=view)[0],403)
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
                status_path="/v1/jobs/status"
                def counts(**changes):
                    return {"counts":{state:changes.get(state,0) for state in JOB_STATES}}
                def status(cookie,view):
                    code,headers,data=request("GET",status_path,cookie,extra=view)
                    if code==200:
                        expect("status_response_view_fence",dict((k.lower(),v) for k,v in headers).get("x-smarton-session-view"),view["X-SMARTON-Session-View"])
                    return code,json.loads(data)
                expect("status_missing_session",status(None,{}),(401,{}))
                expect("status_missing_hmac",status(cookie,{}),(409,{}))
                expect("status_wrong_hmac",status(cookie,{"X-SMARTON-Session-View":"0"*64}),(409,{}))
                zero_response=status(cookie,view)
                if zero_response!=(200,counts()):
                    raise AssertionError("authorized_zero_http_status_"+str(zero_response[0]))
                checks.append("authorized_zero_not_unavailable")
                expect("status_foreign_origin",request("GET",status_path,cookie,extra={**view,"Origin":"https://foreign.invalid"})[0],403)
                expect("status_query_rejected",request("GET",status_path+"?tenant=Cam",cookie,extra=view)[0],400)
                expect("status_spoof_rejected",request("GET",status_path,cookie,extra={**view,"X-Tenant":"Cam"})[0],400)
                expect("status_body_rejected",request("GET",status_path,cookie,body=b"{}",extra=view)[0],400)
                expect("status_no_post",request("POST",status_path,cookie,extra=same)[0],405)
                cam_token=runtime._authority.issue(VerifiedIdentity("Çam","Okur",True))
                cam_cookie=SESSION_COOKIE+"="+cam_token
                code,_,body=request("GET","/v1/session/status",cam_cookie)
                expect("status_other_tenant_session",code,200)
                cam_view={"X-SMARTON-Session-View":json.loads(body)["viewTag"]}
                expect("status_cross_tenant_isolation",status(cam_cookie,cam_view),(200,counts(running=1)))
                expect("status_cross_session_hmac_rejected",status(cam_cookie,view),(409,{}))
                expect("cookie_job_admitted",request("POST","/v1/jobs",cookie,job,same)[0],202)
                expect("status_planned_exact",status(cookie,view),(200,counts(planned=1)))
                expect("cookie_job_duplicate",request("POST","/v1/jobs",cookie,job,same)[0],409)
                expect("legacy_fixture_no_public_callback",request("GET","/oidc/callback")[0],404)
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
                replacement_view={"X-SMARTON-Session-View":replacement_tag}
                expect("status_revoked_cookie_denied",status(cookie,view),(401,{}))
                expect("status_replacement_current",status(replacement_cookie,replacement_view),(200,counts(planned=1)))
                fresh_cam=runtime._authority.verify(cam_token)
                with pg.admin_connect(pg.DB) as admin:
                    admin.execute("UPDATE snapshot_v1.queue_grant SET expires_at=statement_timestamp()-interval '1 second' WHERE tenant_id='Çam' AND subject='Okur'")
                expect("status_expired_grant",status(cam_cookie,cam_view),(403,{}))
                expect("status_fresh_grant_with_stale_context",fixture_queue.status(fresh_cam).status,403)
                with db("snapshot_revoke") as conn:
                    pg.bind(conn,"Lale")
                    conn.execute("UPDATE snapshot_v1.queue_grant SET active=false WHERE subject='Okur'")
                expect("status_revoked_grant",status(replacement_cookie,replacement_view),(403,{}))
                with pg.admin_connect(pg.DB) as admin:
                    admin.execute("UPDATE snapshot_v1.queue_grant SET active=true WHERE tenant_id='Lale' AND subject='Okur'")
                    admin.execute("REVOKE SELECT ON snapshot_v1.queue_job FROM queue_runtime")
                expect("status_db_unavailable_not_zero",status(replacement_cookie,replacement_view),(503,{}))
                with pg.admin_connect(pg.DB) as admin:
                    admin.execute("GRANT SELECT ON snapshot_v1.queue_job TO queue_runtime")
                expect("status_restored_db",status(replacement_cookie,replacement_view),(200,counts(planned=1)))
                # Synthetic catalog drift only, isolated fixture: prove an
                # unrecognized state is 503, not omitted as a false zero.
                allowed="('PLANNED','RUNNING','REVIEW_PENDING','ACCEPTED','RETRY_WAIT','FAILED','UNKNOWN_EXTERNAL')"
                with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB,autocommit=False) as admin:
                    # Admin fixture normally uses autocommit. Pair both FK
                    # sides inside one explicit deferred transaction.
                    admin.execute("SET CONSTRAINTS ALL DEFERRED")
                    for table in ("queue_job","queue_event"):
                        admin.execute(f"ALTER TABLE snapshot_v1.{table} DROP CONSTRAINT {table}_state_check")
                    for table in ("queue_event","queue_job"):
                        admin.execute(f"""UPDATE snapshot_v1.{table} SET state='FUTURE'
                          WHERE tenant_id='Lale' AND subject='Okur' AND request_key='cookie-fixture'""")
                try:
                    expect("status_unknown_state_not_omitted",status(replacement_cookie,replacement_view),(503,{}))
                finally:
                    with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB,autocommit=False) as admin:
                        admin.execute("SET CONSTRAINTS ALL DEFERRED")
                        for table in ("queue_event","queue_job"):
                            admin.execute(f"""UPDATE snapshot_v1.{table} SET state='PLANNED'
                              WHERE tenant_id='Lale' AND subject='Okur' AND request_key='cookie-fixture'""")
                        # Flush deferred FK triggers before restoring DDL.
                        admin.execute("SET CONSTRAINTS ALL IMMEDIATE")
                        for table in ("queue_job","queue_event"):
                            admin.execute(f"ALTER TABLE snapshot_v1.{table} ADD CONSTRAINT {table}_state_check CHECK(state IN {allowed})")
                expect("status_after_unknown_state_cleanup",status(replacement_cookie,replacement_view),(200,counts(planned=1)))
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
                stale_context=runtime._authority.verify(replacement)
                expect("prehold_status_context",type(stale_context),Context)
                guard=RecoveryQuarantine(factory("recovery_operator"),expected_database=pg.DB)
                expect("explicit_recovery_quarantine",guard.quarantine(),True)
                expect("quarantine_readiness_hold",request("GET","/ready")[0],503)
                app_ref[0]=public
                expect("quarantine_login_hold",request("GET","/login")[0],503)
                app_ref[0]=bridge
                expect("quarantine_direct_stale_context_status_denied",fixture_queue.status(stale_context).status,503)
                expect("quarantine_http_job_status_denied",status(replacement_cookie,replacement_view),(401,{}))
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
