"""Actual localhost WSGI + PostgreSQL composition, synthetic IdP only."""
import http.client,json,os,sys,time,secrets
from datetime import datetime,timezone,date
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from pathlib import Path
from threading import Thread
from urllib.parse import quote
from wsgiref.simple_server import make_server,WSGIRequestHandler
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.runtime.customer import CustomerRuntime,ConnectionFactories
from internal.auth.session import VerifiedIdentity
from internal.auth.oidc_identity import OIDCIdentityVerifier,SubjectBinding
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges
from internal.connectors.read_broker import Decision
from internal.budget.authority import BudgetAuthority
from internal.budget.postgres import Request
from internal.db.migration_authority import migrate


class Quiet(WSGIRequestHandler):
    def log_message(self,*_args):pass


def main():
    pg.ROLES.update(queue_runtime="synthetic_queue_runtime",queue_reviewer="synthetic_queue_reviewer",
                    session_resolver="synthetic_session_resolver",session_issuer="synthetic_session_issuer",
                    session_revoker="synthetic_session_revoker",
                    connector_reader="synthetic_connector_reader",connector_seed="synthetic_connector_seed",
                    connector_revoker="synthetic_connector_revoker",connector_audit="synthetic_connector_audit",
                    connector_audit_review="synthetic_connector_audit_review",
                    budget_runtime="synthetic_budget_runtime",budget_receipt_issuer="synthetic_budget_receipt_issuer",
                    budget_reconciler="synthetic_budget_reconciler",budget_audit_review="synthetic_budget_audit_review",
                    oidc_challenge_runtime="synthetic_oidc_challenge_runtime",
                    artifact_writer="synthetic_artifact_writer",artifact_evidence_writer="synthetic_artifact_evidence_writer",
                    artifact_reviewer="synthetic_artifact_reviewer",artifact_reader="synthetic_artifact_reader",
                    artifact_audit_review="synthetic_artifact_audit_review",
                    recovery_operator="synthetic_recovery_operator",recovery_auditor="synthetic_recovery_auditor")
    pg.ROLES.update({r:"synthetic_"+r for r in ("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    def conn(role):return pg.connect(role,pg.ROLES[role])
    with conn("snapshot_owner") as owner:
        versions=migrate(owner,expected_database=pg.DB)["applied"]
    if versions[-13:]!=["006_connector_aggregate","007_budget_authority","008_oidc_challenge","009_artifact_receipts","010_session_digest_revoke","011_recovery_quarantine","012_role_attempt_authority","013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"]:
        raise AssertionError("canonical_006_010_required")
    pg.seed()
    for tenant in ("Lale","Çam"):
        with conn("snapshot_seed") as db:
            pg.bind(db,tenant)
            db.execute("INSERT INTO snapshot_v1.queue_grant VALUES (%s,'Okur',true,statement_timestamp()+interval '1 hour')",(tenant,))
    # Disposable local aggregate only. No provider/account credentials.
    now=int(time.time());day=datetime.fromtimestamp(now,timezone.utc).date()
    for tenant,total in (("Lale",12),("Çam",34)):
        with conn("connector_seed") as db:
            pg.bind(db,tenant)
            db.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
            db.execute("""INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at)
                       VALUES(%s,'Okur','ga4_firebase','shared','property:read:sessions',1,%s)""",(tenant,now+3600))
            db.execute("INSERT INTO snapshot_v1.connector_aggregate VALUES(%s,'ga4_firebase','shared','sessions',%s,%s,%s)",(tenant,day,now,total))
            db.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES(%s,'Okur','google_play_console','shared','app:read:storeListingAcquisitions',1,%s)",(tenant,now+3600))
            db.execute("INSERT INTO snapshot_v1.connector_aggregate VALUES(%s,'google_play_console','shared','storeListingAcquisitions',%s,%s,%s)",(tenant,day,now,total))
    # Actual durable challenge consumption with a signed synthetic ID token.
    # No real browser binding, redirect, code exchange or provider is wired.
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    challenge_store=PostgresAuthorizationChallenges(lambda:conn("oidc_challenge_runtime"),expected_database=pg.DB)
    provider="fixture_composite_idp";binding=secrets.token_urlsafe(32)
    challenges={}
    for _ in range(2):
        challenge=challenge_store.begin(provider,binding)
        if challenge is None:raise AssertionError("008_challenge_issue")
        claim=challenge_store.claim(provider,binding,state=challenge.state,expected_nonce=challenge.nonce,
                                     pkce_verifier=challenge.pkce_verifier)
        if claim is None:raise AssertionError("008_challenge_claim")
        challenges[challenge.nonce]=claim
    def redeem(nonce):
        claim=challenges.get(nonce)
        return claim is not None and claim.redeem_nonce(nonce)
    issuer="https://identity.example.invalid/tenant";audience="smarton-fixture"
    verifier=OIDCIdentityVerifier(issuer=issuer,audience=audience,keys={"fixture":key.public_key()},
        bindings={"ext-lale":SubjectBinding("Lale","Okur"),"ext-cam":SubjectBinding("Çam","Okur")},
        mfa_acr={"fixture:mfa"},redeem_nonce=redeem)
    def signed(subject,nonce,**changes):
        ts=int(time.time())
        claims=dict(iss=issuer,aud=audience,sub=subject,nonce=nonce,iat=ts-1,auth_time=ts-2,
                    exp=ts+120,acr="fixture:mfa",amr=["pwd","mfa"])
        claims.update(changes)
        return jwt.encode(claims,key,algorithm="RS256",headers={"kid":"fixture"})
    nonce1,nonce2=tuple(challenges)
    def factory(role):return lambda:conn(role)
    factories=ConnectionFactories(**{role:factory(role) for role in ConnectionFactories.__dataclass_fields__})
    ready=[False];origin="https://panel.example.invalid"
    runtime=CustomerRuntime(factories,expected_database=pg.DB,allowed_origin=origin,
                            identity_provider_ready=lambda:ready[0],snapshot_clock=lambda:1000,oidc_verifier=verifier)
    checks=[]
    def expect(name,value,expected):
        if value!=expected:raise AssertionError(name)
        checks.append(name)
    with make_server("127.0.0.1",0,runtime,handler_class=Quiet) as server:
        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
        def request(method,path,token=None,body=None,headers=None):
            headers=dict(headers or {})
            if token:headers["Authorization"]="Bearer "+token
            if body is not None:headers["Content-Type"]="application/json"
            client=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=8)
            try:
                client.request(method,path,body=body,headers=headers)
                res=client.getresponse()
                if res.getheader("Cache-Control")!="no-store" or "frame-ancestors 'none'" not in res.getheader("Content-Security-Policy",""):
                    raise AssertionError("security_headers")
                payload=res.read()
                if res.getheader("Content-Type","").startswith("application/json"):payload=json.loads(payload)
                return res.status,payload
            finally:client.close()
        try:
            expect("health",request("GET","/health"),(200,{"status":"OK"}))
            expect("unconfigured_idp_readiness",request("GET","/ready"),(503,{}))
            lale=VerifiedIdentity("Lale","Okur",True);cam=VerifiedIdentity("Çam","Okur",True)
            expect("unconfigured_idp_no_issue",runtime.issue_oidc_session(signed("ext-lale",nonce1),expected_nonce=nonce1),None)
            ready[0]=True # Synthetic IdP fixture only; no real provider exists.
            expect("configured_fixture_ready",request("GET","/ready"),(200,{"status":"READY"}))
            # Actual readiness must reject any accidental direct relation privilege,
            # sibling routine execute, or insecure security-definer settings.
            for label,grant,revoke in (
                ("membership_column","GRANT SELECT(subject) ON snapshot_v1.membership TO session_resolver",
                 "REVOKE SELECT(subject) ON snapshot_v1.membership FROM session_resolver"),
                ("queue_grant_table","GRANT SELECT ON snapshot_v1.queue_grant TO session_issuer",
                 "REVOKE SELECT ON snapshot_v1.queue_grant FROM session_issuer"),
                ("foreign_key_reference","GRANT REFERENCES(subject) ON snapshot_v1.membership TO session_revoker",
                 "REVOKE REFERENCES(subject) ON snapshot_v1.membership FROM session_revoker"),
                ("trigger","GRANT TRIGGER ON snapshot_v1.queue_job TO session_resolver",
                 "REVOKE TRIGGER ON snapshot_v1.queue_job FROM session_resolver"),
                ("extra_execute","GRANT EXECUTE ON FUNCTION snapshot_v1.revoke_customer_session(bytea,text,text) TO session_resolver",
                 "REVOKE EXECUTE ON FUNCTION snapshot_v1.revoke_customer_session(bytea,text,text) FROM session_resolver"),
                ("function_path","ALTER FUNCTION snapshot_v1.resolve_customer_session(bytea) SET search_path=public,pg_catalog",
                 "ALTER FUNCTION snapshot_v1.resolve_customer_session(bytea) SET search_path=pg_catalog,pg_temp"),
            ):
                with conn("snapshot_owner") as db:db.execute(grant)
                try:expect(label+"_readiness_denied",request("GET","/ready"),(503,{}))
                finally:
                    with conn("snapshot_owner") as db:db.execute(revoke)
                expect(label+"_readiness_restored",request("GET","/ready"),(200,{"status":"READY"}))
            # Broker ACL readiness drift is rejected with an actual DB role.
            for label,grant,revoke in (
                ("broker_reader_extra", "GRANT SELECT(member_role) ON snapshot_v1.membership TO connector_reader",
                 "REVOKE SELECT(member_role) ON snapshot_v1.membership FROM connector_reader"),
                ("broker_audit_extra", "GRANT SELECT(decision) ON snapshot_v1.connector_audit TO connector_audit",
                 "REVOKE SELECT(decision) ON snapshot_v1.connector_audit FROM connector_audit"),
                ("broker_reader_session_execute",
                 "GRANT EXECUTE ON FUNCTION snapshot_v1.resolve_customer_session(bytea) TO connector_reader",
                 "REVOKE EXECUTE ON FUNCTION snapshot_v1.resolve_customer_session(bytea) FROM connector_reader"),
                ("broker_audit_budget_execute",
                 "GRANT EXECUTE ON FUNCTION snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint) TO connector_audit",
                 "REVOKE EXECUTE ON FUNCTION snapshot_v1.budget_apply(text,text,text,text,date,text,bigint,text,boolean,bytea,bigint) FROM connector_audit"),
                ("broker_reader_challenge_execute",
                 "GRANT EXECUTE ON FUNCTION snapshot_v1.issue_oidc_challenge(bytea,bytea,bytea,bytea,bytea,integer) TO connector_reader",
                 "REVOKE EXECUTE ON FUNCTION snapshot_v1.issue_oidc_challenge(bytea,bytea,bytea,bytea,bytea,integer) FROM connector_reader"),
                ("session_resolver_challenge_execute",
                 "GRANT EXECUTE ON FUNCTION snapshot_v1.redeem_oidc_nonce(bytea,bytea,bytea,bytea,bytea) TO session_resolver",
                 "REVOKE EXECUTE ON FUNCTION snapshot_v1.redeem_oidc_nonce(bytea,bytea,bytea,bytea,bytea) FROM session_resolver"),
            ):
                with conn("snapshot_owner") as db:db.execute(grant)
                try:expect(label+"_readiness_denied",request("GET","/ready"),(503,{}))
                finally:
                    with conn("snapshot_owner") as db:db.execute(revoke)
                expect(label+"_readiness_restored",request("GET","/ready"),(200,{"status":"READY"}))
            expect("forged_computed_identity_denied",runtime.issue_verified_session(lale),None)
            expect("signed_mfa_required",runtime.issue_oidc_session(signed("ext-lale",nonce1,amr=["pwd"]),expected_nonce=nonce1),None)
            lale_id=signed("ext-lale",nonce1)
            token=runtime.issue_oidc_session(lale_id,expected_nonce=nonce1)
            other=runtime.issue_oidc_session(signed("ext-cam",nonce2),expected_nonce=nonce2)
            expect("verified_nonce_replay_denied",runtime.issue_oidc_session(lale_id,expected_nonce=nonce1),None)
            with pg.admin_connect(pg.DB) as admin:
                expect("durable_008_two_redeemed",admin.execute("""SELECT count(*) FROM snapshot_v1.oidc_challenge
                    WHERE claimed_at IS NOT NULL AND redeemed_at IS NOT NULL""").fetchone()[0],2)
            expect("valid_synthetic_sessions",type(token) is str and type(other) is str and token!=other,True)
            path="/v1/snapshots/"+quote("özet")+"/versions/1"
            expect("verified_tenant_lale",request("GET",path,token),(200,{"name":"özet","version":1,"total":12}))
            expect("verified_tenant_cam",request("GET",path,other),(200,{"name":"özet","version":1,"total":37}))
            expect("cross_tenant_read_denied",request("GET","/v1/snapshots/"+quote("yalnız")+"/versions/1",token),(404,{}))
            expect("no_session",request("GET",path),(401,{}))
            ga4={"action":"read_authorized_aggregate","source":"ga4_firebase","account":"shared","metric":"sessions"}
            expect("ga4_disabled_no_legacy_fixture",runtime.read_verified_aggregate(token,ga4).decision,Decision.UNAVAILABLE)
            expect("ga4_disabled_no_legacy_other_tenant",runtime.read_verified_aggregate(other,ga4).decision,Decision.UNAVAILABLE)
            aggregate={"action":"read_authorized_aggregate","source":"google_play_console","account":"shared","metric":"storeListingAcquisitions"}
            expect("broker_verified_tenant",runtime.read_verified_aggregate(token,aggregate).data["storeListingAcquisitions"],12)
            expect("broker_cross_tenant_same_account",runtime.read_verified_aggregate(other,aggregate).data["storeListingAcquisitions"],34)
            expect("broker_unverified_token",runtime.read_verified_aggregate("bad",aggregate).decision,Decision.UNAUTHORIZED)
            with conn("connector_revoker") as db:
                pg.bind(db,"Lale")
                db.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
                db.execute("UPDATE snapshot_v1.connector_grant SET active=false WHERE account='shared' AND source='google_play_console'")
            expect("broker_grant_revoked",runtime.read_verified_aggregate(token,aggregate).decision,Decision.RECONNECT_REQUIRED)
            expect("broker_other_tenant_preserved",runtime.read_verified_aggregate(other,aggregate).data["storeListingAcquisitions"],34)
            with conn("connector_audit_review") as db:
                pg.bind(db,"Lale")
                db.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
                expect("broker_audit_durable",sorted(row[0] for row in db.execute("SELECT decision FROM snapshot_v1.connector_audit").fetchall()),["OK","RECONNECT_REQUIRED"])
            # 007 actual authority against a signed fixture session Context.
            # No budget API/receipt/charge is wired to the customer runtime.
            authority=BudgetAuthority(factory("budget_runtime"),factory("budget_receipt_issuer"),
                                      factory("budget_reconciler"),expected_database=pg.DB)
            verified=runtime._authority.verify(token)
            budget_period=date(2026,12,1)
            with conn("snapshot_seed") as db:
                pg.bind(db,"Lale")
                db.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap) VALUES ('Lale','ads',%s,'USD',0)",(budget_period,))
            expect("actual_007_zero_ads",authority.reserve(verified,Request("zero-ads","ads",budget_period,"USD",1),enabled=True).reason,"limit")
            expect("actual_007_stopped_no_hold",authority.reserve(verified,Request("stopped","operating",budget_period,"USD",1),enabled=False).reason,"stopped")
            expect("no_public_budget_operation",request("POST","/v1/budget",token,body=b'{}')[0],404)
            expect("spoofed_identity",request("GET",path,token,headers={"X-Tenant":"Cam"}),(400,{}))
            job=b'{"kind":"strategy_draft","request_key":"runtime"}'
            expect("durable_queue_commit",request("POST","/v1/jobs",token,body=job),(202,{"status":"QUEUED"}))
            expect("durable_queue_duplicate",request("POST","/v1/jobs",token,body=job),(409,{}))
            expect("same_key_other_tenant",request("POST","/v1/jobs",other,body=job),(202,{"status":"QUEUED"}))
            with conn("queue_runtime") as db:
                pg.bind(db,"Lale")
                expect("tenant_queue_persisted",db.execute("SELECT state,revision FROM snapshot_v1.queue_job WHERE request_key='runtime'").fetchall(),[("PLANNED",0)])
                expect("tenant_event_persisted",db.execute("SELECT state,revision FROM snapshot_v1.queue_event WHERE request_key='runtime'").fetchall(),[("PLANNED",0)])
            with conn("snapshot_revoke") as db:
                pg.bind(db,"Lale")
                db.execute("UPDATE snapshot_v1.queue_grant SET active=false WHERE subject='Okur'")
            expect("queue_grant_revoked",request("POST","/v1/jobs",token,body=b'{"kind":"strategy_draft","request_key":"after"}'),(403,{}))
            expect("queue_grant_does_not_revoke_read",request("GET",path,token)[0],200)
            with conn("snapshot_revoke") as db:
                pg.bind(db,"Lale")
                db.execute("UPDATE snapshot_v1.read_grant SET active=false WHERE subject='Okur'")
            expect("snapshot_grant_revoked",request("GET",path,token),(403,{}))
            expect("revoke_verified_session",runtime.revoke_verified_session(cam,other),True)
            expect("revoked_session_denied",request("GET",path,other),(401,{}))
            expect("broker_revoked_session_denied",runtime.read_verified_aggregate(other,aggregate).decision,Decision.UNAUTHORIZED)
            with conn("connector_audit_review") as db:
                pg.bind(db,"Çam")
                db.execute("SELECT set_config('smarton.connector_subject','Okur',true)")
                expect("revoked_session_no_disclosure_audit",
                       sorted(row[0] for row in db.execute("SELECT decision FROM snapshot_v1.connector_audit").fetchall()),
                       ["OK","OK"])
            for route,fragment in (("/customer/",b"customer-root"),("/customer/main.mjs",b"smartonVerifiedSessionProvider"),
                                  ("/customer/panel.mjs",b"mountCustomerPanel"),("/customer/locale.mjs",b"chooseLocale"),
                                  ("/customer/api.mjs",b"createCustomerClient"),("/customer/panel.css",b".shell")):
                status,content=request("GET",route)
                expect("static_"+route,status==200 and fragment in content,True)
            expect("arbitrary_file_denied",request("GET","/customer/../../AGENTS.md")[0],404)
            expect("no_public_login_endpoint",request("POST","/v1/sessions",body=b'{}')[0],404)
            expect("no_public_challenge_endpoint",request("POST","/v1/oidc/challenge",body=b'{}')[0],404)
            expect("cross_origin_denied",request("GET","/customer/",headers={"Origin":"https://evil.invalid"})[0],403)
            ready[0]=False
            expect("idp_outage_readiness",request("GET","/ready"),(503,{}))
        finally:
            server.shutdown();thread.join(10)
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"failed":[],"checks":checks}))
if __name__=="__main__":main()
