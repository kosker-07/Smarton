"""Real disposable PG16 challenge, exact reviewed #23 verifier, no IdP/network."""
import sys,subprocess,json,os,time,secrets,types
from hashlib import sha256
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges,_digest,_pkce
from internal.db.migration_authority import migrate
from internal.auth.session import VerifiedIdentity

def main():
    pg.ROLES.update({r:"synthetic_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
      "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review",
      "budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime")})
    pg.ROLES.update({r:"synthetic_"+r for r in ("artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor")})
    pg.ROLES.update({r:"synthetic_"+r for r in ("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name)
        checks.append(name)
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    old=subprocess.check_output(["git","show","7bdf5a88f292ac5f328672d91acf6acff34ae046:internal/db/migration_authority.py"],cwd=pg.ROOT)
    expect("historical_007_pin",sha256(old).hexdigest(),"9c25a6cee4303f2ef6fa9d3056da720b87c8ab5278344c4f8ce46e587175d27e")
    ns={"__file__":str(pg.ROOT/"internal/db/migration_authority.py"),"__name__":"historical_007"}
    exec(compile(old,"historical_007","exec"),ns)
    with db("snapshot_owner") as conn:
        expect("fresh_007",len(ns["migrate"](conn,expected_database=pg.DB)["applied"]),6)
        ledger=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    pg.seed()
    with db("snapshot_owner") as conn:
        expect("upgrade_only_008",migrate(conn,expected_database=pg.DB)["applied"],["008_oidc_challenge","009_artifact_receipts","010_session_digest_revoke","011_recovery_quarantine","012_role_attempt_authority","013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"])
        expect("ledger_007_preserved",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:6],ledger)
    store=PostgresAuthorizationChallenges(factory("oidc_challenge_runtime"),expected_database=pg.DB)
    provider="fixture_idp_policy_1";binding=secrets.token_urlsafe(32);other=secrets.token_urlsafe(32)
    def claim(c,**kwargs):
        args=dict(provider_ref=provider,browser_binding=binding,state=c.state,expected_nonce=c.nonce,pkce_verifier=c.pkce_verifier)
        args.update(kwargs);return store.claim(**args)
    def parallel(fn):
        barrier=Barrier(2)
        def run():barrier.wait(timeout=10);return fn()
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1,f2=pool.submit(run),pool.submit(run)
            return f1.result(timeout=15),f2.result(timeout=15)
    c=store.begin(provider,binding)
    expect("issue",c is not None,True)
    expect("wrong_browser_rejected",claim(c,browser_binding=other),None)
    expect("wrong_provider_rejected",claim(c,provider_ref="fixture_idp_policy_2"),None)
    expect("wrong_pkce_rejected",claim(c,pkce_verifier=secrets.token_urlsafe(32)),None)
    expect("wrong_nonce_rejected",claim(c,expected_nonce=secrets.token_urlsafe(32)),None)
    expect("wrong_state_rejected",claim(c,state=secrets.token_urlsafe(32)),None)
    with pg.admin_connect(pg.DB) as admin:
        row=admin.execute("SELECT state_digest,nonce_digest,pkce_digest,browser_digest,provider_digest,claim_digest,claimed_at,redeemed_at FROM snapshot_v1.oidc_challenge").fetchone()
        expect("digests_only",row,(_digest("state",c.state),_digest("nonce",c.nonce),_pkce(c.pkce_verifier),_digest("browser",binding),_digest("provider",provider),None,None,None))
        expect("no_raw_columns",admin.execute("""SELECT count(*) FROM information_schema.columns
              WHERE table_schema='snapshot_v1' AND table_name='oidc_challenge' AND data_type NOT IN ('bytea','timestamp with time zone')""").fetchone()[0],0)
    claims=parallel(lambda:claim(c))
    expect("exactly_one_state_claim",sum(x is not None for x in claims),1)
    winner=next(x for x in claims if x is not None)
    expect("state_replay_denied",claim(c),None)
    expect("wrong_nonce_does_not_burn",winner.redeem_nonce(other),False)
    results=parallel(lambda:winner.redeem_nonce(c.nonce))
    expect("exactly_one_nonce_redemption",sorted(results),[False,True])
    expect("nonce_replay_denied",winner.redeem_nonce(c.nonce),False)
    with pg.admin_connect(pg.DB) as admin:
        expect("terminal_redemption_persisted",admin.execute("SELECT claimed_at IS NOT NULL AND redeemed_at IS NOT NULL FROM snapshot_v1.oidc_challenge WHERE state_digest=%s",(_digest("state",c.state),)).fetchone()[0],True)
    wrong=PostgresAuthorizationChallenges(factory("session_resolver"),expected_database=pg.DB)
    expect("wrong_role_connection",wrong.begin(provider,binding),None)
    def deny_sql(name,role,query,params=()):
        with db(role) as conn:
            try:conn.execute(query,params)
            except Exception as e:expect(name,e.sqlstate,"42501");conn.rollback()
            else:raise AssertionError(name)
    deny_sql("runtime_no_raw_select","oidc_challenge_runtime","SELECT * FROM snapshot_v1.oidc_challenge")
    deny_sql("runtime_no_direct_update","oidc_challenge_runtime","UPDATE snapshot_v1.oidc_challenge SET redeemed_at=NULL")
    deny_sql("runtime_no_delete","oidc_challenge_runtime","DELETE FROM snapshot_v1.oidc_challenge")
    deny_sql("other_role_no_execute","session_resolver","SELECT snapshot_v1.issue_oidc_challenge(%s,%s,%s,%s,%s,10)",(b"a"*32,)*5)
    with db("oidc_challenge_runtime") as conn:
        expect("direct_invalid_ttl",conn.execute("SELECT snapshot_v1.issue_oidc_challenge(%s,%s,%s,%s,%s,601)",(b"a"*32,)*5).fetchone(),(False,))
        expect("direct_bad_hash",conn.execute("SELECT snapshot_v1.claim_oidc_challenge(%s,%s,%s,%s,%s,%s)",(b"bad",)*6).fetchone(),(False,))
    # Wait for actual DB row lock contention, expire while waiting, then release.
    # Runtime's 3s lock timeout remains bounded; TTL=2s deliberately shorter.
    def expire_wait(c,fn,label):
        with ThreadPoolExecutor(max_workers=1) as pool:
            with pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB) as blocker:
                expiry=blocker.execute("SELECT expires_at FROM snapshot_v1.oidc_challenge WHERE state_digest=%s FOR UPDATE",(_digest("state",c.state),)).fetchone()[0]
                pending=pool.submit(fn)
                deadline=time.monotonic()+1
                waiting=False
                with pg.admin_connect(pg.DB) as admin:
                    while time.monotonic()<deadline:
                        waiting=admin.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='oidc_challenge_runtime' AND wait_event_type='Lock')").fetchone()[0]
                        if waiting or pending.done():break
                        time.sleep(0.025)
                    expect(label+"_actual_lock_wait",waiting,True)
                    admin.execute("SELECT pg_sleep(greatest(0.0,extract(epoch FROM (%s-clock_timestamp())))::double precision+0.05)",(expiry,))
            return pending.result(timeout=8)
    e=store.begin(provider,binding,ttl=2)
    expect("expiry_after_lock_claim_denied",expire_wait(e,lambda:claim(e),"claim"),None)
    r=store.begin(provider,binding,ttl=2);rc=claim(r)
    expect("expiry_after_lock_redeem_denied",expire_wait(r,lambda:rc.redeem_nonce(r.nonce),"redeem"),False)
    # Compose exact reviewed #23 verifier with the actual DB nonce callback,
    # using ephemeral RSA keys and synthetic signed ID token, no exchange.
    source=subprocess.check_output(["git","show","7a5d5bd5a43f0f23510cdc140a46530be7200428:internal/auth/oidc_identity.py"],cwd=pg.ROOT)
    expect("reviewed_23_verifier_pin",sha256(source).hexdigest(),"9f8fd221454ec5bcbad6ac41bf5f71a79ddd281347f28de956c40095580c2565")
    module=types.ModuleType("internal.auth._reviewed_oidc_fixture");module.__package__="internal.auth"
    sys.modules[module.__name__]=module
    exec(compile(source,"reviewed_oidc_23","exec"),module.__dict__)
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    signature=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    vchallenge=store.begin(provider,binding);vclaim=claim(vchallenge)
    now=int(time.time());issuer="https://identity.example.invalid/tenant";aud="smarton-customer";acr="urn:fixture:mfa"
    verifier=module.OIDCIdentityVerifier(issuer=issuer,audience=aud,keys={"k1":signature.public_key()},
        bindings={"external":module.SubjectBinding("Lale","Okur")},mfa_acr={acr},redeem_nonce=vclaim.redeem_nonce)
    claims=dict(iss=issuer,sub="external",aud=aud,exp=now+120,iat=now-1,auth_time=now-2,
        nonce=vchallenge.nonce,acr=acr,amr=["pwd","mfa"])
    token=jwt.encode(claims,signature,algorithm="RS256",headers={"kid":"k1"})
    wrongtoken=jwt.encode(dict(claims,amr=["pwd"]),signature,algorithm="RS256",headers={"kid":"k1"})
    expect("invalid_mfa_before_nonce_consume",verifier.verify(wrongtoken,expected_nonce=vclaim.expected_nonce),None)
    expect("verified_id_consumes_nonce",verifier.verify(token,expected_nonce=vclaim.expected_nonce),VerifiedIdentity("Lale","Okur",True))
    expect("reviewed_verifier_replay_denies",verifier.verify(token,expected_nonce=vclaim.expected_nonce),None)
    # Actual encrypted coordinator + PG claim/redeem + real session issuer,
    # with synthetic signed token exchange adapter only (no external network).
    from internal.auth.oidc_callback import AuthorizationCoordinator,ExchangeResult
    from internal.auth.oidc_identity import SubjectBinding
    from internal.auth.session import PostgresSessionAuthority
    from internal.contracts.service import Context
    expect("copied_exact_23_verifier_pin",sha256((pg.ROOT/"internal/auth/oidc_identity.py").read_bytes()).hexdigest(),
           "9f8fd221454ec5bcbad6ac41bf5f71a79ddd281347f28de956c40095580c2565")
    authority=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),
                    factory("session_revoker"),expected_database=pg.DB)
    origin="https://panel.example.invalid";exchanged=[]
    def exchange(request):
        with pg.admin_connect(pg.DB) as admin:
            row=admin.execute("SELECT claimed_at IS NOT NULL,redeemed_at IS NULL FROM snapshot_v1.oidc_challenge WHERE state_digest=%s",
                             (_digest("state",start.state),)).fetchone()
            if row!=(True,True):raise AssertionError("claim before exchange")
        if request.provider_ref!=provider or request.redirect_uri!=origin+"/oidc/callback":
            raise AssertionError("fixed exchange policy")
        exchanged.append(True)
        observed=int(time.time())
        return ExchangeResult(jwt.encode(dict(iss=issuer,sub="external",aud=aud,exp=observed+120,
              iat=observed-1,auth_time=observed-2,nonce=start.nonce,acr=acr,amr=["mfa"]),
              signature,algorithm="RS256",headers={"kid":"k1"}))
    coordinator=AuthorizationCoordinator(store,cookie_key=secrets.token_bytes(32),origin=origin,
                  callback_path="/oidc/callback",provider_ref=provider,issuer=issuer,audience=aud,
                  keys={"k1":signature.public_key()},bindings={"external":SubjectBinding("Lale","Okur")},
                  mfa_acr={acr},exchange=exchange,issue_session=authority.issue)
    start=coordinator.begin(browser_binding=binding,request_origin=origin)
    expect("coordinator_begin",start is not None,True)
    cookie=start.set_cookie.split(";",1)[0].split("=",1)[1]
    code=secrets.token_urlsafe(40)
    args=dict(browser_binding=binding,request_origin=origin,cookie_value=cookie,state=start.state,code=code)
    expect("coordinator_bad_state_no_exchange",coordinator.callback(**dict(args,state=other)).session_token,None)
    expect("coordinator_bad_browser_no_exchange",coordinator.callback(**dict(args,browser_binding=other)).session_token,None)
    expect("coordinator_no_prior_exchange",len(exchanged),0)
    outcomes=parallel(lambda:coordinator.callback(**args))
    expect("coordinator_single_session",sum(result.session_token is not None for result in outcomes),1)
    expect("coordinator_single_exchange",len(exchanged),1)
    issued=next(result.session_token for result in outcomes if result.session_token is not None)
    expect("coordinator_real_session_valid",authority.verify(issued),Context("Lale","Okur",True,False))
    expect("coordinator_replay_denied",coordinator.callback(**args).session_token,None)
    with pg.admin_connect(pg.DB) as admin:
        expect("coordinator_nonce_consumed",admin.execute("SELECT claimed_at IS NOT NULL AND redeemed_at IS NOT NULL FROM snapshot_v1.oidc_challenge WHERE state_digest=%s",
                (_digest("state",start.state),)).fetchone()[0],True)
    with db("snapshot_owner") as conn:
        expect("idempotent_008",migrate(conn,expected_database=pg.DB)["applied"],[])
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"checks":checks,"failed":[]}))
if __name__=="__main__":main()
