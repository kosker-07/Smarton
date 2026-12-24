"""Disposable canonical upgrade and actual recovery quarantine proof."""
import json,os,sys,time,secrets
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate,_PLAN
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,SessionUnavailable
from internal.auth.oidc_challenge import PostgresAuthorizationChallenges,_digest
from internal.queue.postgres import PostgresQueue,Lease,QueueStorageError
from internal.contracts.service import Context,Submission
from internal.recovery.quarantine import RecoveryQuarantine,RecoveryUnavailable

def main():
    pg.ROLES.update({r:"fixture_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
      "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review",
      "budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime",
      "artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review",
      "recovery_operator","recovery_auditor")})
    pg.ROLES.update({r:"synthetic_"+r for r in ("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name)
        checks.append(name)
    with patch("internal.db.migration_authority._PLAN",tuple(item for item in _PLAN if item[0][:3]<="010")):
        with db("snapshot_owner") as conn:
            expect("prior_010",migrate(conn,expected_database=pg.DB)["applied"][-1],"010_session_digest_revoke")
            ledger=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    pg.seed()
    for tenant in ("Lale","Çam"):
        with db("snapshot_seed") as conn:
            pg.bind(conn,tenant)
            conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,'Okur',true,statement_timestamp()+interval '1 hour')",(tenant,))
    auth=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database=pg.DB)
    active=auth.issue(VerifiedIdentity("Lale","Okur",True));inactive=auth.issue(VerifiedIdentity("Çam","Okur",True))
    old_revoked=auth.issue(VerifiedIdentity("Lale","Okur",True))
    expect("three_fixture_sessions",all(type(t) is str for t in (active,inactive,old_revoked)),True)
    expect("prior_revoked",auth.revoke_token(old_revoked),True)
    with db("snapshot_revoke") as conn:
        pg.bind(conn,"Çam");conn.execute("UPDATE snapshot_v1.membership SET active=false WHERE subject='Okur'")
    expect("inactive_resolver_none",auth.verify(inactive),None)
    # Use old 010 queue schema without runtime readiness probe (new probe
    # requires 011 installed), then keep durable work through upgrade.
    q=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"));context=Context("Lale","Okur",True,True)
    for key in ("planned","running","review"):
        expect("old_queue_"+key,q.submit(context,key),Submission.COMMITTED)
    expect("old_running",q.claim("Lale","Okur","running","worker",seconds=60),Lease(1))
    expect("old_review_claim",q.claim("Lale","Okur","review","producer",seconds=60),Lease(1))
    expect("old_review_pending",q.finish("Lale","Okur","review","producer",1,"a"*64),True)
    store=PostgresAuthorizationChallenges(factory("oidc_challenge_runtime"),expected_database=pg.DB)
    provider="restore_fixture";binding=secrets.token_urlsafe(32)
    def args(c):return dict(provider_ref=provider,browser_binding=binding,state=c.state,
                           expected_nonce=c.nonce,pkce_verifier=c.pkce_verifier)
    pending=store.begin(provider,binding);claimed=store.begin(provider,binding);redeemed=store.begin(provider,binding)
    expired=store.begin(provider,binding,ttl=1)
    expect("old_challenges_created",all(x is not None for x in (pending,claimed,redeemed,expired)),True)
    claimed_handle=store.claim(**args(claimed));redeemed_handle=store.claim(**args(redeemed))
    expect("old_claimed",claimed_handle is not None,True)
    expect("old_redeemed",redeemed_handle.redeem_nonce(redeemed.nonce),True)
    # Wait on actual DB time for the specifically expired fixture.
    end=time.monotonic()+5
    while True:
        with pg.admin_connect(pg.DB) as conn:
            due=conn.execute("SELECT expires_at<=clock_timestamp() FROM snapshot_v1.oidc_challenge WHERE state_digest=%s",(_digest("state",expired.state),)).fetchone()[0]
        if due:break
        if time.monotonic()>end:raise AssertionError("fixture_expiry")
        time.sleep(.1)
    for version in ("011_recovery_quarantine","012_role_attempt_authority","013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"):
        with patch("internal.db.migration_authority._PLAN",tuple(item for item in _PLAN if item[0]<=version)):
            with db("snapshot_owner") as conn:
                expect("upgrade_only_"+version[:3],migrate(conn,expected_database=pg.DB)["applied"],[version])
                expect("prior_ledger_preserved_"+version[:3],conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:len(ledger)],ledger)
    expect("open_assessment",q.ready(),True)
    # Actual post-upgrade writes by both roles must still create matching
    # transition events with the barrier open.
    expect("open_submit",q.submit(context,"open-event"),Submission.COMMITTED)
    expect("open_claim",q.claim("Lale","Okur","open-event","producer",seconds=60),Lease(1))
    expect("open_finish",q.finish("Lale","Okur","open-event","producer",1,"c"*64),True)
    expect("open_review",q.accept("Lale","Okur","open-event","reviewer","c"*64),True)
    expect("active_session_preserved_before_quarantine",auth.verify(active),context)
    operator=RecoveryQuarantine(factory("recovery_operator"),expected_database=pg.DB)
    def audit():
        with db("recovery_auditor") as conn:
            return conn.execute("SELECT state,quarantined_at,revoked_sessions,invalidated_challenges FROM snapshot_v1.recovery_control").fetchone()
    expect("default_open_audit",audit(),("OPEN",None,0,0))
    # Force late failure after session mutation; entire quarantine must roll back.
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("""CREATE FUNCTION snapshot_v1.recovery_abort_fixture() RETURNS trigger LANGUAGE plpgsql AS
          $$ BEGIN RAISE EXCEPTION 'synthetic rollback'; END; $$""")
        conn.execute("""CREATE TRIGGER recovery_abort_fixture BEFORE UPDATE ON snapshot_v1.oidc_challenge
                          FOR EACH ROW EXECUTE FUNCTION snapshot_v1.recovery_abort_fixture()""")
    try:
        try:operator.quarantine()
        except RecoveryUnavailable:checks.append("atomic_failure_observed")
        else:raise AssertionError("atomic_failure_not_observed")
        expect("rollback_open",audit(),("OPEN",None,0,0))
        expect("rollback_session_intact",auth.verify(active),context)
    finally:
        with pg.admin_connect(pg.DB) as conn:
            conn.execute("DROP TRIGGER recovery_abort_fixture ON snapshot_v1.oidc_challenge")
            conn.execute("DROP FUNCTION snapshot_v1.recovery_abort_fixture()")
    # An in-flight guarded call's shared barrier lock must delay quarantine.
    with ThreadPoolExecutor(max_workers=1) as pool:
        with db("queue_runtime") as blocker:
            expect("open_shared_guard",blocker.execute("SELECT snapshot_v1.recovery_is_open()").fetchone(),(True,))
            future=pool.submit(operator.quarantine)
            end=time.monotonic()+3;waiting=False
            with pg.admin_connect(pg.DB) as admin:
                while time.monotonic()<end:
                    waiting=admin.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='recovery_operator' AND wait_event_type='Lock')").fetchone()[0]
                    if waiting or future.done():break
                    time.sleep(.05)
            expect("actual_quarantine_waits_inflight",waiting,True)
        expect("quarantine_committed",future.result(timeout=10),True)
    result=audit()
    expect("aggregate_audit_counts",(result[0],result[2],result[3]),("QUARANTINED",2,2))
    expect("idempotent_operator",operator.quarantine(),True)
    expect("idempotent_audit_unchanged",audit(),result)
    # Restoring membership after quarantine must not restore old authentication.
    with pg.admin_connect(pg.DB) as conn:
        conn.execute("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id='Çam' AND subject='Okur'")
        expect("all_session_digests_revoked",conn.execute("SELECT count(*) FROM snapshot_v1.customer_session WHERE revoked_at IS NULL").fetchone()[0],0)
        for challenge,invalidated in ((pending,True),(claimed,True),(redeemed,False),(expired,False)):
            expect("challenge_invalidation_state",conn.execute("""SELECT invalidated_at IS NOT NULL
                FROM snapshot_v1.oidc_challenge WHERE state_digest=%s""",(_digest("state",challenge.state),)).fetchone()[0],invalidated)
    expect("old_active_session_denied",auth.verify(active),None)
    expect("restored_membership_session_denied",auth.verify(inactive),None)
    expect("old_revoked_stays_denied",auth.verify(old_revoked),None)
    expect("digest_logout_idempotent",auth.revoke_token(active),True)
    try:auth.issue(VerifiedIdentity("Lale","Okur",True))
    except SessionUnavailable:checks.append("new_session_issue_blocked")
    else:raise AssertionError("new_session_issue_blocked")
    expect("quarantine_queue_not_ready",q.ready(),False)
    try:q.submit(context,"post-quarantine")
    except QueueStorageError:checks.append("new_queue_submission_blocked")
    else:raise AssertionError("new_queue_submission_blocked")
    expect("dispatch_blocked",q.dispatch("Lale","Okur","worker"),())
    expect("claim_blocked",q.claim("Lale","Okur","planned","worker"),None)
    expect("finish_blocked",q.finish("Lale","Okur","running","worker",1,"b"*64),False)
    expect("review_blocked",q.accept("Lale","Okur","review","reviewer","a"*64),False)
    # Both roles retain column-level INSERT grants. A same-tenant,
    # syntactically valid future event must hit the restrictive RLS gate,
    # not merely fail due to a bad key, missing FK or duplicate revision.
    for role in ("queue_runtime","queue_reviewer"):
        with db(role) as conn:
            pg.bind(conn,"Lale")
            try:
                conn.execute("""INSERT INTO snapshot_v1.queue_event
                   (tenant_id,subject,request_key,revision,state)
                   VALUES ('Lale','Okur','open-event',99,'ACCEPTED')""")
            except Exception as error:
                expect("quarantined_future_event_"+role,getattr(error,"sqlstate",None),"42501")
                conn.rollback()
            else:raise AssertionError("unexpected_future_event")
    with pg.admin_connect(pg.DB) as conn:
        expect("no_fictitious_event",conn.execute("""SELECT count(*) FROM snapshot_v1.queue_event
          WHERE tenant_id='Lale' AND subject='Okur' AND request_key='open-event' AND revision=99""").fetchone()[0],0)
    expect("new_challenge_denied",store.begin(provider,binding),None)
    expect("pending_challenge_denied",store.claim(**args(pending)),None)
    expect("claimed_nonce_denied",claimed_handle.redeem_nonce(claimed.nonce),False)
    # No direct table or quarantine grants for application roles; operator
    # only invokes the fixed function, auditor cannot reopen or mutate.
    for role,stmt in (
        ("recovery_operator","SELECT * FROM snapshot_v1.customer_session"),
        ("recovery_operator","SELECT * FROM snapshot_v1.oidc_challenge"),
        ("recovery_operator","UPDATE snapshot_v1.recovery_control SET state='OPEN'"),
        ("recovery_auditor","UPDATE snapshot_v1.recovery_control SET state='OPEN'"),
        ("recovery_auditor","SELECT snapshot_v1.quarantine_restored_database()"),
        ("queue_runtime","SELECT snapshot_v1.quarantine_restored_database()"),
        ("session_revoker","SELECT snapshot_v1.quarantine_restored_database()")):
        with db(role) as conn:
            try:conn.execute(stmt)
            except Exception as error:expect("restricted_"+role,getattr(error,"sqlstate",None),"42501");conn.rollback()
            else:raise AssertionError("unexpected_recovery_acl")
    with db("snapshot_owner") as conn:
        expect("canonical_idempotence",migrate(conn,expected_database=pg.DB)["applied"],[])
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"failed":[],"checks":checks}))
if __name__=="__main__":main()
