"""Disposable PG16 immutable metadata, current authority and independent review."""
import os,sys,json,subprocess,time
from pathlib import Path
from hashlib import sha256
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from dataclasses import replace
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.queue.postgres import PostgresQueue
from internal.contracts.service import Context,Submission
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob

def h(v):return sha256(v.encode()).hexdigest()
def main():
    pg.ROLES.update({r:"synthetic_"+r for r in ("queue_runtime","queue_reviewer","session_issuer","session_resolver","session_revoker",
      "connector_reader","connector_seed","connector_revoker","connector_audit","connector_audit_review",
      "budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review","oidc_challenge_runtime",
      "artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor")})
    pg.ROLES.update({r:"synthetic_"+r for r in ("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(name,a,b):
        if a!=b:raise AssertionError(name)
        checks.append(name)
    def db(role):return pg.connect(role,pg.ROLES[role])
    def factory(role):return lambda:db(role)
    old=subprocess.check_output(["git","show","66170d7461d251bc2fd6d94834a8a49dc47e7d2e:internal/db/migration_authority.py"],cwd=pg.ROOT)
    expect("historical_008_pin",sha256(old).hexdigest(),"f25d234a3dd03d6027e9457b0112d715954ff4a8d7a8dc95f019d619fd4df3ab")
    ns={"__file__":str(pg.ROOT/"internal/db/migration_authority.py"),"__name__":"historical_008"}
    exec(compile(old,"historical_008","exec"),ns)
    with db("snapshot_owner") as conn:
        expect("fresh_008",len(ns["migrate"](conn,expected_database=pg.DB)["applied"]),7)
        ledger=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    pg.seed()
    memberships=(("producer","artifact_producer_GM"),("producer-b","artifact_producer_GM"),
                 ("reviewer","artifact_reviewer_A15"),("reviewer-b","artifact_reviewer_A15"),("test-verifier","artifact_evidence"),
                 ("consumer","artifact_producer_A03"))
    for t in ("Lale","Çam","Ege"):
        with db("snapshot_seed") as conn:
            pg.bind(conn,t)
            for actor,role in memberships:
                conn.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(t,actor,role))
            conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,'Okur',true,statement_timestamp()+interval '1 hour')",(t,))
    with db("snapshot_owner") as conn:
        expect("upgrade_009",migrate(conn,expected_database=pg.DB)["applied"],["009_artifact_receipts","010_session_digest_revoke","011_recovery_quarantine","012_role_attempt_authority","013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"])
        expect("ledger_008_preserved",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:7],ledger)
    queue=PostgresQueue(factory("queue_runtime"),factory("queue_reviewer"))
    authority=ArtifactAuthority(factory("artifact_writer"),factory("artifact_evidence_writer"),factory("artifact_reviewer"),
                                factory("artifact_reader"),expected_database=pg.DB)
    def actor(t,name,role):return ArtifactActor(t,name,role,True)
    def make(t,key,worker="producer",*,finish=True,predecessor=None):
        c=Context(t,"Okur",True,True)
        expect("submit_"+t+"_"+key,queue.submit(c,key,predecessor=predecessor),Submission.COMMITTED)
        lease=queue.claim(t,"Okur",key,worker,seconds=60)
        if not lease:raise AssertionError("lease")
        job=ArtifactJob("Okur",key,lease.generation);digest=h(t+key)
        if finish:expect("finish_"+t+"_"+key,queue.finish(t,"Okur",key,worker,lease.generation,digest),True)
        return job,digest
    l="Lale";producer=actor(l,"producer","GM");reviewer=actor(l,"reviewer","A15");tester=actor(l,"test-verifier","EVIDENCE")
    job,digest=make(l,"draft")
    expect("stale_generation_denied",authority.record_draft(producer,replace(job,generation=2),"draft-receipt","GM_strategy",digest),"denied")
    expect("wrong_producer_denied",authority.record_draft(actor(l,"producer-b","GM"),job,"draft-receipt","GM_strategy",digest),"denied")
    expect("wrong_role_denied",authority.record_draft(replace(producer,role="A06"),job,"draft-receipt","A06_fact_checked_copy",digest),"denied")
    expect("wrong_digest_denied",authority.record_draft(producer,job,"draft-receipt","GM_strategy",h("wrong")),"denied")
    expect("provider_artifact_unavailable",authority.record_draft(producer,job,"draft-receipt","authorized_app_store_aggregate",digest),"denied")
    def parallel(fn):
        barrier=Barrier(2)
        def run():barrier.wait(timeout=5);return fn()
        with ThreadPoolExecutor(max_workers=2) as pool:
            a,b=pool.submit(run),pool.submit(run)
            return sorted((a.result(timeout=12),b.result(timeout=12)))
    expect("concurrent_exact_receipt",parallel(lambda:authority.record_draft(producer,job,"draft-receipt","GM_strategy",digest)),["registered","replay"])
    expect("conflicting_kind_denied",authority.record_draft(producer,job,"draft-receipt","GM_strategy_brief",digest),"conflict")
    target=authority.read(reviewer,job,"draft-receipt",review_target=True)
    expect("review_target_bound",(target.kind,target.provenance,target.digest,target.producer_id,target.producer_role,target.verified),
           ("immutable_artifact_version","IMMUTABLE_ARTIFACT",digest,"producer","GM",True))
    expect("producer_no_review_projection",authority.read(producer,job,"draft-receipt",review_target=True),None)
    expect("unverified_test_denied",authority.record_verified_test(tester,job,"tests",h("test"),target,verified_test=False),"denied")
    expect("test_target_forgery_denied",authority.record_verified_test(tester,job,"tests",h("test"),replace(target,digest=h("other")),verified_test=True),"denied")
    expect("verified_test_receipt",authority.record_verified_test(tester,job,"tests",h("test"),target,verified_test=True),"registered")
    evidence=authority.read(reviewer,job,"tests")
    expect("test_exact_target",(evidence.kind,evidence.digest,evidence.target_sha256,evidence.verified),
           ("exact_test_evidence",h("test"),digest,True))
    expect("self_review_denied",authority.record_independent_review(replace(producer,role="A15"),job,"verdict",h("review"),target,evidence,"PASS",independently_verified=True),"denied")
    expect("forged_target_producer_denied",authority.record_independent_review(reviewer,job,"verdict",h("review"),replace(target,producer_id="producer-b"),evidence,"PASS",independently_verified=True),"denied")
    expect("forged_evidence_hash_denied",authority.record_independent_review(reviewer,job,"verdict",h("review"),target,replace(evidence,digest=h("false-evidence")),"PASS",independently_verified=True),"denied")
    expect("unverified_verdict_denied",authority.record_independent_review(reviewer,job,"verdict",h("review"),target,evidence,"PASS",independently_verified=False),"denied")
    expect("independent_review_concurrent",parallel(lambda:authority.record_independent_review(reviewer,job,"verdict",h("review"),target,evidence,"PASS",independently_verified=True)),["registered","replay"])
    expect("verdict_mutation_denied",authority.record_independent_review(reviewer,job,"verdict",h("review"),target,evidence,"FAIL",independently_verified=True),"conflict")
    verdict=authority.read(producer,job,"verdict")
    expect("review_lineage",(verdict.target_sha256,verdict.producer_id,verdict.reviewer_id,verdict.verdict,verdict.verified),
           (digest,"producer","reviewer","PASS",True))
    expect("queue_accept_separate",queue.accept(l,"Okur","draft","reviewer",digest),True)
    consumer=actor(l,"consumer","A03")
    downstream,_=make(l,"downstream","consumer",finish=False,predecessor="draft")
    expect("same_subject_predecessor_artifact",authority.read(consumer,downstream,"draft-receipt").digest,digest)
    expect("same_subject_predecessor_verdict",authority.read(consumer,downstream,"verdict").verdict,"PASS")
    # Legacy queue accepts without durable receipt: never expose it as
    # independently approved downstream evidence.
    no_pass,no_digest=make(l,"legacy-no-pass")
    expect("legacy_no_pass_draft_receipt",authority.record_draft(producer,no_pass,"legacy-draft","GM_strategy",no_digest),"registered")
    expect("own_pending_target_still_readable",authority.read(reviewer,no_pass,"legacy-draft",review_target=True).digest,no_digest)
    expect("legacy_accept_without_pass",queue.accept(l,"Okur","legacy-no-pass","reviewer",no_digest),True)
    next_no_pass,_=make(l,"legacy-no-pass-consumer","consumer",finish=False,predecessor="legacy-no-pass")
    expect("accepted_without_pass_not_a_verified_input",authority.read(consumer,next_no_pass,"legacy-draft"),None)
    failed,f_digest=make(l,"legacy-fail")
    expect("failed_draft_registered",authority.record_draft(producer,failed,"fail-draft","GM_strategy",f_digest),"registered")
    fail_target=authority.read(reviewer,failed,"fail-draft",review_target=True)
    expect("failed_test_registered",authority.record_verified_test(tester,failed,"fail-tests",h("fail-test"),fail_target,verified_test=True),"registered")
    fail_proof=authority.read(reviewer,failed,"fail-tests")
    expect("independent_fail_registered",authority.record_independent_review(reviewer,failed,"fail-verdict",h("fail-review"),fail_target,fail_proof,"FAIL",independently_verified=True),"registered")
    expect("legacy_accept_with_fail",queue.accept(l,"Okur","legacy-fail","reviewer",f_digest),True)
    next_fail,_=make(l,"legacy-fail-consumer","consumer",finish=False,predecessor="legacy-fail")
    expect("accepted_with_fail_not_a_verified_input",authority.read(consumer,next_fail,"fail-draft"),None)
    expect("accepted_fail_verdict_not_delivered",authority.read(consumer,next_fail,"fail-verdict"),None)
    mismatched,m_digest=make(l,"legacy-mismatch")
    expect("mismatch_draft_registered",authority.record_draft(producer,mismatched,"mismatch-draft","GM_strategy",m_digest),"registered")
    mismatch_target=authority.read(reviewer,mismatched,"mismatch-draft",review_target=True)
    expect("mismatch_test_registered",authority.record_verified_test(tester,mismatched,"mismatch-tests",h("mismatch-test"),mismatch_target,verified_test=True),"registered")
    mismatch_proof=authority.read(reviewer,mismatched,"mismatch-tests")
    expect("mismatch_pass_registered",authority.record_independent_review(reviewer,mismatched,"mismatch-verdict",h("mismatch-review"),mismatch_target,mismatch_proof,"PASS",independently_verified=True),"registered")
    expect("legacy_accept_by_different_reviewer",queue.accept(l,"Okur","legacy-mismatch","reviewer-b",m_digest),True)
    next_mismatch,_=make(l,"legacy-mismatch-consumer","consumer",finish=False,predecessor="legacy-mismatch")
    expect("accepted_with_wrong_reviewer_not_a_verified_input",authority.read(consumer,next_mismatch,"mismatch-draft"),None)
    unrelated,_=make(l,"unrelated","consumer",finish=False)
    expect("unrelated_job_no_artifact",authority.read(consumer,unrelated,"draft-receipt"),None)
    cross,cross_digest=make("Çam","draft")
    cproducer=actor("Çam","producer","GM")
    expect("cross_tenant_read_denied",authority.read(cproducer,cross,"draft-receipt"),None)
    expect("same_opaque_id_independent_tenant",authority.record_draft(cproducer,cross,"draft-receipt","GM_strategy",cross_digest),"registered")
    expect("same_opaque_id_no_cross_data",authority.read(cproducer,cross,"draft-receipt").digest,cross_digest)
    with db("artifact_audit_review") as conn:
        pg.bind(conn,l)
        rows=conn.execute("SELECT decision FROM snapshot_v1.artifact_audit").fetchall()
        expect("durable_decisions",all((x,) in rows for x in ("registered","replay","conflict","denied","read")),True)
        expect("audit_cross_tenant_empty",conn.execute("SELECT count(*) FROM snapshot_v1.artifact_audit WHERE tenant_id='Çam'").fetchone()[0],0)
    def denied(name,role,stmt):
        with db(role) as conn:
            try:conn.execute(stmt)
            except Exception as e:expect(name,e.sqlstate,"42501");conn.rollback()
            else:raise AssertionError(name)
    denied("writer_no_direct_receipt","artifact_writer","SELECT * FROM snapshot_v1.artifact_receipt")
    denied("reviewer_no_direct_update","artifact_reviewer","UPDATE snapshot_v1.artifact_receipt SET verdict='PASS'")
    denied("reader_no_delete","artifact_reader","DELETE FROM snapshot_v1.artifact_receipt")
    denied("audit_no_delete","artifact_audit_review","DELETE FROM snapshot_v1.artifact_audit")
    denied("public_helper_denied","snapshot_reader","SELECT snapshot_v1.artifact_actor_role('Lale','producer','GM')")
    # Audit failure must roll back metadata, not issue a trusted reference.
    audit_job,audit_digest=make("Ege","audit-job")
    ep=actor("Ege","producer","GM")
    with pg.admin_connect(pg.DB) as admin:
        admin.execute("CREATE FUNCTION public.artifact_audit_abort() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture'; END; $$")
        admin.execute("CREATE TRIGGER artifact_audit_abort BEFORE INSERT ON snapshot_v1.artifact_audit FOR EACH ROW EXECUTE FUNCTION public.artifact_audit_abort()")
    try:
        expect("audit_failure_denies",authority.record_draft(ep,audit_job,"audit-failed","GM_strategy",audit_digest),"unavailable")
        with pg.admin_connect(pg.DB) as admin:
            expect("audit_failure_atomic_rollback",admin.execute("SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE tenant_id='Ege' AND receipt_id='audit-failed'").fetchone()[0],0)
    finally:
        with pg.admin_connect(pg.DB) as admin:
            admin.execute("DROP TRIGGER artifact_audit_abort ON snapshot_v1.artifact_audit")
            admin.execute("DROP FUNCTION public.artifact_audit_abort()")
    # Revocation commits while actor membership row is held by a concurrent
    # writer; waiting receipt must then deny rather than use stale membership.
    with ThreadPoolExecutor(max_workers=1) as pool:
        with db("snapshot_revoke") as blocker:
            pg.bind(blocker,"Ege")
            expect("revoke_actor_pending",blocker.execute("UPDATE snapshot_v1.membership SET active=false WHERE subject='producer'").rowcount,1)
            pending=pool.submit(authority.record_draft,ep,audit_job,"revoked","GM_strategy",audit_digest)
            deadline=time.monotonic()+2;waiting=False
            with pg.admin_connect(pg.DB) as admin:
                while time.monotonic()<deadline:
                    waiting=admin.execute("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='artifact_writer' AND wait_event_type='Lock')").fetchone()[0]
                    if waiting or pending.done():break
                    time.sleep(0.025)
            expect("real_authority_lock_wait",waiting,True)
        expect("revoked_actor_denied_after_lock",pending.result(timeout=8),"denied")
    with db("snapshot_revoke") as conn:
        pg.bind(conn,l)
        conn.execute("UPDATE snapshot_v1.queue_grant SET active=false WHERE subject='Okur'")
    expect("revoked_grant_blocks_artifact_read",authority.read(consumer,downstream,"draft-receipt"),None)
    with db("snapshot_owner") as conn:
        expect("idempotent_009",migrate(conn,expected_database=pg.DB)["applied"],[])
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"checks":checks,"failed":[]}))
if __name__=="__main__":main()
