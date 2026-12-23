"""Disposable PG verification of bounded dispatch and cleanup. No provider I/O."""
import json,os,sys,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.queue.postgres import PostgresQueue,Lease,SweepResult,QueueStorageError
from internal.contracts.service import Context,Submission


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
    with conn("snapshot_owner") as db:migrate(db,expected_database=pg.DB)
    pg.seed()
    for tenant in ("Lale","Çam","İptal"):
        with conn("snapshot_seed") as db:
            pg.bind(db,tenant)
            db.execute("INSERT INTO snapshot_v1.queue_grant VALUES (%s,'Okur',true,statement_timestamp()+interval '1 hour')",(tenant,))
    def q():return PostgresQueue(lambda:conn("queue_runtime"),lambda:conn("queue_reviewer"))
    queue=q();checks=[]
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    def submit(tenant,key,predecessor=None):
        expect("submit_"+tenant+"_"+key,queue.submit(Context(tenant,"Okur",True,True),key,predecessor=predecessor),Submission.COMMITTED)
    def read(tenant,key):
        with conn("queue_runtime") as db:
            pg.bind(db,tenant)
            return db.execute("""SELECT state,revision,generation,lease_owner,producer,draft_sha256
                     FROM snapshot_v1.queue_job WHERE tenant_id=%s AND request_key=%s""",(tenant,key)).fetchone()
    def events(tenant,key):
        with conn("queue_runtime") as db:
            pg.bind(db,tenant)
            return [v[0] for v in db.execute("""SELECT state FROM snapshot_v1.queue_event
                 WHERE tenant_id=%s AND request_key=%s ORDER BY revision""",(tenant,key)).fetchall()]
    def short(tenant,key, seconds=8):
        with conn("queue_runtime") as db:
            pg.bind(db,tenant)
            db.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,deadline)
             VALUES(%s,'Okur',%s,statement_timestamp()+%s*interval '1 second')""",(tenant,key,seconds))
            db.execute("""INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state)
             VALUES(%s,'Okur',%s,0,'PLANNED')""",(tenant,key))
    def until_due(tenant,key,column,timeout=15):
        # Observe server clock, not a presumed host duration. Fixed column names
        # only; no arbitrary SQL input. Polling bound leaves room for slow CI.
        statements={
            "deadline":"SELECT deadline<=statement_timestamp() FROM snapshot_v1.queue_job WHERE request_key=%s AND tenant_id=%s",
            "lease_until":"SELECT lease_until<=statement_timestamp() FROM snapshot_v1.queue_job WHERE request_key=%s AND tenant_id=%s",
            "retry_at":"SELECT retry_at<=statement_timestamp() FROM snapshot_v1.queue_job WHERE request_key=%s AND tenant_id=%s",
        }
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            with conn("queue_runtime") as db:
                pg.bind(db,tenant)
                if db.execute(statements[column],(key,tenant)).fetchone()==(True,):return
            time.sleep(0.15)
        raise AssertionError("database_due_timeout_"+column)
    expect("ready",queue.ready(),True)
    submit("Lale","parent");submit("Lale","child","parent");submit("Çam","foreign")
    expect("parent_first",[item.key for item in q().dispatch("Lale","Okur","w",limit=3)],["parent"])
    expect("child_blocked",q().dispatch("Lale","Okur","w"),())
    expect("foreign_not_claimed",read("Çam","foreign")[0],"PLANNED")
    expect("wrong_worker_denied",q().finish("Lale","Okur","parent","other",1,"a"*64),False)
    expect("valid_parent_finish",q().finish("Lale","Okur","parent","w",1,"a"*64),True)
    expect("self_review_rejected",q().accept("Lale","Okur","parent","w","a"*64),False)
    expect("child_still_blocked",q().dispatch("Lale","Okur","w"),())
    expect("parent_review",q().accept("Lale","Okur","parent","r","a"*64),True)
    expect("accepted_parent_unlocks_child",[item.key for item in q().dispatch("Lale","Okur","w")],["child"])
    expect("fenced_child",read("Lale","child")[:4],("RUNNING",1,1,"w"))
    # Independent workers can claim at most their limit, never same request.
    for key in ("race1","race2","race3","race4","race5"):submit("Lale",key)
    barrier=Barrier(2)
    def competing(worker):
        barrier.wait()
        return q().dispatch("Lale","Okur",worker,limit=2)
    with ThreadPoolExecutor(2) as pool:
        jobs=[pool.submit(competing,w) for w in ("w1","w2")]
        results=[j.result(timeout=12) for j in jobs]
    expect("batch_limits",[len(x) for x in results],[2,2])
    keys=[item.key for group in results for item in group]
    expect("disjoint_leases",len(set(keys)),4)
    expect("fence_generation",[item.lease for group in results for item in group],[Lease(1)]*4)
    for worker,result in zip(("w1","w2"),results):
        for item in result:expect("lease_owner_"+item.key,read("Lale",item.key)[:4],("RUNNING",1,1,worker))
    expect("remaining_batch",len(q().dispatch("Lale","Okur","w3",limit=2)),1)
    expect("no_more_dispatch",q().dispatch("Lale","Okur","w3"),())
    # Init short controlled fixture deadlines without production schema changes.
    short("Lale","deadline_pending");short("Lale","deadline_review")
    expect("deadline_review_claim",q().claim("Lale","Okur","deadline_review","w"),Lease(1))
    expect("deadline_review_finish",q().finish("Lale","Okur","deadline_review","w",1,"a"*64),True)
    submit("Lale","expired_running");submit("Lale","dependent_failed","expired_running")
    expect("short_running_lease",q().claim("Lale","Okur","expired_running","w",seconds=5),Lease(1))
    expect("no_early_sweep",q().sweep("Lale","Okur"),SweepResult(0,0))
    until_due("Lale","deadline_review","deadline")
    until_due("Lale","expired_running","lease_until")
    expect("bounded_sweep_one",q().sweep("Lale","Okur",limit=1),SweepResult(1,0))
    # Next pass sweeps remaining expired review + running lease. Child terminal
    # dependency is observed on the following statement snapshot, not same sweep.
    expect("expire_review_and_running",q().sweep("Lale","Okur"),SweepResult(1,1))
    expect("cascade_terminal_dependency",q().sweep("Lale","Okur"),SweepResult(1,0))
    expect("sweep_idempotent",q().sweep("Lale","Okur"),SweepResult(0,0))
    expect("review_tombstone",read("Lale","deadline_review"),("FAILED",3,1,None,None,None))
    expect("review_event",events("Lale","deadline_review"),["PLANNED","RUNNING","REVIEW_PENDING","FAILED"])
    expect("running_unknown",read("Lale","expired_running")[:4],("UNKNOWN_EXTERNAL",2,1,None))
    expect("unknown_not_reconciled_to_retry",q().reconcile("Lale","Okur","expired_running",1,"not_sent"),False)
    expect("unknown_not_finished",q().finish("Lale","Okur","expired_running","w",1,"b"*64),False)
    expect("unknown_not_reclaimed",q().claim("Lale","Okur","expired_running","w"),None)
    expect("dependent_failed",events("Lale","dependent_failed"),["PLANNED","FAILED"])
    expect("expired_lease_event",events("Lale","expired_running"),["PLANNED","RUNNING","UNKNOWN_EXTERNAL"])
    expect("foreign_still_planned",read("Çam","foreign")[0],"PLANNED")
    # A trusted not-sent attestation may retry, but not before its backoff.
    submit("Lale","retry")
    expect("retry_first_claim",q().claim("Lale","Okur","retry","w",seconds=5),Lease(1))
    until_due("Lale","retry","lease_until")
    expect("trusted_not_sent",q().reconcile("Lale","Okur","retry",1,"not_sent"),True)
    expect("backoff_blocks_dispatch",q().dispatch("Lale","Okur","w"),())
    until_due("Lale","retry","retry_at")
    retry=q().dispatch("Lale","Okur","w")
    expect("retry_generation_two",[(item.key,item.lease) for item in retry],[("retry",Lease(2))])
    expect("stale_retry_fence",q().finish("Lale","Okur","retry","w",1,"a"*64),False)
    # Atomic event failure: no lease commit is possible without event insert.
    submit("Lale","rollback")
    with conn("snapshot_owner") as db:
        db.execute("REVOKE INSERT(state) ON snapshot_v1.queue_event FROM queue_runtime")
    try:
        try:q().dispatch("Lale","Okur","w")
        except QueueStorageError:checks.append("dispatch_event_permission_rollback")
        else:raise AssertionError("dispatch_event_permission_rollback")
        expect("rolled_back_job_planned",read("Lale","rollback")[:3],("PLANNED",0,0))
        expect("rolled_back_event_history",events("Lale","rollback"),["PLANNED"])
    finally:
        with conn("snapshot_owner") as db:
            db.execute("GRANT INSERT(state) ON snapshot_v1.queue_event TO queue_runtime")
    # Sweep event permission failure must roll back its entire transition.
    short("Çam","sweep_rollback",seconds=3)
    until_due("Çam","sweep_rollback","deadline")
    with conn("snapshot_owner") as db:
        db.execute("REVOKE INSERT(state) ON snapshot_v1.queue_event FROM queue_runtime")
    try:
        try:q().sweep("Çam","Okur")
        except QueueStorageError:checks.append("sweep_event_permission_rollback")
        else:raise AssertionError("sweep_event_permission_rollback")
        expect("sweep_rolled_back_job",read("Çam","sweep_rollback")[:3],("PLANNED",0,0))
        expect("sweep_rolled_back_event",events("Çam","sweep_rollback"),["PLANNED"])
    finally:
        with conn("snapshot_owner") as db:
            db.execute("GRANT INSERT(state) ON snapshot_v1.queue_event TO queue_runtime")
    expect("sweep_recovery_after_grant_restore",q().sweep("Çam","Okur"),SweepResult(1,0))

    # Race expiry cleanup with the old worker and trusted reconciliation.
    # Exactly one transition may win: either conservative UNKNOWN_EXTERNAL or,
    # only under the explicit trusted not_sent observation, RETRY_WAIT.
    submit("Çam","expiry_race")
    expect("race_lease",q().claim("Çam","Okur","expiry_race","race-worker",seconds=5),Lease(1))
    until_due("Çam","expiry_race","lease_until")
    barrier=Barrier(3)
    def race(action):
        barrier.wait()
        if action=="sweep":return q().sweep("Çam","Okur")
        if action=="finish":return q().finish("Çam","Okur","expiry_race","race-worker",1,"a"*64)
        return q().reconcile("Çam","Okur","expiry_race",1,"not_sent")
    with ThreadPoolExecutor(3) as pool:
        raced=[pool.submit(race,a) for a in ("sweep","finish","reconcile")]
        swept,finished,reconciled=[f.result(timeout=12) for f in raced]
    expect("race_stale_finish_never_wins",finished,False)
    if reconciled:
        expect("race_reconcile_only",swept,SweepResult(0,0))
        expect("race_reconcile_event_once",events("Çam","expiry_race"),["PLANNED","RUNNING","RETRY_WAIT"])
        expect("race_reconcile_revision",read("Çam","expiry_race")[:4],("RETRY_WAIT",2,1,None))
    else:
        expect("race_sweep_only",swept,SweepResult(0,1))
        expect("race_sweep_event_once",events("Çam","expiry_race"),["PLANNED","RUNNING","UNKNOWN_EXTERNAL"])
        expect("race_sweep_revision",read("Çam","expiry_race")[:4],("UNKNOWN_EXTERNAL",2,1,None))
    expect("race_second_reconcile_denied",q().reconcile("Çam","Okur","expiry_race",1,"not_sent"),False)
    expect("race_second_sweep_no_transition",q().sweep("Çam","Okur"),SweepResult(0,0))
    # Revoked grant blocks candidate discovery and safe cleanup of pending work;
    # an in-flight unexpired lease is not falsely classified as not-sent.
    for key in ("revoke_pending","revoke_running","revoke_review"):submit("İptal",key)
    expect("revoked_running_claim",q().claim("İptal","Okur","revoke_running","w"),Lease(1))
    expect("revoked_review_claim",q().claim("İptal","Okur","revoke_review","w"),Lease(1))
    expect("revoked_review_finish",q().finish("İptal","Okur","revoke_review","w",1,"a"*64),True)
    pg.revoke_execute("İptal","UPDATE snapshot_v1.queue_grant SET active=false WHERE subject=%s RETURNING active",("Okur",))
    expect("revoked_dispatch",q().dispatch("İptal","Okur","w"),())
    expect("revoked_cleanup",q().sweep("İptal","Okur"),SweepResult(2,0))
    expect("running_retained_until_expiry",read("İptal","revoke_running")[0],"RUNNING")
    expect("revoked_finish_denied",q().finish("İptal","Okur","revoke_running","w",1,"a"*64),False)
    expect("revoked_review_denied",q().accept("İptal","Okur","revoke_review","r","a"*64),False)
    expect("other_subject_no_sweep",q().sweep("Çam","other"),SweepResult(0,0))
    expect("other_subject_no_dispatch",q().dispatch("Çam","other","w"),())
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"failed":[],"checks":checks}))
if __name__=="__main__":main()
