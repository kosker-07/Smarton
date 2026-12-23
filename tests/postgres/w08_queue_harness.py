"""Actual disposable PostgreSQL queue evidence. No provider or paid actions."""
import json,os,sys,time,subprocess
from hashlib import sha256
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.contracts.service import Context,Service,Submission,Response
from internal.queue.postgres import PostgresQueue,Lease

def main():
    pg.ROLES.update(queue_runtime="synthetic_queue_runtime",queue_reviewer="synthetic_queue_reviewer",session_issuer="synthetic_session_issuer",session_resolver="synthetic_session_resolver",session_revoker="synthetic_session_revoker")
    pg.ROLES.update(connector_reader="fixture_connector_reader",connector_seed="fixture_connector_seed",
                    connector_revoker="fixture_connector_revoker",connector_audit="fixture_connector_audit",
                    connector_audit_review="fixture_connector_audit_review")
    pg.ROLES.update({r:"synthetic_"+r for r in ("budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review")})
    pg.ROLES.update(oidc_challenge_runtime="synthetic_oidc_challenge_runtime")
    pg.ROLES.update({r:"synthetic_"+r for r in ("artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor")})
    pg.ROLES.update({r:"synthetic_"+r for r in ("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    # Real upgrade: execute the actual exact #13 migration authority, not a
    # reimplementation or manually fabricated ledger; historical source pinned.
    previous=subprocess.check_output(["git","show","38c85d66eeef68d08b53bc71107b5a5a52d61ece:internal/db/migration_authority.py"],
                                     cwd=pg.ROOT)
    expect("previous_source_pin",sha256(previous).hexdigest(),"9a798558521d8d89f45280fd6da9b4774cdd2359bd32b9e2482b264b79e74481")
    old_scope={"__file__":str(pg.ROOT/"internal/db/migration_authority.py"),"__name__":"historical_w07"}
    exec(compile(previous,"historical_w07","exec"),old_scope)
    with pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"]) as conn:
        expect("old_002_003",old_scope["migrate"](conn,expected_database=pg.DB)["applied"],
               ["002_snapshot_v1","003_snapshot_revocation"])
    pg.seed()
    with pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"]) as conn:
        ledger=conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
    with pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"]) as conn:
        expect("upgrade_only_004",migrate(conn,expected_database=pg.DB)["applied"],["004_snapshot_queue","005_customer_session","006_connector_aggregate","007_budget_authority","008_oidc_challenge","009_artifact_receipts","010_session_digest_revoke","011_recovery_quarantine","012_role_attempt_authority","013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"])
    with pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"]) as conn:
        expect("upgrade_preserves_ledger",conn.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()[:2],ledger)
    with pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"]) as conn:
        expect("upgrade_idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    with pg.connect("snapshot_reader",pg.ROLES["snapshot_reader"]) as conn:
        pg.bind(conn,"Lale")
        expect("upgrade_preserves_snapshot",conn.execute("SELECT total FROM snapshot_v1.snapshot WHERE name='özet'").fetchall(),[(12,)])
    for tenant,expiry in [("Lale","1 hour"),("Çam","1 hour"),("Ege","-1 hour"),("İptal","1 hour")]:
        with pg.connect("snapshot_seed",pg.ROLES["snapshot_seed"]) as conn:
            pg.bind(conn,tenant)
            conn.execute("INSERT INTO snapshot_v1.queue_grant VALUES (%s,'Okur',true,statement_timestamp()+%s::interval)",(tenant,expiry))
    def q():return PostgresQueue(lambda:pg.connect("queue_runtime",pg.ROLES["queue_runtime"]),
                                 lambda:pg.connect("queue_reviewer",pg.ROLES["queue_reviewer"]))
    queue=q();A=Context("Lale","Okur",True,True);B=Context("Çam","Okur",True,True)
    expect("ready",queue.ready(),True)
    with pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"]) as conn:
        conn.execute("REVOKE UPDATE(reviewer) ON snapshot_v1.queue_job FROM queue_reviewer")
    expect("reviewer_privilege_drift",queue.ready(),False)
    with pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"]) as conn:
        conn.execute("GRANT UPDATE(reviewer) ON snapshot_v1.queue_job TO queue_reviewer")
        conn.execute("REVOKE INSERT(revision) ON snapshot_v1.queue_event FROM queue_runtime")
    expect("runtime_privilege_drift",queue.ready(),False)
    with pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"]) as conn:
        conn.execute("GRANT INSERT(revision) ON snapshot_v1.queue_event TO queue_runtime")
    expect("permissions_restored",queue.ready(),True)
    def hostile_default(role):
        conn=pg.connect(role,pg.ROLES[role])
        from psycopg import IsolationLevel
        conn.isolation_level=IsolationLevel.REPEATABLE_READ
        conn.read_only=True
        return conn
    expect("explicit_transaction_overrides_defaults",PostgresQueue(lambda:hostile_default("queue_runtime"),
            lambda:hostile_default("queue_reviewer")).ready(),True)
    expect("expired_grant",queue.submit(Context("Ege","Okur",True,True),"a"),Submission.DENIED)
    expect("missing_grant",queue.submit(Context("Yedi","Okur",True,True),"a"),Submission.DENIED)
    expect("untrusted",queue.submit(Context("Lale","Okur",False,True),"a"),Submission.DENIED)
    expect("scope_unknown_subject",queue.submit(Context("Lale","Nobody",True,True),"a"),Submission.DENIED)
    service=Service(read=lambda *_:Response(404),submit=queue.submit,reader_ready=lambda:True,queue_ready=queue.ready)
    expect("service_admission",service.handle(A,"POST","/v1/jobs",body={"kind":"strategy_draft","request_key":"a"}).status,202)
    expect("service_duplicate",service.handle(A,"POST","/v1/jobs",body={"kind":"strategy_draft","request_key":"a"}).status,409)
    expect("same_key_other_tenant",queue.submit(B,"a"),Submission.COMMITTED)
    expect("missing_dependency",queue.submit(B,"child",predecessor="foreign"),Submission.DENIED)
    expect("dependent_submit",queue.submit(A,"b",predecessor="a"),Submission.COMMITTED)
    expect("conflicting_replay",queue.submit(A,"b"),Submission.DENIED)
    expect("dependency_blocked",queue.claim("Lale","Okur","b","w"),None)
    barrier=Barrier(2)
    def race_submit():
        barrier.wait();return q().submit(A,"race")
    with ThreadPoolExecutor(2) as pool:
        futures=[pool.submit(race_submit) for _ in range(2)]
        outcomes=[f.result(timeout=10) for f in futures]
    expect("atomic_duplicate_race",sorted(v.value for v in outcomes),["committed","duplicate"])
    barrier=Barrier(2)
    def race_claim(worker):
        barrier.wait();return q().claim("Lale","Okur","a",worker)
    with ThreadPoolExecutor(2) as pool:
        futures=[pool.submit(race_claim,w) for w in ("w1","w2")]
        outcomes=[f.result(timeout=10) for f in futures]
    expect("single_lease",sum(x is not None for x in outcomes),1)
    winner="w1" if outcomes[0] else "w2";other="w2" if outcomes[0] else "w1"
    expect("wrong_owner",queue.finish("Lale","Okur","a",other,1,"a"*64),False)
    expect("draft_persisted",q().finish("Lale","Okur","a",winner,1,"a"*64),True)
    expect("self_review_denied",queue.accept("Lale","Okur","a",winner,"a"*64),False)
    expect("wrong_artifact_denied",queue.accept("Lale","Okur","a","reviewer","b"*64),False)
    expect("review_after_restart",q().accept("Lale","Okur","a","reviewer","a"*64),True)
    expect("dependency_ready",q().claim("Lale","Okur","b","w",seconds=2),Lease(1))
    expect("unknown_queued",queue.submit(A,"unknown"),Submission.COMMITTED)
    expect("unknown_claim",queue.claim("Lale","Okur","unknown","w",seconds=2),Lease(1))
    expect("pre_expiry_reconcile",queue.reconcile("Lale","Okur","unknown",1,"unknown"),False)
    time.sleep(2.2)
    expect("expired_fence",q().finish("Lale","Okur","b","w",1,"a"*64),False)
    expect("not_sent_reconciled",q().reconcile("Lale","Okur","b",1,"not_sent"),True)
    expect("unknown_reconciled",q().reconcile("Lale","Okur","unknown",1,"unknown"),True)
    expect("unknown_never_retried",q().claim("Lale","Okur","unknown","w"),None)
    time.sleep(1.2)
    expect("next_generation",q().claim("Lale","Okur","b","w"),Lease(2))
    expect("stale_generation",q().finish("Lale","Okur","b","w",1,"a"*64),False)
    expect("current_generation",q().finish("Lale","Okur","b","w",2,"a"*64),True)
    expect("before_revoke",q().submit(Context("İptal","Okur",True,True),"a"),Submission.COMMITTED)
    expect("before_revoke_claim",q().claim("İptal","Okur","a","w"),Lease(1))
    expect("before_revoke_review_submit",q().submit(Context("İptal","Okur",True,True),"review"),Submission.COMMITTED)
    expect("before_revoke_review_claim",q().claim("İptal","Okur","review","w"),Lease(1))
    expect("before_revoke_review_finish",q().finish("İptal","Okur","review","w",1,"a"*64),True)
    pg.revoke_execute("İptal","UPDATE snapshot_v1.queue_grant SET active=false WHERE tenant_id=%s AND subject=%s RETURNING active",("İptal","Okur"))
    expect("after_revoke",q().submit(Context("İptal","Okur",True,True),"b"),Submission.DENIED)
    expect("revoked_claim",q().claim("İptal","Okur","a","w"),None)
    expect("revoked_finish",q().finish("İptal","Okur","a","w",1,"a"*64),False)
    expect("revoked_review",q().accept("İptal","Okur","review","r","a"*64),False)
    # Controlled short deadline without changing the production five minute admission.
    with pg.connect("queue_runtime",pg.ROLES["queue_runtime"]) as conn:
        pg.bind(conn,"Lale")
        conn.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,deadline)
            VALUES('Lale','Okur','deadline',statement_timestamp()+interval '3 seconds')""")
        conn.execute("""INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state)
            VALUES('Lale','Okur','deadline',0,'PLANNED')""")
    expect("deadline_claim",q().claim("Lale","Okur","deadline","w"),Lease(1))
    expect("deadline_finish",q().finish("Lale","Okur","deadline","w",1,"a"*64),True)
    time.sleep(3.2)
    expect("expired_review_denied",q().accept("Lale","Okur","deadline","r","a"*64),False)
    with pg.connect("queue_runtime",pg.ROLES["queue_runtime"]) as conn:
        pg.bind(conn,"Lale")
        expect("cross_tenant_hidden",conn.execute("SELECT COUNT(*) FROM snapshot_v1.queue_job WHERE tenant_id='Çam'").fetchone()[0],0)
        expect("events_temporal_exact",conn.execute("""SELECT state FROM snapshot_v1.queue_event
           WHERE tenant_id='Lale' AND subject='Okur' AND request_key='b' ORDER BY revision""").fetchall(),
           [("PLANNED",),("RUNNING",),("RETRY_WAIT",),("RUNNING",),("REVIEW_PENDING",)])
    try:
        with pg.connect("queue_runtime",pg.ROLES["queue_runtime"]) as conn:
            pg.bind(conn,"Lale")
            conn.execute("""INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,deadline)
                VALUES('Lale','Okur','orphan',statement_timestamp()+interval '1 minute')""")
    except Exception as error:
        expect("event_required_on_commit",getattr(error,"sqlstate",None),"23503")
    else:raise AssertionError("no event was required")
    with pg.connect("queue_runtime",pg.ROLES["queue_runtime"]) as conn:
        pg.bind(conn,"Lale")
        expect("orphan_rolled_back",conn.execute("SELECT COUNT(*) FROM snapshot_v1.queue_job WHERE request_key='orphan'").fetchone()[0],0)
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),"failed":[],"checks":checks},sort_keys=True))
if __name__=="__main__":main()
