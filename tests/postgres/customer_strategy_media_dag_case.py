"""Actual PG16 canonical media plan proof. No media asset is fabricated."""
import os,sys,json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from psycopg import sql
sys.path.insert(0,str(Path(__file__).resolve().parent))
import customer_strategy_specialist_dag_case as base
ROOT=Path(__file__).resolve().parents[2]
def main():
    if os.getenv("SMARTON_MEDIA_PLAN_DISPOSABLE_ONLY")!="yes":raise RuntimeError("disposable only")
    ctx=base.main(setup_only=True)
    t,s,k=ctx["tenant"],ctx["subject"],ctx["request"];admin=ctx["admin"];conn=ctx["connect"]
    checks=[]
    def check(name,a,b=True):
        assert a==b,(name,a,b)
        assert name not in checks
        checks.append(name);print("PASS MEDIA "+name,flush=True)
    def call(role,query,args=()):
        with conn(role) as c:return c.execute(query,args).fetchone()[0]
    owner=base.ROLE_OWNER;planner=base.ROLE_START
    def approve():return call(owner,"SELECT snapshot_v1.approve_customer_strategy_media(%s,%s,clock_timestamp()+interval '10 minutes')",(s,k))
    def plan():return call(planner,"SELECT snapshot_v1.plan_customer_strategy_media(%s,%s)",(s,k))
    def current(r):return call(planner,"SELECT snapshot_v1.media_job_current(%s,%s,%s,%s)",(t,s,"md1-"+k+"-"+r,r))
    with admin() as c:
        for role in ("media_gateway_runtime","media_budget_reserver"):
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL").format(sql.Identifier(role)))
        c.execute("SET LOCAL ROLE snapshot_owner")
        c.execute((ROOT/"internal/db/higgsfield_media_gateway.proposal.sql").read_text(),prepare=False);c.commit()
        before=c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q ORDER BY request_key").fetchall()
        c.execute((ROOT/"internal/db/customer_strategy_media_dag_v1.proposal.sql").read_text(),prepare=False);c.commit()
        check("installation_original_rows_unchanged",c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q ORDER BY request_key").fetchall(),before)
        check("default_off_mapping",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_media_job").fetchone()[0],0)
    check("no_media_owner_approval_no_plan",plan(),"REFUSED")
    check("explicit_independent_media_policy",approve())
    check("media_policy_no_reapprove",approve(),False)
    with ThreadPoolExecutor(max_workers=2) as pool:
        result=sorted(pool.map(lambda _:plan(),range(2)))
    check("concurrent_single_plan",result,["ALREADY","PLANNED"])
    with admin() as c:
        rows=c.execute("SELECT request_key,predecessor,state,generation FROM snapshot_v1.queue_job WHERE request_key LIKE 'md1-%' ORDER BY request_key").fetchall()
        check("exact_media_dependency_order",rows,[("md1-"+k+"-A04","sp1-"+k+"-A06","PLANNED",0),("md1-"+k+"-A05","md1-"+k+"-A04","PLANNED",0)])
        check("original_thirteen_unchanged",c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q WHERE request_key NOT LIKE 'md1-%' ORDER BY request_key").fetchall(),before)
        h=sha256(b"synthetic independent media account").hexdigest()
        c.execute("INSERT INTO media_v1.account VALUES(%s,date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,1,1000000,0,0,%s,%s,clock_timestamp()+interval '1 hour',true)",(t,h,h))
    check("A04_waits_A06",current("A04"),False)
    check("A05_waits_A04",current("A05"),False)
    ctx["synthetic_history"]("A06",ctx["jobs"]["A06"])
    check("zero_funds_block_A04_even_accepted_A06",current("A04"),False)
    check("zero_funds_block_A05",current("A05"),False)
    # Independent artificial funding fact solely for disposable readiness.
    with admin() as c:c.execute("UPDATE media_v1.account SET approval_generation=2,funded_microusd=1000000 WHERE tenant_id=%s",(t,))
    check("funded_controlled_A04_dependency_ready",current("A04"))
    check("funded_A05_missing_real_A04_artifact",current("A05"),False)
    with conn(base.ROLE_WORK) as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(t,))
        check("funded_legacy_claim_stays_hold",c.execute("UPDATE snapshot_v1.queue_job SET state='RUNNING',generation=1,revision=1,lease_owner='fixture-worker',lease_until=clock_timestamp()+interval '30 seconds' WHERE request_key=%s RETURNING request_key",("md1-"+k+"-A04",)).fetchall(),[])
    check("wrong_role_denied",call(planner,"SELECT snapshot_v1.media_job_current(%s,%s,%s,%s)",(t,s,"md1-"+k+"-A04","A05")),False)
    check("wrong_tenant_denied",call(planner,"SELECT snapshot_v1.media_job_current(%s,%s,%s,%s)",("wrong",s,"md1-"+k+"-A04","A04")),False)
    check("owner_revocation_stops_media",ctx["revoke"]())
    check("revoked_readiness_off",current("A04"),False)
    check("revoked_plan_refused",plan(),"REFUSED")
    with admin() as c:
        check("no_media_execution_or_fake_artifact",c.execute("SELECT (SELECT count(*) FROM media_v1.launch),(SELECT count(*) FROM media_v1.operation),(SELECT count(*) FROM media_v1.hold),(SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE job_key LIKE 'md1-%'),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(0,0,0,0,0))
        check("both_media_jobs_remain_planned",c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE request_key LIKE 'md1-%' ORDER BY request_key").fetchall(),[("PLANNED",0),("PLANNED",0)])
    print(json.dumps({"MEDIA_DAG_RESULT":True,"unique":len(checks),"external":0,"paid":0,"media_assets":0,"actual_customer":False}),flush=True)
if __name__=="__main__":main()
