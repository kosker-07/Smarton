"""Actual accepted GM to specialist owner/planner route in the exact mixed PG16 fixture.

No specialist history is seeded. Existing accepted GM/A15, owner window and
five parent jobs must already exist in the same catalog. This is NOT the
fresh corrected 115 kernel-peer production candidate.
"""
import json,os,time
from pathlib import Path
from customer_run_case import _logins
import w07_service_harness as pg
ROOT=Path(__file__).resolve().parents[2]
ROLES=("A03","A06","A07","A08","A09","A10","A11","A12")
OWNER="customer_strategy_specialist_owner"; PLANNER="customer_strategy_specialist_planner"
def run(admin,db,authority):
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_GM_ACTUAL_SETUP_ONLY")=="yes"
    assert os.getenv("SMARTON_SPECIALIST_GM_HANDOFF_ONLY")=="yes"
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==("127.0.0.1",55432,"smarton_ci","smarton_w07_service")
    key=authority.key;t,s,j=key.tenant,key.subject,key.job_id
    checks=[]
    def check(n,a,b):
        assert n not in checks and a==b,(n,a,b)
        checks.append(n);print("SPECIALIST_GM_HANDOFF_PASS "+n,flush=True)
    def call(role,stmt,args=(),*,jit_off=True):
        with db(role) as c:
            check("actor_"+role+"_"+str(len(checks)),c.execute("SELECT session_user,current_database()").fetchone(),(role,pg.DB))
            c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='5s'")
            if jit_off:c.execute("SET LOCAL jit=off")
            start=time.monotonic()
            try:return c.execute(stmt,args).fetchone()[0]
            finally:print(json.dumps(dict(specialist_map_role=role,jit_off=jit_off,elapsed=round(time.monotonic()-start,3))),flush=True)
    def prior(c):
        return c.execute("""SELECT r.stage,q.request_key,to_jsonb(q) FROM snapshot_v1.customer_strategy_run_job r
        JOIN snapshot_v1.queue_job q ON (r.tenant_id,r.subject,r.job_key)=(q.tenant_id,q.subject,q.request_key)
        WHERE (r.tenant_id,r.subject,r.request_key)=(%s,%s,%s) ORDER BY r.stage""",(t,s,parent)).fetchall()
    def all_functions(c):
        return dict(c.execute("""SELECT p.oid::regprocedure::text,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl)::text
          FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace""").fetchall())
    with admin() as c:
        check("actual_mixed_not_fresh115_database",c.execute("SELECT current_database()").fetchone(),(pg.DB,))
        row=c.execute("SELECT request_key FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key,stage)=(%s,%s,%s,'GM')",(t,s,j)).fetchone()
        if row is None:raise AssertionError("actual GM parent map missing")
        parent=row[0]
        state=c.execute("SELECT deadline,clock_timestamp(),EXISTS(SELECT FROM snapshot_v1.customer_strategy_end e WHERE (e.tenant_id,e.subject,e.request_key)=(%s,%s,%s)) FROM snapshot_v1.customer_strategy_run WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,parent,t,s,parent)).fetchone()
        check("actual_parent_original_deadline_current",state[0]>state[1],True)
        check("actual_parent_not_ended",state[2],False)
        before=prior(c);check("actual_original_five_accepted",len(before)==5 and {z[0] for z in before}=={"GM","A01","A02","A13","A14"} and all(z[2]["state"]=="ACCEPTED" for z in before),True)
        gm=next(z for z in before if z[0]=="GM")
        check("actual_GM_exact_independent_receipt",c.execute("""SELECT count(*) FROM snapshot_v1.artifact_receipt a JOIN snapshot_v1.artifact_receipt v
          ON (a.tenant_id,a.job_subject,a.job_key,a.generation,a.receipt_id,a.digest,a.actor_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.target_id,v.target_sha256,v.target_producer)
          JOIN snapshot_v1.artifact_receipt e ON (e.tenant_id,e.job_subject,e.job_key,e.generation,e.receipt_id)=(v.tenant_id,v.job_subject,v.job_key,v.generation,v.evidence_id)
          WHERE (a.tenant_id,a.job_subject,a.job_key)=(%s,%s,%s) AND a.kind='GM_strategy' AND a.provenance='AGENT_ARTIFACT' AND a.digest=%s AND v.kind='A15_exact_artifact_verdict'
          AND v.verdict='PASS' AND v.provenance='INDEPENDENT_VERDICT' AND v.actor_id=%s AND v.actor_id<>a.actor_id
          AND e.kind='exact_test_evidence' AND e.provenance='VERIFIED_TEST_EVIDENCE' AND (e.target_id,e.target_sha256,e.target_producer)=(a.receipt_id,a.digest,a.actor_id)
          AND e.actor_id<>a.actor_id AND e.actor_id<>v.actor_id""",(t,s,j,gm[2]["draft_sha256"],gm[2]["reviewer"])).fetchone(),(1,))
        old=all_functions(c)
        _logins(c,(OWNER,PLANNER))
        c.execute((ROOT/"internal/db/customer_strategy_specialist_dag_v1.proposal.sql").read_text(),prepare=False);c.commit()
        after=all_functions(c)
        check("actual_DAG_old_functions_unchanged",all(after.get(k)==v for k,v in old.items()),True)
        deadline=c.execute("SELECT least(deadline,clock_timestamp()+interval '15 minutes') FROM snapshot_v1.customer_strategy_run WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,parent)).fetchone()[0]
    # Same negative no-opt-in role RPC measured under unchanged timeouts.
    import psycopg
    try:baseline=call(PLANNER,"SELECT snapshot_v1.plan_customer_strategy_specialists(%s,%s)",(s,parent),jit_off=False)
    except psycopg.errors.QueryCanceled:baseline="TIMEOUT"
    check("actual_original_negative_result_or_timeout",baseline in ("REFUSED","TIMEOUT"),True)
    check("actual_no_independent_optin_no_plan",call(PLANNER,"SELECT snapshot_v1.plan_customer_strategy_specialists(%s,%s)",(s,parent)),"REFUSED")
    check("actual_current_owner_exact_optin",call(OWNER,"SELECT snapshot_v1.approve_customer_strategy_specialists(%s,%s,%s)",(s,parent,deadline)),True)
    check("actual_planner_eight_jobs",call(PLANNER,"SELECT snapshot_v1.plan_customer_strategy_specialists(%s,%s)",(s,parent)),"PLANNED")
    check("actual_planner_replay_no_duplicate",call(PLANNER,"SELECT snapshot_v1.plan_customer_strategy_specialists(%s,%s)",(s,parent)),"ALREADY")
    with admin() as c:
        jobs=c.execute("""SELECT x.role,x.job_key,q.state,q.predecessor,q.generation,
        q.deadline=(SELECT deadline FROM snapshot_v1.customer_strategy_run WHERE (tenant_id,subject,request_key)=(%s,%s,%s))
        FROM snapshot_v1.customer_strategy_specialist_job x JOIN snapshot_v1.queue_job q ON (x.tenant_id,x.subject,x.job_key)=(q.tenant_id,q.subject,q.request_key)
        WHERE (x.tenant_id,x.subject,x.request_key)=(%s,%s,%s) ORDER BY x.role""",(t,s,parent,t,s,parent)).fetchall()
        check("actual_exact_eight_PLANNED_map_original_deadline",jobs,[(r,"sp1-"+parent+"-"+r,"PLANNED","sp1-"+parent+"-A06" if r=="A03" else parent,0,True) for r in ROLES])
        check("actual_original_five_rows_unchanged",prior(c),before)
        check("actual_no_specialist_grants_attempt_dispatch_usage",c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id LIKE 'sp1-%'),(SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id LIKE 'sp1-%'),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id LIKE 'sp1-%'),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id LIKE 'sp1-%')""").fetchone(),(0,0,0,0))
        check("actual_old_manifest_guards_preserved",c.execute("SELECT snapshot_v1.manifest_transport_catalog(),snapshot_v1.manifest_launch_prerequisites(),snapshot_v1.broker_metadata_prerequisites()").fetchone(),(True,True,True))
    print(json.dumps(dict(actual_guarded_GM_to_specialist_map=True,checks=checks,passed=len(checks),actual_five_accepted=5,eight_planned=8,specialist_claimed=0,specialist_provider_calls=0,external_provider_calls=0,actual_customer=False,production=False,profile="mixed_pg16_not_fresh115")),flush=True)
    return dict(tenant=t,subject=s,parent=parent,jobs={r:"sp1-"+parent+"-"+r for r in ROLES},deadline=deadline,admin=admin,db=db)
