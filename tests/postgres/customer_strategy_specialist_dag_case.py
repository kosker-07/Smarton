"""Actual disposable PG16 canonical five-map and optional second-wave DAG.

The upstream strategy/proof pairs below are explicitly synthetic fixture history:
the actual receipt API creates exact draft/test/PASS records, and a disposable
admin seeds the queue state to exercise dependency gating independently of any
provider. This is NOT a completed GM strategy run or customer acceptance.
"""
from hashlib import sha256
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import json,os
import psycopg
from psycopg import sql
import customer_strategy_product_schema_case as base
from internal.runtime.customer_strategy_request import CustomerStrategyRequest
from internal.runtime.customer_strategy_dispatch import CustomerStrategyStart
from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository

ROOT=Path(__file__).resolve().parents[2]
DB=base.DB
ROLE_OWNER="customer_strategy_specialist_owner"
ROLE_START="customer_strategy_specialist_planner"
ROLE_WORK="queue_runtime"
ROLE_CURRENT="role_attempt_runtime"
ROLES=("A03","A06","A07","A08","A09","A10","A11","A12")
def main(*,setup_only=False):
    if os.getenv("SMARTON_STRATEGY_PRODUCT_DISPOSABLE_ONLY")!="yes" or os.getenv("SMARTON_SPECIALIST_DAG_DISPOSABLE_ONLY")!="yes":
        raise RuntimeError("disposable fixture only")
    base.main() # actual canonical product migration, real five-job start
    checks=[]
    def check(name,actual,expected=True):
        assert actual==expected,(name,actual,expected)
        assert name not in checks,name
        checks.append(name);print("PASS "+name,flush=True)
    def conn(role):return psycopg.connect(**base.ADDR,user=role,dbname=DB)
    def call(role,stmt,args=()):
        with conn(role) as c:return c.execute(stmt,args).fetchone()[0]
    def admin():return conn(base.ADMIN)
    def h(value):return sha256(value.encode()).hexdigest()
    with admin() as c:
        tenant,subject,key=c.execute("SELECT tenant_id,subject,request_key FROM snapshot_v1.customer_strategy_run").fetchone()
        check("fresh_original_five",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_run_job").fetchone()[0],5)
        before=c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q ORDER BY request_key").fetchall()
        pins=c.execute("""SELECT oid::regprocedure::text,encode(sha256(convert_to(prosrc,'UTF8')),'hex'),proacl::text FROM pg_proc
          WHERE pronamespace='snapshot_v1'::regnamespace AND proname IN('start_customer_strategy','step_customer_strategy','customer_strategy_run_guard',
          'customer_strategy_manifest_map_exact','read_gm_customer_draft','request_customer_strategy') ORDER BY 1""").fetchall()
        for role in (ROLE_OWNER,ROLE_START):
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL").format(sql.Identifier(role)))
        for role in (ROLE_OWNER,ROLE_START,ROLE_WORK,ROLE_CURRENT,"artifact_writer","artifact_evidence_writer","artifact_reviewer","customer_strategy_starter"):
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(DB),sql.Identifier(role)))
        c.commit()
        c.execute((ROOT/"internal/db/customer_strategy_specialist_dag_v1.proposal.sql").read_text(),prepare=False);c.commit()
        check("disabled_original_queue_exact",c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q ORDER BY request_key").fetchall(),before)
        check("disabled_original_functions_exact",c.execute("""SELECT oid::regprocedure::text,encode(sha256(convert_to(prosrc,'UTF8')),'hex'),proacl::text FROM pg_proc
          WHERE pronamespace='snapshot_v1'::regnamespace AND proname IN('start_customer_strategy','step_customer_strategy','customer_strategy_run_guard',
          'customer_strategy_manifest_map_exact','read_gm_customer_draft','request_customer_strategy') ORDER BY 1""").fetchall(),pins)
        check("disabled_mapping_zero",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_specialist_job").fetchone()[0],0)
        check("disabled_policy_zero",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_specialist_policy").fetchone()[0],0)
        check("claim_hook_absent",c.execute("SELECT to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)') IS NULL").fetchone()[0])
        for role in (ROLE_OWNER,ROLE_START,ROLE_WORK,ROLE_CURRENT):
            check("private_mapping_acl_"+role,c.execute("""SELECT NOT has_table_privilege(%s,'snapshot_v1.customer_strategy_specialist_job','SELECT'),
             NOT has_table_privilege(%s,'snapshot_v1.customer_strategy_specialist_policy','INSERT'),
             NOT has_function_privilege(%s,'snapshot_v1.specialist_job_current(text,text,text,text)','EXECUTE')""",(role,role,role)).fetchone(),(True,True,True))
        check("no_public_helper",c.execute("SELECT NOT EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='snapshot_v1.specialist_job_is_mapped(text,text,text)'::regprocedure AND a.grantee=0)").fetchone()[0])
    # The real reader/START entrypoint fingerprints must still be ready on the
    # unmodified five-job contract after overlay installation.
    for role,cls,kwargs in (("customer_strategy_requester",CustomerStrategyRequest,{}),
        ("customer_strategy_starter",CustomerStrategyStart,{"subject":subject}),
        ("gm_customer_draft_reader",GMCustomerDraftRepository,{"accepted_display":True})):
        check("existing_entrypoint_ready_"+role,cls(lambda:conn(role),expected_database=DB,**kwargs).ready())
    def approve(sub=subject,k=key,delta="20 minutes"):
        return call(ROLE_OWNER,"SELECT snapshot_v1.approve_customer_strategy_specialists(%s,%s,clock_timestamp()+%s::interval)",(sub,k,delta))
    def plan(sub=subject,k=key):
        return call(ROLE_START,"SELECT snapshot_v1.plan_customer_strategy_specialists(%s,%s)",(sub,k))
    def revoke():
        return call(ROLE_OWNER,"SELECT snapshot_v1.revoke_customer_strategy_specialists(%s,%s)",(subject,key))
    check("no_owner_optin_no_plan",plan(),"REFUSED")
    check("no_accepted_GM_no_optin",approve(),False)
    check("wrong_subject_refused",approve("other-subject"),False)
    check("wrong_request_refused",approve(k="a"*48),False)
    job=lambda role: "sp1-"+key+"-"+role
    with conn(ROLE_WORK) as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,))
        try:c.execute("INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,deadline) VALUES(%s,%s,%s,clock_timestamp()+interval '10 minutes')",(tenant,subject,job("A06")))
        except psycopg.errors.RaiseException:
            c.rollback();check("reserved_prefix_direct_insert_denied",True)
        else:raise AssertionError("reserved namespace direct insert")
    with admin() as c:
        stages=dict(c.execute("SELECT stage,job_key FROM snapshot_v1.customer_strategy_run_job WHERE request_key=%s",(key,)).fetchall())
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,'fixture-independent-A15','artifact_reviewer_A15',true),(%s,'fixture-test-proof','artifact_evidence',true)",(tenant,tenant))
        for role in (*stages,"A06"):
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,true)",(tenant,"fixture-producer-"+role,"artifact_producer_"+role))
    kinds={"A01":"A01_competitor_profile","A02":"A02_market_matrix","A13":"A13_attribution_evidence","A14":"A14_performance_report","GM":"GM_strategy","A06":"A06_fact_checked_copy"}
    def receipt(role,j,kind,operation,actor_id,actor_role,rid,digest,target=None,target_digest=None,producer=None,ev=None,ev_hash=None,verdict=None):
        with conn(role) as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.artifact_actor',%s,true)",(tenant,actor_id))
            return c.execute("SELECT snapshot_v1.record_artifact_receipt(%s,%s,%s,1,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (tenant,subject,j,actor_id,actor_role,rid,kind,digest,operation,target,target_digest,producer,ev,ev_hash,verdict)).fetchone()[0]
    def synthetic_history(role,j,with_review=True,kind=None):
        # Explicit admin fixture history seeding: do not claim prior provider
        # execution/GM completion. Actual receipt registration is independent.
        producer="fixture-producer-"+role; dh=h("fixture-draft-"+role)
        with admin() as c:
            c.execute("SET LOCAL session_replication_role=replica")
            # Original row remains unchanged except fixture-only state.
            c.execute("UPDATE snapshot_v1.queue_job SET state='REVIEW_PENDING',generation=1,revision=1,producer=%s,draft_sha256=%s WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(producer,dh,tenant,subject,j))
            c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'REVIEW_PENDING')",(tenant,subject,j))
        draft="fixture-draft-"+role; proof="fixture-proof-"+role; ver="fixture-verdict-"+role; ph=h(proof)
        check("actual_draft_receipt_"+role,receipt("artifact_writer",j,kind or kinds[role],"draft",producer,role,draft,dh),"registered")
        if not with_review:return
        check("actual_independent_test_receipt_"+role,receipt("artifact_evidence_writer",j,"exact_test_evidence","test","fixture-test-proof","EVIDENCE",proof,ph,draft,dh,producer),"registered")
        check("actual_independent_A15_receipt_"+role,receipt("artifact_reviewer",j,"A15_exact_artifact_verdict","review","fixture-independent-A15","A15",ver,h(ver),draft,dh,producer,proof,ph,"PASS"),"registered")
        with admin() as c:
            c.execute("SET LOCAL session_replication_role=replica")
            c.execute("UPDATE snapshot_v1.queue_job SET state='ACCEPTED',revision=2,reviewer='fixture-independent-A15' WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,j))
            c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,2,'ACCEPTED')",(tenant,subject,j))
    for role in ("A01","A02","A13","A14"):synthetic_history(role,stages[role])
    synthetic_history("GM",key,with_review=False)
    check("GM_review_pending_refuses",approve(),False)
    # Fixture-only apparent acceptance without the exact A15 proof is denied.
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("UPDATE snapshot_v1.queue_job SET state='ACCEPTED',reviewer='fixture-independent-A15' WHERE request_key=%s",(key,))
    check("GM_accepted_label_only_refuses",approve(),False)
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("UPDATE snapshot_v1.queue_job SET state='REVIEW_PENDING',reviewer=NULL WHERE request_key=%s",(key,))
    dh=h("fixture-draft-GM");proof="fixture-proof-GM";ver="fixture-verdict-GM";ph=h(proof)
    check("GM_actual_proof",receipt("artifact_evidence_writer",key,"exact_test_evidence","test","fixture-test-proof","EVIDENCE",proof,ph,"fixture-draft-GM",dh,"fixture-producer-GM"),"registered")
    check("GM_actual_A15_PASS",receipt("artifact_reviewer",key,"A15_exact_artifact_verdict","review","fixture-independent-A15","A15",ver,h(ver),"fixture-draft-GM",dh,"fixture-producer-GM",proof,ph,"PASS"),"registered")
    with admin() as c:
        c.execute("SET LOCAL session_replication_role=replica")
        c.execute("UPDATE snapshot_v1.queue_job SET state='ACCEPTED',revision=2,reviewer='fixture-independent-A15' WHERE request_key=%s",(key,))
        c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,2,'ACCEPTED')",(tenant,subject,key))
    check("accepted_without_optin_no_plan",plan(),"REFUSED")
    check("expiry_outside_original_window",approve(delta="8 hours"),False)
    check("owner_explicit_optin",approve(),True)
    check("owner_cannot_overwrite",approve(),False)
    with admin() as c:
        five=c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q ORDER BY request_key").fetchall()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=sorted(pool.map(lambda _:plan(),range(2)))
    check("atomic_plan_concurrent_once",results,["ALREADY","PLANNED"])
    with admin() as c:
        rows=c.execute("""SELECT x.role,q.request_key,q.predecessor,q.state,q.generation,q.revision,q.deadline=r.deadline,q.created_at<r.started_at
          FROM snapshot_v1.customer_strategy_specialist_job x JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key)
          JOIN snapshot_v1.customer_strategy_run r ON (r.tenant_id,r.subject,r.request_key)=(x.tenant_id,x.subject,x.request_key) ORDER BY x.role""").fetchall()
        check("exact_eight_canonical_planned_jobs",rows,[(r,job(r),job("A06") if r=="A03" else key,"PLANNED",0,0,True,True) for r in ROLES])
        check("exact_eight_PLANNED_events",c.execute("SELECT count(*) FROM snapshot_v1.queue_event WHERE request_key LIKE 'sp1-%' AND revision=0 AND state='PLANNED'").fetchone()[0],8)
        check("original_five_rows_unchanged",c.execute("SELECT to_jsonb(q) FROM snapshot_v1.queue_job q WHERE request_key NOT LIKE 'sp1-%' ORDER BY request_key").fetchall(),five)
        check("original_five_map_unchanged",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_run_job").fetchone()[0],5)
        check("GM_read_latest_not_hidden",c.execute("SELECT request_key FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s ORDER BY created_at DESC,request_key DESC LIMIT 1",(tenant,subject)).fetchone()[0],key)
        if setup_only:
            return {"tenant":tenant,"subject":subject,"request":key,"jobs":{r:job(r) for r in ROLES},"admin":admin,"connect":conn,"synthetic_history":synthetic_history,"revoke":revoke,"checks":tuple(checks)}
        # Diagnostic-only wrapper to inspect private metadata as the existing
        # role_attempt_runtime definer caller. No real helper EXECUTE granted.
        c.execute("""CREATE FUNCTION snapshot_v1.fixture_specialist_current(t text,s text,j text,r text)
         RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
         AS $$SELECT snapshot_v1.specialist_job_current(t,s,j,r)$$""")
        c.execute("ALTER FUNCTION snapshot_v1.fixture_specialist_current(text,text,text,text) OWNER TO snapshot_owner")
        c.execute("REVOKE ALL ON FUNCTION snapshot_v1.fixture_specialist_current(text,text,text,text) FROM PUBLIC")
        c.execute("GRANT EXECUTE ON FUNCTION snapshot_v1.fixture_specialist_current(text,text,text,text) TO role_attempt_runtime")
        c.execute("""CREATE FUNCTION snapshot_v1.fixture_specialist_mapped(t text,s text,j text)
         RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
         AS $$SELECT snapshot_v1.specialist_job_is_mapped(t,s,j)$$""")
        c.execute("ALTER FUNCTION snapshot_v1.fixture_specialist_mapped(text,text,text) OWNER TO snapshot_owner")
        c.execute("REVOKE ALL ON FUNCTION snapshot_v1.fixture_specialist_mapped(text,text,text) FROM PUBLIC")
        c.execute("GRANT EXECUTE ON FUNCTION snapshot_v1.fixture_specialist_mapped(text,text,text) TO role_attempt_runtime")
    def current(role,t=tenant,s=subject,j=None):
        return call(ROLE_CURRENT,"SELECT snapshot_v1.fixture_specialist_current(%s,%s,%s,%s)",(t,s,j or job(role),role))
    check("A03_waits_for_fact_checked_A06",current("A03"),False)
    check("A11_current_A13_and_GM",current("A11"),True)
    for r in ("A06","A07","A08","A09","A10","A12"):check("map_current_"+r,current(r),True)
    check("wrong_role_key_denied",current("A07",j=job("A06")),False)
    check("wrong_tenant_denied",current("A06",t="other-tenant"),False)
    check("wrong_subject_denied",current("A06",s="other-subject"),False)
    # Even current map alone cannot advance queue without the shared exact
    # source-binding hook; no worker/provider authority is created here.
    with conn(ROLE_WORK) as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,))
        check("mapped_direct_claim_HOLD_without_source_hook",c.execute("""UPDATE snapshot_v1.queue_job SET state='RUNNING',generation=1,revision=1,lease_owner='fixture-worker',lease_until=clock_timestamp()+interval '30 seconds' WHERE request_key=%s RETURNING request_key""",(job("A06"),)).fetchall(),[])
    # The dependency positive is again a synthetic history with real artifact
    # receipt API, not completion of the shared broker's future execution.
    synthetic_history("A06",job("A06"))
    check("A03_fact_checked_copy_and_exact_A15_current",current("A03"),True)
    with admin() as c:c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject='fixture-test-proof'",(tenant,))
    check("revoked_test_evidence_actor_blocks_A03",current("A03"),False)
    check("revoked_test_evidence_actor_blocks_GM_chain",current("A09"),False)
    with admin() as c:
        c.execute("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject='fixture-test-proof'",(tenant,))
        c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject='fixture-producer-A13'",(tenant,))
    check("revoked_A13_producer_blocks_A11",current("A11"),False)
    check("independent_A09_still_current",current("A09"),True)
    with admin() as c:c.execute("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject='fixture-producer-A13'",(tenant,))
    check("owner_revokes_once",revoke(),True)
    check("owner_revoke_replay_noop",revoke(),False)
    check("revoked_current_denied",current("A09"),False)
    check("revoked_map_identity_retained",call(ROLE_CURRENT,"SELECT snapshot_v1.fixture_specialist_mapped(%s,%s,%s)",(tenant,subject,job("A09"))),True)
    check("revoked_cannot_replan",plan(),"REFUSED")
    check("revoked_cannot_reapprove",approve(),False)
    with admin() as c:
        check("no_model_or_provider_authority",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.role_attempt),(SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)").fetchone(),(0,0,0,0,0))
        c.execute("DROP FUNCTION snapshot_v1.fixture_specialist_current(text,text,text,text)")
        c.execute("DROP FUNCTION snapshot_v1.fixture_specialist_mapped(text,text,text)")
    print(json.dumps({"SPECIALIST_DAG_RESULT":True,"passed":len(checks),"unique":len(set(checks)),"synthetic_accepted_history":True,
      "actual_end_to_end_GM":False,"actual_customer":False,"external_provider_calls":0,"production":False,"claim_source_hook_installed":False}),flush=True)
if __name__=="__main__":main()
