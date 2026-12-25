"""Actual canonical PG16: output proposal installed dormantly, no observation.
Positive normalized/accepted output fixture composes with the separate current
and protected observation source, never fake authorization from this test.
"""
import os,json
from pathlib import Path
from hashlib import sha256
import customer_strategy_specialist_dag_case as dag
from psycopg import sql
from internal.runtime.specialist_output_promotion import SpecialistResponseReviewer,SpecialistDraftPromoter,_REVIEW,_PROMOTE
from internal.runtime.worker_authority import PrivateDraftStore
import tempfile

ROOT=Path(__file__).resolve().parents[2]
CHECKS=[]
def check(name,ok):
    assert name not in CHECKS and ok,name
    CHECKS.append(name);print("PASS "+name,flush=True)

def install(f):
    a=f["admin"];connect=f["connect"]
    path=ROOT/"internal/db/openai_specialist_output_promotion_v1.proposal.sql"
    with a() as c:
        before=c.execute("""SELECT oid::regprocedure::text,prosrc,proacl::text FROM pg_proc WHERE pronamespace='snapshot_v1'::regnamespace
        AND proname IN ('start_customer_strategy','record_artifact_receipt','finish_role_attempt','promote_a01_draft','promote_a02_draft','promote_a13_draft','promote_a14_draft','read_gm_customer_draft') ORDER BY 1""").fetchall()
        for role in ("specialist_response_reviewer","specialist_draft_promoter"):
            c.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD NULL").format(sql.Identifier(role)))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(dag.DB),sql.Identifier(role)))
        c.commit()
        c.execute(path.read_text(),prepare=False);c.commit()
        check("first_four_and_canonical_receipt_functions_unchanged",c.execute("""SELECT oid::regprocedure::text,prosrc,proacl::text FROM pg_proc WHERE pronamespace='snapshot_v1'::regnamespace
        AND proname IN ('start_customer_strategy','record_artifact_receipt','finish_role_attempt','promote_a01_draft','promote_a02_draft','promote_a13_draft','promote_a14_draft','read_gm_customer_draft') ORDER BY 1""").fetchall()==before)
        check("canonical_five_map_unchanged",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_run_job").fetchone()==(5,))
        check("canonical_eight_map_unchanged",c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_specialist_job").fetchone()==(8,))
        check("output_default_no_bindings_or_receipts",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.specialist_output_binding),(SELECT count(*) FROM snapshot_v1.specialist_reviewed_output)").fetchone()==(0,0))
        pins={}
        for role,sig in (("specialist_response_reviewer",_REVIEW),("specialist_draft_promoter",_PROMOTE)):
            body,pin=c.execute("SELECT prosrc,encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()
            check("exact_function_pin_"+role,sha256(body.encode()).hexdigest()==pin and body in path.read_text())
            check("no_raw_acl_"+role,c.execute("""SELECT NOT has_table_privilege(%s,'snapshot_v1.specialist_reviewed_output','INSERT'),
             NOT has_table_privilege(%s,'snapshot_v1.artifact_receipt','INSERT'),NOT has_table_privilege(%s,'snapshot_v1.queue_job','UPDATE')""",(role,role,role)).fetchone()==(True,True,True))
            pins[role]=pin
    return pins

def main():
    assert os.getenv("SMARTON_SPECIALIST_OUTPUT_DISPOSABLE_ONLY")=="yes"
    f=dag.main(setup_only=True);a=f["admin"];connect=f["connect"];t,s=f["tenant"],f["subject"];j=f["jobs"]["A09"]
    pins=install(f)
    review=SpecialistResponseReviewer(lambda:connect("specialist_response_reviewer"),expected_database=dag.DB,
        body_sha256=pins["specialist_response_reviewer"],reviewer_actor="fixture-test-proof",enabled=True)
    check("reviewer_exact_function_acl_ready",review.ready())
    with tempfile.TemporaryDirectory() as path:
        os.chmod(path,0o700);store=PrivateDraftStore(path)
        try:
            promoter=SpecialistDraftPromoter(lambda:connect("specialist_draft_promoter"),expected_database=dag.DB,
                          body_sha256=pins["specialist_draft_promoter"],private_store=store,enabled=True)
            check("promotion_exact_function_acl_ready",promoter.ready())
        finally:store.close()
    args=(t,s,j,"fixture-producer-A09",1,"A09","fixture-test-proof",*("1"*64,)*7,1,1,1,"REVIEW_PENDING")
    with connect("specialist_response_reviewer") as c:
        check("no_broker_and_no_binding_review_denied",c.execute("SELECT snapshot_v1.record_specialist_response_review("+",".join(["%s"]*len(args))+")",args).fetchone()==(False,))
    with connect("specialist_draft_promoter") as c:
        check("no_independent_review_no_promotion",c.execute("SELECT snapshot_v1.promote_specialist_draft(%s,%s,%s,%s,%s,%s)",(t,s,j,"fixture-producer-A09",1,"1"*64)).fetchone()==(False,))
    with a() as c:
        check("all_new_jobs_still_PLANNED",c.execute("SELECT count(*) FROM snapshot_v1.queue_job WHERE request_key LIKE 'sp1-%' AND state='PLANNED' AND generation=0").fetchone()==(8,))
        check("no_specialist_artifact_or_provider_rows",c.execute("SELECT (SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE job_key LIKE 'sp1-%'),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)").fetchone()==(0,0,0))
    print(json.dumps({"SPECIALIST_OUTPUT_DORMANT":True,"passed":len(CHECKS),"unique":len(set(CHECKS)),"external_provider_calls":0,"production":False,"actual_customer":False,"broker_observation_installed":False}),flush=True)
if __name__=="__main__":main()
