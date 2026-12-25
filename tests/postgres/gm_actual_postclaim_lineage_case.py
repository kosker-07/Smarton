"""Actual post-claim metadata proof only: no grant, attempt or send.
Invoked in the fresh same-catalog positive fixture while the original
canonical RUNNING lease and protected payload are still current.
"""
import json,os,time
from psycopg.types.json import Jsonb
import w07_service_harness as pg
from internal.skills.role_attempts import _digest,_COLUMNS

def postclaim(admin,db,authority,scope,check):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    k=authority.key
    args=(k.tenant,k.subject,k.job_id,k.lease_generation,scope)
    with admin() as c:
        expected=c.execute("""SELECT base_sha,plan_sha,seal_sha,source_tuple_sha,authority_sha,schema_sha,request_sha,payload_sha,expiry
         FROM gm_openai_commitment_v1.commitment WHERE (tenant,subject,job,generation,scope_sha)=(%s,%s,%s,%s,%s)""",args).fetchone()
        check('actual_GM_original_claim_lease_still_current',float(c.execute("SELECT %s-extract(epoch FROM clock_timestamp())",(authority.lease_until,)).fetchone()[0])>0,True)
        check('actual_GM_postclaim_metadata_ACL_isolated',c.execute("""SELECT
         NOT has_function_privilege('role_attempt_runtime','snapshot_v1.gm_actual_execution_lineage(text,text,text,bigint,text)','EXECUTE'),
         NOT has_function_privilege('role_attempt_runtime','snapshot_v1.gm_actual_attempt_candidate(text,text,text,bigint,text)','EXECUTE'),
         NOT has_function_privilege('production_grant_issuer','snapshot_v1.gm_actual_attempt_candidate(text,text,text,bigint,text)','EXECUTE')""").fetchone(),(True,True,True))
    assert expected is not None and expected[4]==_digest(authority)
    with db('gm_hold_writer') as c:
        lineage=c.execute('SELECT * FROM snapshot_v1.gm_actual_execution_lineage(%s,%s,%s,%s,%s)',args).fetchall()
        check('actual_GM_original_claim_exact_four_lineage',len(lineage),1)
        line=lineage[0]
        check('actual_GM_lineage_exact_source_payload_lease_no_authority',line[1:],(expected[3],expected[6],expected[7],authority.lease_until,False,False,False,False))
    with db('gm_hold_writer') as c:
        result=c.execute('SELECT * FROM snapshot_v1.gm_actual_attempt_candidate(%s,%s,%s,%s,%s)',args).fetchall()
        check('actual_GM_exact_role_grant_candidate_cardinality',len(result),1)
        candidate=result[0]
        check('actual_GM_candidate_exact_original_request_payload_lease_no_authority',candidate[1:],(expected[6],expected[7],authority.lease_until,False,False,False))
    a=authority
    grant=(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,'GM',a.skill,a.version,a.skill_sha256,a.envelope_sha256,a.manifest_sha256,_digest(a.role_job),_digest(a),a.policy_version,a.scope_grant_id,a.scope_generation,a.reservation_id,a.reservation_generation,a.reserved_microusd,a.model,a.route,a.idempotency_key,a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at,a.max_input_tokens,a.max_output_tokens,False,True,True,True)
    assert len(grant)==len(_COLUMNS)==32
    with admin() as c:
        meta=c.execute("""SELECT a.gm_descriptor->>'config_sha',b.commit_sha FROM gm_raw_openai_purpose_v1.enrollment a
        CROSS JOIN gm_openai_hold_review_v1.approved b WHERE b.scope_sha=%s""",(scope,)).fetchone()
        exact=c.execute("SELECT encode(sha256(convert_to(jsonb_build_array('gm-actual-attempt-candidate-v1',%s::text,%s::text,%s::text,%s::text,%s::text,%s::text,%s::text,%s::jsonb)::text,'UTF8')),'hex')",(scope,line[0],expected[5],expected[6],expected[7],meta[0],meta[1],Jsonb(grant))).fetchone()[0]
        check('actual_GM_independent_exact_32_field_candidate_digest',candidate[0],exact)
        check('actual_GM_metadata_candidate_no_role_provider_attempt_dispatch_usage',c.execute("""SELECT
            (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),
            (SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s),
            (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),
            (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
            (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(k.job_id,)*5).fetchone(),(0,0,0,0,0))
        secs=float(c.execute("SELECT %s-extract(epoch FROM clock_timestamp())",(authority.lease_until,)).fetchone()[0])
        check('actual_GM_candidate_original_lease_still_current',secs>0,True)
    print(json.dumps({'actual_GM_postclaim_exact_lineage_and_candidate':True,'remaining_original_lease_seconds':round(secs,2),'role_grant_authorized':False,'provider_authorized':False,'launch_authorized':False,'external_provider_calls':0}),flush=True)
    return lineage[0],candidate
