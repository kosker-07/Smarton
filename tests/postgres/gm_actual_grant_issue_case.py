"""Actual canonical GM grant only, after current original claim.
Independent reviewer, exact candidate, same-transaction issue marker.
No provider approval, attempt, dispatch, usage or execution.
"""
import json,os
import psycopg
import w07_service_harness as pg
from internal.skills.role_attempts import _digest,_COLUMNS

def issue(admin,db,authority,scope,candidate,check):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    k=authority.key;a=authority
    expected=candidate[0]
    args=(k.tenant,k.subject,k.job_id,k.lease_generation,scope,expected)
    def call(role,stmt,values=()):
        with db(role) as c:
            z=c.execute(stmt,values).fetchall();c.commit();return z
    stmt='SELECT gm_openai_actual_grant_v1.issue(%s,%s,%s,%s,%s,%s)'
    row=(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,'GM',a.skill,a.version,a.skill_sha256,a.envelope_sha256,a.manifest_sha256,_digest(a.role_job),_digest(a),a.policy_version,a.scope_grant_id,a.scope_generation,a.reservation_id,a.reservation_generation,a.reserved_microusd,a.model,a.route,a.idempotency_key,a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at,a.max_input_tokens,a.max_output_tokens,False,True,True,True)
    assert len(row)==len(_COLUMNS)==32
    with admin() as c:
        check('actual_GM_new_grant_reviewer_and_hold_writer_no_direct_table_grant',c.execute("""SELECT
         NOT has_table_privilege('gm_hold_writer','snapshot_v1.role_attempt_grant','INSERT'),
         NOT has_table_privilege('gm_openai_actual_grant_reviewer','gm_openai_actual_grant_v1.binding','SELECT'),
         NOT has_function_privilege('gm_openai_actual_grant_reviewer','gm_openai_actual_grant_v1.issue(text,text,text,bigint,text,text)','EXECUTE'),
         NOT has_function_privilege('role_attempt_runtime','gm_openai_actual_grant_v1.issue(text,text,text,bigint,text,text)','EXECUTE')""").fetchone(),(True,True,True,True))
    check('actual_GM_grant_default_off_before_independent_binding',call('gm_hold_writer',stmt,args),[(False,)])
    try:
        with db('production_grant_issuer') as c:
            pg.bind(c,k.tenant);c.execute('INSERT INTO snapshot_v1.role_attempt_grant('+','.join(_COLUMNS)+') VALUES('+','.join(['%s']*len(row))+')',row)
    except psycopg.errors.InsufficientPrivilege as ex:
        check('actual_GM_exact_direct_issuer_still_disabled',ex.diag.message_primary,'managed OpenAI GM attempt/transport separately disabled')
    else:raise AssertionError('direct producer grant unexpectedly admitted')
    reviewer='gm_openai_actual_grant_reviewer';actor='fixture-independent-GM-grant'
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,actor));c.commit()
    with db('snapshot_owner') as c:
        c.execute('INSERT INTO gm_openai_actual_grant_v1.binding VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(scope,reviewer,actor,k.tenant,k.subject,k.job_id,k.lease_generation,expected,authority.lease_until));c.commit()
    check('actual_GM_grant_binding_without_review_denied',call('gm_hold_writer',stmt,args),[(False,)])
    check('actual_GM_independent_exact_grant_approval',call(reviewer,"SELECT gm_openai_actual_grant_v1.decide(%s,%s,'approve')",(scope,expected)),[(True,)])
    check('actual_GM_forged_grant_candidate_denied',call('gm_hold_writer',stmt,args[:-1]+('0'*64,)),[(False,)])
    check('actual_GM_canonical_exact_role_grant_issued',call('gm_hold_writer',stmt,args),[(True,)])
    with admin() as c:
        check('actual_GM_exact_all_32_grant_fields',c.execute('SELECT '+','.join(_COLUMNS)+' FROM snapshot_v1.role_attempt_grant WHERE job_id=%s',(k.job_id,)).fetchone(),row)
        check('actual_GM_one_role_grant_no_provider_attempt_dispatch_usage',c.execute("""SELECT
        (SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),
        (SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s),
        (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),
        (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
        (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s),
        (SELECT count(*) FROM gm_openai_actual_grant_v1.issued WHERE scope_sha=%s)""",(k.job_id,)*5+(scope,)).fetchone(),(1,0,0,0,0,1))
        remain=float(c.execute("SELECT %s-extract(epoch FROM clock_timestamp())",(authority.lease_until,)).fetchone()[0])
        check('actual_GM_grant_issued_under_original_current_lease',remain>0,True)
    check('actual_GM_grant_one_shot_replay_denied',call('gm_hold_writer',stmt,args),[(False,)])
    print(json.dumps({'actual_GM_canonical_role_grant':True,'remaining_original_lease_seconds':round(remain,2),'provider_approved':False,'attempt_created':False,'dispatch_rows':0,'external_provider_calls':0}),flush=True)
