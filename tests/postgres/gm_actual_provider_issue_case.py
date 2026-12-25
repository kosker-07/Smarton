"""Actual independently approved provider metadata, no attempt or send."""
import json,os
import psycopg
from psycopg.types.json import Jsonb
import w07_service_harness as pg
COLS=('tenant_id','subject','job_id','lease_generation','authority_sha256','model','request_sha256','payload_sha256','configuration_sha256','credential_ref','approved_input_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','owner_cap_microusd','expires_at','active','provider')

def issue(admin,db,authority,scope,check):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    k=authority.key;args=(k.tenant,k.subject,k.job_id,k.lease_generation,scope)
    def call(role,stmt,values=()):
        with db(role) as c:
            z=c.execute(stmt,values).fetchall();c.commit();return z
    result=call('gm_hold_writer','SELECT * FROM gm_openai_actual_provider_v1.candidate(%s,%s,%s,%s,%s)',args)
    check('actual_GM_provider_exact_candidate_cardinality',len(result),1)
    digest,lease,authorized=result[0]
    check('actual_GM_provider_candidate_original_lease_and_no_authority',(lease,authorized),(authority.lease_until,False))
    with admin() as c:
        c.execute("SET LOCAL TimeZone='UTC'")
        row=c.execute("""SELECT c.authority_sha,c.request_sha,c.payload_sha,a.gm_descriptor,p.config_body::jsonb->'configuration',i.candidate_sha,i.grant_sha
         FROM gm_openai_commitment_v1.commitment c JOIN gm_openai_actual_grant_v1.issued i USING(scope_sha)
         CROSS JOIN gm_raw_openai_purpose_v1.enrollment a JOIN snapshot_v1.managed_openai_review_configuration p
         ON (p.tenant_id,p.configuration_sha)=(a.tenant,a.gm_descriptor->>'config_sha')
         WHERE c.scope_sha=%s""",(scope,)).fetchone()
        auth,request,payload,desc,cfg,grant_candidate,grant_sha=row
        import datetime
        v=(k.tenant,k.subject,k.job_id,k.lease_generation,auth,authority.model,request,payload,desc['config_sha'],desc['credential_ref'],authority.max_input_tokens,cfg['input_rate_microusd_per_million'],cfg['output_rate_microusd_per_million'],desc['cap_micro'],datetime.datetime.fromtimestamp(lease,datetime.timezone.utc),True,'openai')
        # Reconstruct using exact canonical PostgreSQL typed row; no raw payload.
        body={key:(value.isoformat() if key=='expires_at' else value) for key,value in zip(COLS,v)}
        independent=c.execute("""SELECT encode(sha256(convert_to(jsonb_build_array('gm-actual-provider-candidate-v1',%s::text,%s::text,%s::text,to_jsonb(p))::text,'UTF8')),'hex') FROM jsonb_populate_record(NULL::snapshot_v1.production_provider_approval,%s::jsonb) p""",(scope,grant_candidate,grant_sha,Jsonb(body))).fetchone()[0]
        check('actual_GM_independent_exact_provider_candidate_digest',digest,independent)
        check('actual_GM_provider_reviewer_and_hold_writer_no_direct_table_grant',c.execute("""SELECT
         NOT has_table_privilege('gm_hold_writer','snapshot_v1.production_provider_approval','INSERT'),
         NOT has_table_privilege('gm_openai_actual_provider_reviewer','gm_openai_actual_provider_v1.binding','SELECT'),
         NOT has_function_privilege('gm_openai_actual_provider_reviewer','gm_openai_actual_provider_v1.issue(text,text,text,bigint,text,text)','EXECUTE')""").fetchone(),(True,True,True))
    stmt='SELECT gm_openai_actual_provider_v1.issue(%s,%s,%s,%s,%s,%s)'
    check('actual_GM_provider_default_off_before_independent_binding',call('gm_hold_writer',stmt,args+(digest,)),[(False,)])
    try:
        with db('production_provider_approver') as c:
            pg.bind(c,k.tenant);c.execute('INSERT INTO snapshot_v1.production_provider_approval('+','.join(COLS[:-1])+') VALUES('+','.join(['%s']*(len(v)-1))+')',v[:-1])
    except psycopg.errors.InsufficientPrivilege as ex:
        check('actual_GM_exact_direct_provider_approver_still_disabled',ex.diag.message_primary,'managed OpenAI GM provider approval separately disabled')
    else:raise AssertionError('direct actual GM provider approval unexpectedly allowed')
    reviewer='gm_openai_actual_provider_reviewer';actor='fixture-independent-GM-provider'
    with admin() as c:c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,actor));c.commit()
    with db('snapshot_owner') as c:
        c.execute('INSERT INTO gm_openai_actual_provider_v1.binding VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(scope,reviewer,actor,k.tenant,k.subject,k.job_id,k.lease_generation,digest,lease));c.commit()
    check('actual_GM_provider_binding_without_review_denied',call('gm_hold_writer',stmt,args+(digest,)),[(False,)])
    check('actual_GM_independent_exact_provider_approval',call(reviewer,"SELECT gm_openai_actual_provider_v1.decide(%s,%s,'approve')",(scope,digest)),[(True,)])
    check('actual_GM_forged_provider_candidate_denied',call('gm_hold_writer',stmt,args+('0'*64,)),[(False,)])
    check('actual_GM_canonical_exact_provider_approval_issued',call('gm_hold_writer',stmt,args+(digest,)),[(True,)])
    with admin() as c:
        check('actual_GM_exact_all_provider_approval_fields',c.execute('SELECT '+','.join(COLS)+' FROM snapshot_v1.production_provider_approval WHERE job_id=%s',(k.job_id,)).fetchone(),v)
        check('actual_GM_one_provider_no_attempt_dispatch_usage',c.execute("""SELECT
        (SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s),
        (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),
        (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),
        (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s),
        (SELECT count(*) FROM gm_openai_actual_provider_v1.issued WHERE scope_sha=%s)""",(k.job_id,)*4+(scope,)).fetchone(),(1,0,0,0,1))
        remain=float(c.execute("SELECT %s-extract(epoch FROM clock_timestamp())",(authority.lease_until,)).fetchone()[0])
        check('actual_GM_provider_issued_under_original_current_lease',remain>0,True)
    check('actual_GM_provider_one_shot_replay_denied',call('gm_hold_writer',stmt,args+(digest,)),[(False,)])
    print(json.dumps({'actual_GM_canonical_provider_approval':True,'remaining_original_lease_seconds':round(remain,2),'attempt_created':False,'dispatch_rows':0,'external_provider_calls':0}),flush=True)
