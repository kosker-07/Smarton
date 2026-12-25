"""Independent actual GM attempt-only fixture; protected broker, no send."""
import json,os,hmac,psycopg,time
from hashlib import sha256
import w07_service_harness as pg
from gm_openai_materialize_case import supervisor

def issue(admin,db,authority,scope,check,broker_key,payload_binding,ca):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    k=authority.key;args=(k.tenant,k.subject,k.job_id,k.lease_generation,scope)
    def call(role,stmt,values=()):
        started=time.monotonic()
        with db(role) as c:
            c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='20s'")
            z=c.execute(stmt,values).fetchall();c.commit()
        print(json.dumps({'actual_GM_attempt_fixture_role':role,'elapsed_seconds':round(time.monotonic()-started,3),'remaining_original_lease_seconds':round(authority.lease_until-time.time(),2)}),flush=True)
        return z
    rows=call('gm_hold_writer','SELECT * FROM gm_openai_actual_attempt_v1.candidate(%s,%s,%s,%s,%s)',args)
    check('actual_GM_attempt_exact_candidate_cardinality',len(rows),1)
    digest,lease,attempt_id,req,auth,worker,skill,manifest,payload,device,inode,size,uid=rows[0]
    with admin() as c:
        row=c.execute("""SELECT encode(sha256(convert_to(jsonb_build_array('gm-actual-attempt-candidate-v1',c.scope_sha,p.candidate_sha,p.approval_sha,l.claim_sha,left(encode(sha256(convert_to(jsonb_build_array('gm-actual-attempt-id-v1',c.scope_sha,p.candidate_sha,c.request_sha,c.authority_sha)::text,'UTF8')),'hex'),32),c.request_sha,c.payload_sha,c.authority_sha,r.worker_actor,r.reservation_id,r.idempotency_key,r.skill_sha256,r.manifest_sha256,c.expiry)::text,'UTF8')),'hex'),c.expiry,c.request_sha,c.authority_sha,c.worker,r.skill_sha256,r.manifest_sha256,c.payload_sha,d.device,d.inode,d.size_bytes,d.owner_uid
         FROM gm_openai_commitment_v1.commitment c JOIN gm_openai_actual_provider_v1.issued p USING(scope_sha) JOIN gm_openai_claim_only_v1.binding l USING(scope_sha)
         JOIN gm_openai_payload_custody_v1.receipt d USING(scope_sha) JOIN snapshot_v1.role_attempt_grant r ON (r.tenant_id,r.subject,r.job_id,r.lease_generation)=(c.tenant,c.subject,c.job,c.generation) WHERE c.scope_sha=%s""",(scope,)).fetchone()
        check('actual_GM_attempt_independent_exact_binding',(digest,lease,req,auth,worker,skill,manifest,payload,device,inode,size,uid),row)
        check('actual_GM_attempt_original_lease',lease,authority.lease_until)
        check('actual_GM_attempt_no_direct_role_or_worker_secret_access',c.execute("""SELECT NOT has_table_privilege('gm_hold_writer','snapshot_v1.role_attempt','INSERT'),NOT has_table_privilege('gm_hold_writer','snapshot_v1.role_attempt_audit','INSERT'),NOT has_schema_privilege('role_attempt_runtime','gm_openai_actual_attempt_v1','USAGE'),NOT has_function_privilege('gm_openai_actual_attempt_reviewer','gm_openai_actual_attempt_v1.claim(text,text,text,bigint,text,text,text)','EXECUTE')""").fetchone(),(True,True,True,True))
    stmt='SELECT gm_openai_actual_attempt_v1.claim(%s,%s,%s,%s,%s,%s,%s)'
    tag=hmac.new(broker_key,('gm-actual-attempt-claim-v1:'+scope+':'+digest).encode('ascii'),sha256).hexdigest()
    check('actual_GM_attempt_default_off_before_independent_binding',call('gm_hold_writer',stmt,args+(digest,tag)),[(False,)])
    reviewer='gm_openai_actual_attempt_reviewer';actor='fixture-independent-GM-attempt'
    with admin() as c:c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_reviewer_A15',true)",(k.tenant,actor));c.commit()
    with db('snapshot_owner') as c:
        c.execute('INSERT INTO gm_openai_actual_attempt_v1.binding VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(scope,reviewer,actor,k.tenant,k.subject,k.job_id,k.lease_generation,digest,lease));c.commit()
    check('actual_GM_attempt_binding_without_review_denied',call('gm_hold_writer',stmt,args+(digest,tag)),[(False,)])
    check('actual_GM_independent_exact_attempt_approval',call(reviewer,"SELECT gm_openai_actual_attempt_v1.decide(%s,%s,'approve')",(scope,digest)),[(True,)])
    check('actual_GM_forged_attempt_HMAC_denied',call('gm_hold_writer',stmt,args+(digest,'0'*64)),[(False,)])
    request=dict(claim=dict(operation='attempt',broker_key_hex=broker_key.hex(),binding=payload_binding,scope=scope,tenant=k.tenant,subject=k.subject,job=k.job_id,generation=k.lease_generation,expected=digest),password=pg.ROLES['gm_hold_writer'],ca=ca)
    print(json.dumps({'actual_GM_before_attempt_broker_lease_seconds':round(lease-time.time(),2)}),flush=True)
    result=supervisor('--claim-payload',request,timeout=30)
    print(json.dumps({'actual_GM_after_attempt_broker_lease_seconds':round(lease-time.time(),2)}),flush=True)
    check('actual_GM_isolated_broker_claimed_attempt',result,dict(ok=True,attempt_id=attempt_id,lease_until=lease,raw_to_worker=False,provider_authorized=False))
    print(json.dumps({'actual_GM_before_generic_negative_lease_seconds':round(lease-time.time(),2)}),flush=True)
    try:
        with db('role_attempt_runtime') as c:
            c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='5s'");pg.bind(c,k.tenant);c.execute("SELECT set_config('smarton.attempt_worker',%s,true)",(worker,))
            result=c.execute("SELECT snapshot_v1.role_attempt_audit_event(%s,%s,%s,%s,%s,'SKILL_LOAD','ALLOW',NULL,NULL,%s,%s,%s)",(k.tenant,k.subject,k.job_id,worker,k.lease_generation,skill,manifest,skill)).fetchone()
            c.rollback()
            check('actual_GM_generic_runtime_no_canonical_audit_or_attempt',result,(False,))
    except psycopg.errors.InsufficientPrivilege as ex:
        check('actual_GM_generic_runtime_no_canonical_audit_or_attempt',ex.diag.message_primary,'managed OpenAI GM audit separately disabled')
    with admin() as c:
        check('actual_GM_canonical_exact_attempt_row',c.execute("SELECT state,attempt_id,request_sha256,authority_sha256,worker_actor,presend_at,finished_at FROM snapshot_v1.role_attempt WHERE job_id=%s",(k.job_id,)).fetchone(),('CLAIMED',attempt_id,req,auth,worker,None,None))
        check('actual_GM_exact_attempt_audit',c.execute("SELECT stage,state,request_sha256 FROM snapshot_v1.role_attempt_audit WHERE job_id=%s ORDER BY observed_at",(k.job_id,)).fetchall(),[('SKILL_LOAD','ALLOW',None),('PRECLAIM','AUTHORIZED',req),('CLAIM','CLAIMED',req)])
        check('actual_GM_one_attempt_no_dispatch_usage',c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s)""",(k.job_id,)*3).fetchone(),(1,0,0))
        remain=float(c.execute("SELECT %s-extract(epoch FROM clock_timestamp())",(lease,)).fetchone()[0])
        check('actual_GM_attempt_under_original_current_lease',remain>0,True)
    check('actual_GM_attempt_one_shot_replay_denied',call('gm_hold_writer',stmt,args+(digest,tag)),[(False,)])
    print(json.dumps(dict(actual_GM_canonical_attempt_claimed=True,remaining_original_lease_seconds=round(remain,2),dispatch_rows=0,external_provider_calls=0)),flush=True)
