"""Exact independently approved OpenAI raw purpose + canonical hold negative.
No raw data access, GM provider wire, or financial side effect.
"""
from hashlib import sha256
import json,os,time
from psycopg.types.json import Jsonb
import psycopg
import w07_service_harness as pg
from customer_run_case import _logins
from internal.runtime.worker_authority import PrivateDraftStore
from internal.skills.role_execution import ExecutionKey
from internal.skills.role_attempts import _digest
from internal.runtime.gm_atomic_hold import GMHoldIntent

ROLES=('gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver')
def run(admin,db,authority,plan,reviewer,prior_checks):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_OPENAI_RAW_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
    assert authority.provider=='openai'
    k=authority.key;plan_sha,base,source,config,_,_,cap,expiry,*_=plan
    checks=[]
    def check(n,a,b):
        assert n not in checks and a==b,(n,a,b)
        checks.append(n)
    def call(role,stmt,args=()):
        with db(role) as c:return c.execute(stmt,args).fetchall()
    def denied(role,stmt,args=()):
        try:call(role,stmt,args)
        except psycopg.errors.InsufficientPrivilege:return True
        return False
    def read():
        return call('gm_plan_projector','SELECT * FROM gm_raw_openai_purpose_v1.hold_precondition()')
    def decide(role,h,action='approve'):
        return call(role,'SELECT gm_raw_openai_purpose_v1.decide(%s,%s)',(h,action))
    def catalog():
        with admin() as c:return c.execute("""SELECT n.nspname,p.oid::regprocedure::text,p.prosrc,p.proacl::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_form2_v1','gm_managed_openai_v1','profile_v1','snapshot_v1') AND p.proname<>'gm_managed_openai_hold_stopped' ORDER BY 1,2""").fetchall()
    before=catalog()
    with admin() as c:
        _logins(c,ROLES)
        up=(pg.ROOT/'internal/db/gm_raw_openai_purpose_v1.proposal.sql').read_text()
        down=(pg.ROOT/'internal/db/gm_raw_openai_purpose_v1_down.proposal.sql').read_text()
        c.execute(up,prepare=False);c.commit()
        c.execute(down,prepare=False);c.commit()
        check('empty_rollback_removed_only_alt_schema',c.execute("SELECT to_regnamespace('gm_raw_openai_purpose_v1') IS NULL,to_regnamespace('gm_managed_openai_v1') IS NOT NULL").fetchone(),(True,True))
        c.commit();c.execute(up,prepare=False);c.commit()
        e=c.execute('SELECT tenant,subject,job,worker,generation,scope,expiry,sources,seal,authority_sha FROM gm_commitment_v1.enrollment').fetchone()
        c.execute("SET LOCAL TimeZone='UTC'")
        r=c.execute('SELECT owner_actor,operator_actor,run_policy_version,limit_version,encode(sha256(convert_to(to_jsonb(m)::text,\'UTF8\')),\'hex\'),envelope->\'GM\' FROM snapshot_v1.customer_strategy_manifest m WHERE (tenant_id,subject,request_key)=(%s,%s,%s)',(k.tenant,k.subject,k.job_id)).fetchone()
        ref=c.execute('SELECT key_ref FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s',(k.tenant,)).fetchone()[0]
        period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    check('prior_provider_and_canonical_functions_unchanged',catalog(),before)
    check('no_raw_scope_default_off',read(),[])
    for role in ROLES:check(role+'_no_scope',decide(role,base),[(False,)])
    private=sorted([x for x in e[7] if x[0].startswith('A')])
    with db('snapshot_owner') as c:
        c.execute("""INSERT INTO gm_custody_v1.enrollment(gm_enrollment_sha,tenant,subject,job,worker,generation,scope,planner_login,storage_approver_login,storage_reader_login,expiry,private_sources)
        VALUES(%s,%s,%s,%s,%s,%s,%s,'gm_plan_projector','customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader',%s,%s)""",(base,*e[:7],Jsonb(private)));c.commit()
    with admin() as c:custody=c.execute('SELECT gm_custody_v1.record_sha(e) FROM gm_custody_v1.enrollment e').fetchone()[0]
    files=[[x[0],PrivateDraftStore._name(None,ExecutionKey(k.tenant,k.subject,x[3],x[5],x[4]),x[2]),x[2]] for x in private]
    material={'device':1,'inode':2}
    if os.getenv('SMARTON_GM_OPENAI_MATERIALIZE_ONLY')=='yes':
        from gm_openai_materialize_case import prepare_store
        material=prepare_store(files)
    with admin() as c:
        c.execute("SET LOCAL TimeZone='UTC'")
        c.execute("""INSERT INTO gm_raw_openai_purpose_v1.enrollment(purpose,base_sha,custody_sha,tenant,subject,run_key,job,worker,generation,owner_actor,operator_actor,source_owner_actor,storage_owner_actor,manifest_sha,policy_version,limit_version,gm_descriptor,provider,model,config_reviewer,plan_sha,plan_expiry,seal,source_tuple,authority_sha,sources,files,source_login,custody_login,source_uid,storage_uid,store_device,store_inode,expiry)
         SELECT 'GM_PRECLAIM_DIGEST_ONLY',%s,%s,e.tenant,e.subject,e.job,e.job,e.worker,e.generation,%s,%s,'fixture-independent-source','fixture-independent-storage',%s,%s,%s,%s,e.provider,e.model,%s,%s,%s,e.seal,e.source_tuple,e.authority_sha,e.sources,%s,'gm_plan_projector','customer_strategy_gm_custody_reader',42001,42002,%s,%s,%s FROM gm_commitment_v1.enrollment e""",(base,custody,r[0],r[1],r[4],r[2],r[3],Jsonb(r[5]),reviewer,plan_sha,expiry,Jsonb(files),material['device'],material['inode'],expiry));c.commit()
        digest=c.execute('SELECT gm_raw_openai_purpose_v1.record_sha(e) FROM gm_raw_openai_purpose_v1.enrollment e').fetchone()[0]
    check('no_independent_custody_denies_raw_approval',decide(ROLES[0],digest),[(False,)])
    check('actual_storage_owner_decision',call('customer_strategy_gm_custody_approver','SELECT gm_custody_v1.decide(%s,%s,\'approve\')',(base,custody)),[(True,)])
    check('projector_cannot_approve_own_raw',denied('gm_plan_projector','SELECT gm_raw_openai_purpose_v1.decide(%s,\'approve\')',(digest,)),True)
    check('raw_approver_cannot_read_private_scope',denied(ROLES[0],'SELECT * FROM gm_raw_openai_purpose_v1.enrollment'),True)
    def alter(col,value):
        with admin() as c:
            c.execute('UPDATE gm_raw_openai_purpose_v1.enrollment SET '+col+'=%s',(value,));c.commit()
            return c.execute('SELECT gm_raw_openai_purpose_v1.record_sha(e) FROM gm_raw_openai_purpose_v1.enrollment e').fetchone()[0]
    bad=alter('plan_sha','0'*64)
    check('new_hash_wrong_exact_plan_denied',decide(ROLES[0],bad),[(False,)])
    check('exact_plan_restored',alter('plan_sha',plan_sha),digest)
    wrong=json.loads(json.dumps(files));wrong[0][1]='wrong.json';bad=alter('files',Jsonb(wrong))
    check('new_hash_wrong_exact_file_denied',decide(ROLES[0],bad),[(False,)])
    check('exact_file_identity_restored',alter('files',Jsonb(files)),digest)
    for i,role in enumerate(ROLES,1):
        check(role+'_actual_independent_approval',decide(role,digest),[(True,)])
        check(role+'_replay_denied',decide(role,digest),[(False,)])
        check(role+'_exact_quorum',read(),[(digest,plan_sha,expiry,True,False,False,False)] if i==3 else [])
    with db('gm_plan_projector') as c:
        check('locked_current_raw_metadata_only',c.execute('SELECT * FROM gm_raw_openai_purpose_v1.hold_precondition()').fetchall(),[(digest,plan_sha,expiry,True,False,False,False)])
        try:
            with db(ROLES[0]) as d:
                d.execute("SET LOCAL lock_timeout='200ms'");d.execute("SELECT gm_raw_openai_purpose_v1.decide(%s,'revoke')",(digest,))
        except psycopg.errors.LockNotAvailable:check('raw_revocation_waits_for_exact_source_transaction',True,True)
        else:raise AssertionError('raw revocation did not wait')
    if os.getenv('SMARTON_GM_OPENAI_MATERIALIZE_ONLY')=='yes':
        from gm_openai_materialize_case import run as materialize
        materialize(admin,db,authority,plan,digest,base,custody,material,checks)
        return
    # Explicitly no canonical hold after all three approved raw metadata.
    until=min(authority.lease_until,expiry)
    print(json.dumps(dict(gm_raw_quorum_before_hold=True,passed=len(checks),checks=checks,projected_authority_remaining=max(0,until-int(time.time())),source_access_authorized=False,hold_authorized=False)),flush=True)
    assert until>time.time()
    vals=(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,authority.scope_grant_id,authority.scope_generation,e[8],source,_digest(authority.role_job),_digest(authority),authority.reservation_id,1,period,authority.model,config,ref,until,until,until,10000)
    hold_sql="""INSERT INTO snapshot_v1.gm_hold_approval(tenant_id,subject,job_id,worker_actor,generation,scope_id,scope_generation,seal_sha,source_tuple_sha,job_sha,authority_sha,reservation_id,amount,period_start,model,config_sha,credential_ref,grant_expiry,reservation_expiry,lease_until,provider_owner_ceiling_microusd) VALUES("""+','.join(['%s']*len(vals))+')'
    try:
        with db('production_grant_issuer') as c:pg.bind(c,k.tenant);c.execute(hold_sql,vals)
    except psycopg.errors.InsufficientPrivilege as ex:check('canonical_real_hold_approval_stopped',ex.diag.message_primary,'managed OpenAI GM hold awaits actual raw commitment')
    else:raise AssertionError('canonical hold approval accepted')
    mixed=vals[:14]+('deepseek-flash',config,'deepseek-ref-'+'0'*32)+vals[17:]
    try:
        with db('production_grant_issuer') as c:pg.bind(c,k.tenant);c.execute(hold_sql,mixed)
    except psycopg.errors.InsufficientPrivilege as ex:check('mapped_OpenAI_manifest_cannot_bypass_with_DeepSeek_model',ex.diag.message_primary,'managed OpenAI GM hold awaits actual raw commitment')
    else:raise AssertionError('mixed provider hold approval accepted')
    # Deliberately plant historical fixture approval to independently verify
    # that actual production_role hold reservation/binding is rolled back.
    with admin() as c:
        c.execute('SET LOCAL session_replication_role=replica');c.execute(hold_sql,vals);c.commit()
    intent=GMHoldIntent(k,authority.scope_grant_id,authority.scope_generation,_digest(authority.role_job),e[8],source,_digest(authority))
    try:
        call('gm_hold_writer','SELECT * FROM snapshot_v1.reserve_gm_operating(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',intent._args())
    except psycopg.errors.InsufficientPrivilege as ex:check('actual_canonical_hold_binding_rolls_back',ex.diag.message_primary,'managed OpenAI GM hold awaits actual raw commitment')
    else:raise AssertionError('canonical reserve did not hit managed fence')
    with admin() as c:
        check('no_reservation_outbox_binding_or_dispatch',c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.outbox WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.gm_hold_binding WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(authority.reservation_id,authority.reservation_id,k.job_id,k.job_id)).fetchone(),(0,0,0,0))
        c.execute('DELETE FROM snapshot_v1.gm_hold_approval WHERE job_id=%s',(k.job_id,));c.commit()
    check('source_owner_raw_revoke',decide(ROLES[1],digest,'revoke'),[(True,)])
    check('raw_revoke_stops_precondition',read(),[])
    check('raw_cannot_reapprove',decide(ROLES[1],digest),[(False,)])
    with admin() as c:
        try:c.execute(down,prepare=False)
        except psycopg.errors.RaiseException as ex:c.rollback();check('populated_rollback_refused',ex.diag.message_primary,'nonempty independent OpenAI raw purpose history')
        else:raise AssertionError('nonempty raw history removed')
    print(json.dumps(dict(gm_openai_raw_purpose_pg16=True,checks=checks,passed=len(checks),prior_plan_controls=len(prior_checks),external_provider_calls=0,gm_dispatch_rows=0,execution_authorized=False,source_access_authorized=False,storage_read_authorized=False,hold_authorized=False)),flush=True)
