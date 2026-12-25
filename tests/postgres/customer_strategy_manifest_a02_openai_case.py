"""A02 exact later owner plan; existing independent A01/A15 and typed sources. Disposable only."""
import copy,json,os,sys,time
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from psycopg.types.json import Jsonb
import psycopg
from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST,AttemptBinding,AuditEvent
from internal.runtime.worker_authority import _reviewed
from internal.runtime.a02_atomic_hold import A02AtomicHold
from internal.runtime.a02_claim import A02Claim
from internal.runtime.worker import WorkerScope
from internal.skills.role_attempts import RoleAttemptRepository
from internal.budget.postgres import StorageError
import w07_service_harness as pg
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.skills.role_execution import _json
import customer_run_case as customer
import role_provider_055 as rp

def run(factory,db,admin,t,s,key,job,plan,a,vals,config,vref,period):
    tests=[]
    def check(name,actual,wanted):
        assert actual==wanted,(name,actual,wanted)
        tests.append(name)
    def h(v):return sha256(v.encode() if isinstance(v,str) else v).hexdigest()
    def call(role,stmt,args):
        with factory(role)() as c:
            r=c.execute(stmt,args).fetchone()[0];c.commit();return r
    assert not rp.FRESH and rp.EARLY and customer.ON and pg.HOST=='127.0.0.1' and pg.ADMIN_USER=='smarton_ci'
    mig=Path(__file__).resolve().parents[2]/'internal/db'
    up=(mig/'customer_strategy_manifest_a02_openai_derivation.proposal.sql').read_text();down=(mig/'customer_strategy_manifest_a02_openai_derivation_down.proposal.sql').read_text()
    # Exact canonical helper DDL is changed only in this disposable database, then restored byte-for-byte.
    with admin() as c:
        canonical=c.execute("SELECT pg_get_functiondef('snapshot_v1.a02_sources_current(text,text,text,text,bigint,text,bigint,text)'::regprocedure)").fetchone()[0]
        print('STAT A02 canonical pin metadata',c.execute("""SELECT p.proname,encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.prosecdef,p.provolatile,pg_get_userbyid(p.proowner),p.proconfig
            FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND p.proname IN ('a02_sources_current','reserve_a02_operating','a01_accepted_public_source','a01_derived_bind','role_job_provider') ORDER BY p.proname""").fetchall(),flush=True)
    at=canonical.rfind('$function$');assert at>0
    drift=canonical[:at]+"\n-- disposable canonical pin drift\n"+canonical[at:]
    def canonical_body(new):
        with admin() as c:c.execute(new,prepare=False);c.commit()
    with admin() as c:
        customer._logins(c,('customer_strategy_manifest_gate','customer_strategy_manifest_a02_gate','customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner','customer_strategy_openai_metadata_reader'))
        for name in ('ga4_answer_stream_v1.proposal.sql','ga4_setup_proof_v1.proposal.sql','customer_strategy_manifest_v1.proposal.sql','customer_strategy_manifest_openai_metadata_v1.proposal.sql','customer_strategy_manifest_a13_openai_derivation.proposal.sql','customer_strategy_manifest_a13_openai_runtime.proposal.sql','customer_strategy_manifest_a01_openai_derivation.proposal.sql','customer_strategy_manifest_a01_openai_runtime.proposal.sql'):
            c.execute((mig/name).read_text(),prepare=False);c.commit()
        c.execute(up,prepare=False);c.commit()
        c.execute(down,prepare=False);c.commit()
        check('empty_rollback',c.execute("SELECT to_regprocedure('snapshot_v1.prepare_manifest_a02(text,text,text,text,jsonb,jsonb)') IS NULL").fetchone()[0],True)
        c.commit()
        canonical_body(drift)
        try:c.execute(up,prepare=False)
        except psycopg.errors.RaiseException as exc:check('canonical_drift_refuses_install',exc.diag.message_primary,'manifest A02 canonical source pin mismatch');c.rollback()
        else:raise AssertionError('drift installation succeeded')
        canonical_body(canonical)
        c.execute(up,prepare=False);c.commit()
    check('actual_canonical_exact_body_pins',call('snapshot_owner','SELECT snapshot_v1.manifest_a02_canonical_pins()',()),True)
    runtime_enabled=__import__('os').getenv('MANIFEST_A02_RUNTIME_ONLY')=='yes'
    if runtime_enabled:
        runtime_up=(mig/'customer_strategy_manifest_a02_openai_runtime.proposal.sql').read_text()
        runtime_down=(mig/'customer_strategy_manifest_a02_runtime_down.proposal.sql').read_text()
        with admin() as c:
            c.execute(runtime_up,prepare=False);c.commit()
            c.execute(runtime_down,prepare=False);c.commit()
            check('runtime_empty_rollback',c.execute("SELECT to_regprocedure('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)') IS NULL").fetchone()[0],True);c.commit()
            c.execute(runtime_up,prepare=False);c.commit()
            check('runtime_exact_pins_seams',c.execute("SELECT snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams()").fetchone(),(True,True))
            check('runtime_no_direct_acl',c.execute("""SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','EXECUTE'),
                NOT has_function_privilege('customer_strategy_manifest_a02_gate','snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)','EXECUTE'),
                NOT has_table_privilege('role_attempt_runtime','snapshot_v1.customer_strategy_manifest_a02_prepared','SELECT'),
                NOT has_table_privilege('role_attempt_runtime','snapshot_v1.a02_source_snapshot','SELECT')""").fetchone(),(True,True,True,True))

    contract,content=_reviewed()
    _,request=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:None,evidence=plan.planned,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True,provider=rp.PROVIDER)._prepare(key,a)
    reviewed_cfg=OpenAIReviewedConfiguration(t,'openai',a.model,rp.TOKENIZER,rp.PRICE,a.max_input_tokens+a.max_output_tokens,a.max_output_tokens,1000000,1000000,int(time.time())+3600)
    cfg_body=_json({'domain':'smarton-managed-openai-config-v1-review','configuration':asdict(reviewed_cfg)}).decode('ascii')
    config=reviewed_cfg.commitment()
    p={'grant':vals,'provider':{'request_sha256':request.request_sha256,'payload_sha256':h(rp._payload(request)),'evidence_sha256':[x.sha256 for x in request.evidence]}}
    root=customer._run['key'];j=key.job_id
    with admin() as c:
        generation=c.execute('SELECT generation FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s',(t,)).fetchone()[0]
        source=c.execute("""SELECT encode(sha256(convert_to(((SELECT jsonb_agg(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at) ORDER BY a.receipt_id)
          FROM snapshot_v1.a02_source_approval a JOIN snapshot_v1.a02_source_snapshot v USING(tenant_id,subject,receipt_id)
          WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(%s,%s,%s,1))||(SELECT jsonb_build_array(jsonb_build_array(to_jsonb(c),to_jsonb(d)-'content'))
          FROM snapshot_v1.a01_public_derived_consent c JOIN snapshot_v1.a01_public_derived d USING(tenant_id,subject,derived_id)
          WHERE (c.tenant_id,c.subject,c.target_job,c.target_generation)=(%s,%s,%s,1)))::text,'UTF8')),'hex')""",(t,s,j,t,s,j)).fetchone()[0]
        check('actual_accepted_predecessor',c.execute("SELECT state FROM snapshot_v1.queue_job WHERE request_key=%s",(customer._run['jobs']['A01'],)).fetchone()[0],'ACCEPTED')
        check('existing_fixture_predecessor_OpenAI_receipt',c.execute("SELECT provider,count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s GROUP BY provider",(customer._run['jobs']['A01'],)).fetchone(),('openai',1))
    env={stage:dict(provider='openai',model=rp.MODEL,config_sha=config,credential_ref=vref,credential_generation=generation,source_version_sha=source if stage=='A02' else h('fixture-'+stage),purpose='strategy-draft:'+stage,cap_micro=10000) for stage in ('A01','A02','A13','A14','GM')}
    gate='customer_strategy_manifest_a02_gate';owner='customer_strategy_limit_admin'
    def phase(which,other=None,w=None,execution=None):
        return call(gate,'SELECT snapshot_v1.'+which+'_manifest_a02(%s,%s,%s,%s,%s,%s)',(t,s,root,other or j,Jsonb(w or env['A02']),Jsonb(execution or p)))
    def counts():
        with admin() as c:return c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.a02_hold_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.a02_hold_binding WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s)""",(j,)*6).fetchone()
    check('default_off',phase('prepare'),False)
    check('owner_manifest',call(owner,"SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+interval '5 minutes',50000,%s)",(s,root,Jsonb(env))),True)
    polluted=copy.deepcopy(p);polluted['grant']['unapproved_extra']='rejected fixture field'
    check('owner_rejects_extra_unapproved_field',call(owner,'SELECT snapshot_v1.approve_manifest_a02_plan(%s,%s,%s,%s)',(s,root,j,Jsonb(polluted))),False)
    check('later_independent_owner_exact_plan',call(owner,'SELECT snapshot_v1.approve_manifest_a02_plan(%s,%s,%s,%s)',(s,root,j,Jsonb(p))),True)
    check('immutable_plan_no_replay',call(owner,'SELECT snapshot_v1.approve_manifest_a02_plan(%s,%s,%s,%s)',(s,root,j,Jsonb(p))),False)
    check('unbound_stage_no_prepare',phase('prepare'),False)
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_gate_binding VALUES('customer_strategy_manifest_gate',%s,%s,%s)",(t,s,root))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_a02_binding VALUES(%s,%s,%s,%s,%s)",(gate,t,s,root,j));c.commit()
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(t,s,root))
        c.execute("INSERT INTO snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,'fixture-a15')",(t,config,cfg_body))
        c.execute("INSERT INTO snapshot_v1.managed_openai_a02_review_binding VALUES(%s,%s,%s,%s,'A02','fixture-a15',%s,%s,%s,%s,%s)",(t,s,root,j,config,source,a.max_input_tokens,a.max_output_tokens,a.reserved_microusd))
    with admin() as c:check('coinstalled_all_three_OpenAI_runtime_pins_seams',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams()").fetchone(),(True,True,True,True,True,True))
    check('no_generic_receipt_no_prepare',phase('prepare'),False)
    check('generic_admission_exact_cap',call('customer_strategy_manifest_gate',"SELECT snapshot_v1.admit_customer_strategy_manifest_stage(%s,%s,%s,%s,'A02',%s,%s)",(t,s,root,j,Jsonb(env['A02']),10000)),True)
    check('separate_gate_exact_job',phase('prepare',other=customer._run['jobs']['A13']),False)
    args=(t,s,'unrelated-fixture-run',j,Jsonb(env['A02']),Jsonb(p))
    check('cross_run_denied_even_exact_witness',call(gate,'SELECT snapshot_v1.prepare_manifest_a02(%s,%s,%s,%s,%s,%s)',args),False)
    check('cross_tenant_denied_even_exact_witness',call(gate,'SELECT snapshot_v1.prepare_manifest_a02(%s,%s,%s,%s,%s,%s)',('Çam',s,root,j,Jsonb(env['A02']),Jsonb(p))),False)
    with admin() as c:
        check('no_cross_gate_function_acl',c.execute("SELECT NOT has_function_privilege('customer_strategy_manifest_gate','snapshot_v1.prepare_manifest_a02(text,text,text,text,jsonb,jsonb)','EXECUTE'),NOT has_function_privilege(%s,'snapshot_v1.admit_customer_strategy_manifest_stage(text,text,text,text,text,jsonb,bigint)','EXECUTE'),NOT has_table_privilege(%s,'snapshot_v1.role_attempt_grant','INSERT')",(gate,gate)).fetchone(),(True,True,True))
    bad=copy.deepcopy(p);bad['grant']['reserved_microusd']=20000
    check('forged_plan',phase('prepare',execution=bad),False)
    check('forged_source',phase('prepare',w={**env['A02'],'source_version_sha':h('forged')}),False)
    check('forged_key_generation',phase('prepare',w={**env['A02'],'credential_generation':generation+1}),False)
    def revoke_config():
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true)",(t,))
            c.execute('INSERT INTO snapshot_v1.managed_openai_review_config_revoked(tenant_id,configuration_sha) VALUES(%s,%s)',(t,config))
    revoke_config()
    check('configuration_revoked',phase('prepare'),False)
    with admin() as c:
        c.execute("DELETE FROM snapshot_v1.managed_openai_review_config_revoked WHERE tenant_id=%s AND configuration_sha=%s",(t,config));c.commit()
        receipt,kind=c.execute("SELECT receipt_id,kind FROM snapshot_v1.a02_source_approval WHERE (tenant_id,subject,job_id)=(%s,%s,%s) ORDER BY receipt_id LIMIT 1",(t,s,j)).fetchone()
        c.execute("INSERT INTO snapshot_v1.a02_source_revocation(tenant_id,subject,receipt_id,kind) VALUES(%s,%s,%s,%s)",(t,s,receipt,kind));c.commit()
    check('actual_source_revoked',phase('prepare'),False)
    with admin() as c:c.execute("DELETE FROM snapshot_v1.a02_source_revocation WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)",(t,s,receipt));c.commit()
    with admin() as c:
        c.execute("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1,key_ref=%s WHERE tenant_id=%s",('ref-'+'a'*32,t));c.commit()
    check('actual_key_rotated_before_prepare',phase('prepare'),False)
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute("UPDATE snapshot_v1.customer_api_vault SET generation=%s,key_ref=%s WHERE tenant_id=%s",(generation,vref,t));c.commit()
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_policy SELECT tenant_id,version+1,max_minutes,set_by,set_at,valid_until FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s",(t,));c.commit()
    check('actual_policy_version_stale',phase('prepare'),False)
    with admin() as c:c.execute("DELETE FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s AND version=2",(t,));c.commit()
    canonical_body(drift)
    check('canonical_drift_before_prepare_denied',phase('prepare'),False)
    canonical_body(canonical)
    check('all_negatives_no_a02_authority',counts(),(0,0,0,0,0,0))
    check('derive_before_hold',phase('derive'),False)
    check('exact_hold_approval_derived',phase('prepare'),True)
    check('prepare_replay',phase('prepare'),False)
    check('only_hold_approval',counts(),(1,0,0,0,0,0))
    def actual_hold():
        with db('a02_hold_writer') as c:
            result=c.execute('SELECT * FROM snapshot_v1.reserve_a02_operating(%s,%s,%s,%s,%s,%s,%s,%s)',plan._args()).fetchone();c.commit();return result
    canonical_body(drift)
    try:actual_hold()
    except psycopg.errors.InsufficientPrivilege as exc:check('post_prepare_canonical_drift_hold_denied',exc.diag.message_primary,'manifest A02 hold canonical source pin mismatch')
    else:raise AssertionError('canonical drift held funds')
    canonical_body(canonical)
    def hold_denied():
        try:return actual_hold()==('stopped',None)
        except psycopg.errors.InsufficientPrivilege:return True
    def money():
        with admin() as c:return c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.outbox WHERE request_key=%s)",(a.reservation_id,a.reservation_id)).fetchone()
    def fixture_sql(stmt,args):
        with admin() as c:c.execute('SET session_replication_role=replica');c.execute(stmt,args);c.commit()
    fixture_sql("INSERT INTO snapshot_v1.a02_source_revocation(tenant_id,subject,receipt_id,kind) VALUES(%s,%s,%s,%s)",(t,s,receipt,kind))
    check('post_prepare_typed_source_denies_actual_hold',hold_denied(),True)
    fixture_sql("DELETE FROM snapshot_v1.a02_source_revocation WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)",(t,s,receipt))
    with admin() as c:
        original=c.execute("SELECT receipt_id FROM snapshot_v1.a01_public_approval WHERE (tenant_id,subject)=(%s,%s) ORDER BY receipt_id LIMIT 1",(t,s)).fetchone()[0]
        reviewer=c.execute("SELECT reviewer FROM snapshot_v1.queue_job WHERE request_key=%s",(customer._run['jobs']['A01'],)).fetchone()[0]
    fixture_sql("INSERT INTO snapshot_v1.a01_public_revocation(tenant_id,subject,receipt_id) VALUES(%s,%s,%s)",(t,s,original))
    check('post_prepare_original_source_denies_actual_hold',hold_denied(),True)
    fixture_sql("DELETE FROM snapshot_v1.a01_public_revocation WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)",(t,s,original))
    for actor,label in ((reviewer,'A15'),(key.worker_actor,'A02_worker')):
        fixture_sql("UPDATE snapshot_v1.membership SET active=false WHERE (tenant_id,subject)=(%s,%s)",(t,actor))
        check('post_prepare_'+label+'_denies_actual_hold',hold_denied(),True)
        fixture_sql("UPDATE snapshot_v1.membership SET active=true WHERE (tenant_id,subject)=(%s,%s)",(t,actor))
    with admin() as c:
        c.execute("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1,key_ref=%s WHERE tenant_id=%s",('ref-'+'b'*32,t));c.commit()
    check('actual_new_reference_rotation_before_hold_denied',hold_denied(),True)
    fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=%s,key_ref=%s WHERE tenant_id=%s",(generation,vref,t))
    # Deliberate privileged corruption: canonical vault trigger disallows same-ref rotation.
    fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s",(t,))
    try:actual_hold()
    except psycopg.errors.InsufficientPrivilege as exc:check('same_reference_rotation_exact_hold_fence',exc.diag.message_primary,'manifest A02 hold credential generation changed')
    else:raise AssertionError('rotation accepted')
    fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s",(generation,t))
    other=customer._run['jobs']['A13']
    def other_state(state):
        fixture_sql("UPDATE snapshot_v1.queue_job SET state=%s,retry_at=CASE WHEN %s='RETRY_WAIT' THEN clock_timestamp()+interval '5 seconds' ELSE NULL END WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(state,state,t,s,other))
    for state in ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT'):
        other_state(state)
        check('post_prepare_sibling_'+state+'_hold_denied',hold_denied(),True)
        other_state('PLANNED')
    with admin() as c:
        queue_exp=c.execute("SELECT expires_at FROM snapshot_v1.queue_grant WHERE (tenant_id,subject)=(%s,%s)",(t,s)).fetchone()[0]
    fixture_sql("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()+interval '5 seconds' WHERE (tenant_id,subject)=(%s,%s)",(t,s))
    check('shortened_queue_grant_before_hold_denied',hold_denied(),True)
    fixture_sql("UPDATE snapshot_v1.queue_grant SET expires_at=%s WHERE (tenant_id,subject)=(%s,%s)",(queue_exp,t,s))
    revoke_config()
    check('revoked_config_before_hold_denied',hold_denied(),True)
    fixture_sql('DELETE FROM snapshot_v1.managed_openai_review_config_revoked WHERE tenant_id=%s AND configuration_sha=%s',(t,config))
    # A corrupted missing mapping must never make the existing immutable plan look unmanaged.
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute("CREATE TEMP TABLE kept_a02_mapping AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(t,s,j))
        c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(t,s,j));c.commit()
        check('missing_actual_stage_map_hold_denied',hold_denied(),True)
        check('missing_actual_stage_map_derivation_denied',phase('derive'),False)
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM kept_a02_mapping");c.commit()
    check('post_prepare_all_negatives_no_money',money(),(0,0))
    check('post_prepare_all_negatives_no_authority',counts(),(1,0,0,0,0,0))
    check('owner_revocation_after_prepare',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(s,root)),True)
    holder=A02AtomicHold(factory('a02_hold_writer'),expected_database=pg.DB)
    try:holder.reserve(plan,enabled=True)
    except StorageError:check('revoked_hold_rolled_back',True,True)
    else:raise AssertionError('revoked A02 hold')
    check('no_binding_or_grant_after_revoke',counts(),(1,0,0,0,0,0))
    with admin() as c:
        check('no_financial_side_effect',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.outbox WHERE request_key=%s)",(a.reservation_id,a.reservation_id)).fetchone(),(0,0))
        # Fixture-only restoration of test rights, not runtime recovery/backup.
        c.execute("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root));c.commit()
    result=holder.reserve(plan,enabled=True);check('canonical_hold',(result.reason,result.state),('reserved','HELD'))
    canonical_body(drift)
    check('post_bound_canonical_drift_derivation_denied',phase('derive'),False)
    canonical_body(canonical)
    for state in ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT'):
        other_state(state)
        check('post_bound_sibling_'+state+'_derivation_denied',phase('derive'),False)
        other_state('PLANNED')
    fixture_sql("INSERT INTO snapshot_v1.a02_source_revocation(tenant_id,subject,receipt_id,kind) VALUES(%s,%s,%s,%s)",(t,s,receipt,kind))
    check('post_bound_source_revoked_derivation_denied',phase('derive'),False)
    fixture_sql("DELETE FROM snapshot_v1.a02_source_revocation WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)",(t,s,receipt))
    check('owner_revocation_after_hold',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(s,root)),True)
    def financial_evidence():
        with admin() as c:return c.execute("SELECT (SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.reservation x WHERE request_key=%s),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.outbox x WHERE request_key=%s),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.budget x WHERE tenant_id=%s),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.a02_hold_binding x WHERE job_id=%s)",(a.reservation_id,a.reservation_id,t,j)).fetchone()
    before=financial_evidence()
    # Existing canonical holder may report a read-only HELD replay; it grants no new scope.
    replay=actual_hold()
    check('revoked_existing_hold_replay_non_authorizing',replay in (('replay','HELD'),('stopped',None)),True)
    check('revoked_replay_financial_evidence_unchanged',financial_evidence(),before)
    check('revoked_after_hold_derivation_denied',phase('derive'),False)
    fixture_sql("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root))
    fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s",(t,))
    check('rotated_after_hold_derivation_denied',phase('derive'),False)
    fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s",(generation,t))
    for state in ('SETTLED','UNKNOWN_EXTERNAL'):
        fixture_sql("UPDATE snapshot_v1.outbox SET state=%s WHERE (tenant_id,request_key)=(%s,%s)",(state,t,a.reservation_id))
        check('outbox_'+state+'_derivation_denied',phase('derive'),False)
    fixture_sql("UPDATE snapshot_v1.outbox SET state='HELD' WHERE (tenant_id,request_key)=(%s,%s)",(t,a.reservation_id))
    fixture_sql("UPDATE snapshot_v1.reservation SET amount=amount+1 WHERE (tenant_id,request_key)=(%s,%s)",(t,a.reservation_id))
    check('reservation_amount_mismatch',phase('derive'),False)
    fixture_sql("UPDATE snapshot_v1.reservation SET amount=amount-1,period_start=period_start-interval '1 month' WHERE (tenant_id,request_key)=(%s,%s)",(t,a.reservation_id))
    check('reservation_month_mismatch',phase('derive'),False)
    fixture_sql("UPDATE snapshot_v1.reservation SET period_start=%s WHERE (tenant_id,request_key)=(%s,%s)",(period,t,a.reservation_id))
    check('post_bound_negatives_no_grants',counts(),(1,1,0,0,0,0))
    check('actual_derived_grants',phase('derive'),True)
    check('derive_replay',phase('derive'),False)
    check('no_A02_dispatch',counts(),(1,1,1,1,0,0))
    with admin() as c:
        before=counts()
        try:c.execute(down,prepare=False)
        except psycopg.errors.RaiseException as exc:check('populated_rollback_refused',exc.diag.message_primary,'manifest A02 authority evidence exists');c.rollback()
        else:raise AssertionError('rollback accepted')
        check('populated_evidence_preserved',counts(),before)
    claim=A02Claim(factory('role_attempt_runtime'),scope=WorkerScope(t,s,key.worker_actor),job_key=j,scope_grant_id=a.scope_grant_id,credential_ref=vref,configuration_sha256=config,expected_database=pg.DB)
    if runtime_enabled:
        before_runtime_money=financial_evidence()
        with admin() as c:
            try:c.execute(runtime_down,prepare=False)
            except psycopg.errors.RaiseException as exc:check('runtime_populated_rollback_refused',exc.diag.message_primary,'manifest A02 runtime authority evidence exists');c.rollback()
            else:raise AssertionError('runtime rollback weakened populated plan')
        def actual_claim_denied():
            with factory('role_attempt_runtime')() as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
                try:
                    val=c.execute("SELECT snapshot_v1.claim_preapproved_a02(%s,%s,%s,%s,%s,%s,%s)",(t,s,j,key.worker_actor,a.scope_grant_id,vref,config)).fetchone()[0]
                    c.commit();return val is None
                except psycopg.errors.InsufficientPrivilege as exc:
                    c.rollback();return exc.diag.message_primary=='manifest A02 current claim authority changed'
        check('runtime_owner_revoke',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(s,root)),True)
        check('runtime_revoked_manifest_claim_denied',actual_claim_denied(),True)
        fixture_sql("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root))
        fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s",(t,))
        check('runtime_same_reference_rotation_claim_denied',actual_claim_denied(),True)
        fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s",(generation,t))
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            c.execute("CREATE TEMP TABLE kept_runtime_a02_map AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(t,s,j))
            c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(t,s,j));c.commit()
            check('runtime_missing_map_claim_denied',actual_claim_denied(),True)
            c.execute("INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM kept_runtime_a02_map");c.commit()
        other_state('FAILED')
        check('runtime_sibling_failed_claim_denied',actual_claim_denied(),True)
        other_state('PLANNED')
        fixture_sql("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()+interval '5 seconds' WHERE (tenant_id,subject)=(%s,%s)",(t,s))
        check('runtime_shortened_queue_claim_denied',actual_claim_denied(),True)
        fixture_sql("UPDATE snapshot_v1.queue_grant SET expires_at=%s WHERE (tenant_id,subject)=(%s,%s)",(queue_exp,t,s))
        fixture_sql("INSERT INTO snapshot_v1.a02_source_revocation(tenant_id,subject,receipt_id,kind) VALUES(%s,%s,%s,%s)",(t,s,receipt,kind))
        check('runtime_typed_source_claim_denied',actual_claim_denied(),True)
        fixture_sql("DELETE FROM snapshot_v1.a02_source_revocation WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)",(t,s,receipt))
        fixture_sql("UPDATE snapshot_v1.membership SET active=false WHERE (tenant_id,subject)=(%s,%s)",(t,reviewer))
        check('runtime_A15_claim_denied',actual_claim_denied(),True)
        fixture_sql("UPDATE snapshot_v1.membership SET active=true WHERE (tenant_id,subject)=(%s,%s)",(t,reviewer))
        fixture_sql("UPDATE snapshot_v1.a02_source_snapshot SET imported_at=imported_at-interval '1 second' WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)",(t,s,receipt))
        check('runtime_source_version_drift_claim_denied',actual_claim_denied(),True)
        fixture_sql("UPDATE snapshot_v1.a02_source_snapshot SET imported_at=imported_at+interval '1 second' WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)",(t,s,receipt))
        with admin() as c:
            check('runtime_negatives_unclaimed',c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,j)).fetchone(),('PLANNED',0))
        check('runtime_negatives_financial_unchanged',financial_evidence(),before_runtime_money)
    check('canonical_claim',claim.claim() is not None,True)
    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True,provider_mode='openai')
    check('canonical_current',repo.current(key)==a,True)
    _,req=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=repo.current,evidence=plan.current,claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit,enable_role_artifact_v2=True,provider='openai')._prepare(key,a)
    check('same_request',req.request_sha256,request.request_sha256)
    check('preclaim',repo.audit(AuditEvent('PRECLAIM','AUTHORIZED',req.request_sha256)),True)
    check('durable_attempt',repo.claim(AttemptBinding(a,req.request_sha256)) is not None,True)
    def deny_key_material(label):
        with factory('role_attempt_runtime')() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
            check(label,c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,1,%s,%s)",(t,s,j,key.worker_actor,vref,config)).fetchone()[0],0)
    deny_key_material('A02_claimed_worker_no_ciphertext')
    if runtime_enabled:
        check('runtime_owner_revoked_before_presend',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(s,root)),True)
        check('runtime_revoked_presend_denied',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
        fixture_sql("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root))
        fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s",(t,))
        check('runtime_rotation_presend_denied',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),False)
        fixture_sql("UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s",(generation,t))
        with admin() as c:
            check('runtime_denied_presend_stays_claimed',c.execute("SELECT state FROM snapshot_v1.role_attempt WHERE (tenant_id,subject,job_id,lease_generation)=(%s,%s,%s,1)",(t,s,j)).fetchone()[0],'CLAIMED')
    check('presend_audit',repo.audit(AuditEvent('PRESEND','AUTHORIZED',req.request_sha256)),True)
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
        try:c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",(t,s,j,key.worker_actor,1,req.request_sha256,p['provider']['payload_sha256'],a.model)).fetchall()
        except psycopg.errors.InsufficientPrivilege as exc:check('actual_dispatch_stop',exc.diag.message_primary,'manifest A02 send remains disabled');c.rollback()
        else:raise AssertionError('A02 send authorized')
    deny_key_material('A02_after_dispatch_denial_no_ciphertext')
    with admin() as c:check('coinstalled_all_three_pins_after_A02_claim',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams()").fetchone(),(True,True,True,True,True,True))
    with admin() as c:check('exact_A02_OpenAI_approval_rates',c.execute("SELECT provider,input_rate_microusd_per_million,output_rate_microusd_per_million,configuration_sha256 FROM snapshot_v1.production_provider_approval WHERE job_id=%s",(j,)).fetchone(),('openai',1000000,1000000,config))
    check('final_A02_no_dispatch',counts(),(1,1,1,1,0,0))
    print(json.dumps(dict(manifest_a02_pg16=True,passed=len(tests),checks=tests,canonical_hold_rows=1,canonical_attempt_grant_rows=1,canonical_provider_approval_rows=1,external_provider_calls=0,dispatch_rows=0,execution_authorized=False,independent_later_plan=True,runtime_current_guard=runtime_enabled)),flush=True)

if __name__=='__main__':
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('MANIFEST_A02_ONLY')!='yes' or os.getenv('MANIFEST_A02_RUNTIME_ONLY')!='yes' or os.getenv('GM_CASE')!='first' or os.getenv('SMARTON_OPENAI_A02_DISPOSABLE_ONLY')!='yes':raise SystemExit('disposable exact OpenAI fixture only')
    import customer_strategy_manifest_a02_case as hook
    hook.run=run
    import full_chain_055_harness as harness
    harness.main()
    raise AssertionError('must exit before any A02 worker')
