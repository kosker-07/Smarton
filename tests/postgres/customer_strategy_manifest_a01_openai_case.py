"""Disposable A01 derivation from independently approved exact plan; no provider dispatch."""
import json,copy,os,sys,time
from dataclasses import asdict
import psycopg
from hashlib import sha256
from psycopg.types.json import Jsonb
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.runtime.worker_authority import _reviewed
from internal.runtime.a01_atomic_hold import A01AtomicHold
import w07_service_harness as pg
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.skills.role_execution import _json
import customer_run_case as customer
import role_provider_055 as rp

def run(factory,db,admin,tenant,subject,key,job,plan,a,vals,vref,period):
    tests=[]
    def check(name,actual,wanted):
        assert actual==wanted,(name,actual,wanted)
        tests.append(name)
    def h(s):return sha256(s.encode()).hexdigest()
    def call(role,stmt,args):
        with factory(role)() as c:
            v=c.execute(stmt,args).fetchone()[0];c.commit();return v
    assert rp.PROVIDER=='openai'
    migration=Path(__file__).resolve().parents[2]/'internal/db'
    with admin() as c:
        customer._logins(c,('customer_strategy_manifest_gate','customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner','customer_strategy_openai_metadata_reader'))
        for name in ('ga4_answer_stream_v1.proposal.sql','ga4_setup_proof_v1.proposal.sql','customer_strategy_manifest_v1.proposal.sql','customer_strategy_manifest_openai_metadata_v1.proposal.sql','customer_strategy_manifest_a13_openai_derivation.proposal.sql','customer_strategy_manifest_a13_openai_runtime.proposal.sql','customer_strategy_manifest_a01_openai_derivation.proposal.sql'):
            c.execute((migration/name).read_text(),prepare=False);c.commit()
    down=(migration/'customer_strategy_manifest_a01_openai_derivation_down.proposal.sql').read_text()
    with admin() as c:
        c.execute(down,prepare=False);c.commit()
        check('empty_derivation_rollback_removes_objects',c.execute("SELECT to_regprocedure('snapshot_v1.prepare_manifest_a01(text,text,text,text,jsonb,jsonb)') IS NULL,NOT EXISTS(SELECT FROM pg_trigger WHERE tgname IN ('manifest_a01_dispatch_stopped','manifest_a01_hold_binding_fence'))").fetchone(),(True,True))
        c.execute((migration/'customer_strategy_manifest_a01_openai_derivation.proposal.sql').read_text(),prepare=False);c.commit()
    runtime_guard=os.getenv('MANIFEST_A01_RUNTIME_ONLY')=='yes'
    runtime_down=(migration/'customer_strategy_manifest_a01_runtime_down.proposal.sql').read_text() if runtime_guard else None
    if runtime_guard:
        up=(migration/'customer_strategy_manifest_a01_openai_runtime.proposal.sql').read_text()
        with admin() as c:
            c.execute(up,prepare=False);c.commit()
            check('runtime_pins_and_seams',c.execute('SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams()').fetchone(),(True,True))
            c.execute(runtime_down,prepare=False);c.commit()
            check('runtime_empty_rollback',c.execute("SELECT to_regprocedure('snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)') IS NULL,NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgname IN ('manifest_a01_claim_fence','manifest_a01_attempt_fence'))").fetchone(),(True,True))
            c.execute(up,prepare=False);c.commit()
            check('private_runtime_no_raw_prepared',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_a01_runtime_current(text,text,text,text,bigint,text)','EXECUTE'),NOT has_table_privilege('role_attempt_runtime','snapshot_v1.customer_strategy_manifest_a01_prepared','SELECT')").fetchone(),(True,True))
    if os.getenv('MANAGED_OPENAI_COINSTALL_3')=='yes':
        with admin() as c:
            customer._logins(c,('customer_strategy_manifest_a02_gate',))
            for name in ('customer_strategy_manifest_a02_openai_derivation.proposal.sql','customer_strategy_manifest_a02_openai_runtime.proposal.sql'):
                c.execute((migration/name).read_text(),prepare=False);c.commit()
            check('coinstalled_all_three_OpenAI_runtime_pins_seams',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams()").fetchone(),(True,True,True,True,True,True))
    contract,content=_reviewed()
    _,request=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:None,evidence=plan.planned,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True,provider=rp.PROVIDER)._prepare(key,a)
    reviewed_cfg=OpenAIReviewedConfiguration(tenant,'openai',a.model,rp.TOKENIZER,rp.PRICE,a.max_input_tokens+a.max_output_tokens,a.max_output_tokens,1000000,1000000,int(time.time())+3600)
    cfg_body=_json({'domain':'smarton-managed-openai-config-v1-review','configuration':asdict(reviewed_cfg)}).decode('ascii')
    config=reviewed_cfg.commitment()
    execution={'grant':vals,'provider':{'request_sha256':request.request_sha256,'payload_sha256':sha256(rp._payload(request)).hexdigest(),'evidence_sha256':[x.sha256 for x in request.evidence]}}
    with admin() as c:
        gen=c.execute('SELECT generation FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s',(tenant,)).fetchone()[0]
        source=c.execute("""SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at) ORDER BY a.receipt_id)::text,'UTF8')),'hex')
         FROM snapshot_v1.a01_public_approval a JOIN snapshot_v1.a01_public_snapshot v USING(tenant_id,subject,receipt_id)
         WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(%s,%s,%s,1)""",(tenant,subject,key.job_id)).fetchone()[0]
        commit=c.execute("SELECT encode(sha256(convert_to(%s::jsonb::text,'UTF8')),'hex')",(Jsonb(execution),)).fetchone()[0]
    root=customer._run['key']
    env={stage:dict(provider='openai',model=rp.MODEL,config_sha=config,credential_ref=vref,credential_generation=gen,source_version_sha=(source if stage=='A01' else h('future-'+stage)),purpose='strategy-draft:'+stage,cap_micro=10000) for stage in ('A01','A02','A13','A14','GM')}
    env['A01']['execution_plan_sha']=commit
    def phase(which,w=None,p=None):
        return call('customer_strategy_manifest_gate','SELECT snapshot_v1.'+which+'_manifest_a01(%s,%s,%s,%s,%s,%s)',(tenant,subject,root,key.job_id,Jsonb(w or env['A01']),Jsonb(p or execution)))
    def counts():
        with admin() as c:return c.execute("SELECT (SELECT count(*) FROM snapshot_v1.a01_hold_approval),(SELECT count(*) FROM snapshot_v1.a01_hold_binding),(SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.deepseek_approval),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone()
    check('default_off_prepare',phase('prepare'),False)
    prospective=os.getenv('SMARTON_SPECIALIST_PROSPECTIVE_SOURCE_WINDOW_ONLY')=='yes'
    if prospective:
        assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes' and os.getenv('SMARTON_GM_ACTUAL_UPSTREAM_CUSTODY_DISPOSABLE_ONLY')=='yes' and os.getenv('MANIFEST_A01_RUNTIME_ONLY')=='yes'
        assert os.getenv('SMARTON_SPECIALIST_ACTUAL_PARENT_CUSTODY')=='yes' and os.getenv('SMARTON_SPECIALIST_GM_DEPENDENT_ROLES_ONLY')=='yes'
        assert os.getenv('SMARTON_SPECIALIST_EXPIRED_BUNDLE_NEGATIVE_ONLY')!='yes'
        assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.DB)==('127.0.0.1',55432,'smarton_ci','smarton_w07_service')
        with admin() as c:
            check('prospective_original_manifest_absent',c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,root)).fetchone(),(0,))
    # Genuine original owner approval, not renewal. Default historical 5 minutes.
    check('independent_owner_exact_manifest',call('customer_strategy_limit_admin',"SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+%s::interval,50000,%s)",(subject,root,'15 minutes' if prospective else '5 minutes',Jsonb(env))),True)
    if prospective:
        with admin() as c:
            check('prospective_original_owner_window_exact',c.execute("SELECT extract(epoch FROM expires_at-approved_at) BETWEEN 898 AND 900 FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,root)).fetchone(),(True,))
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(tenant,subject));c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_gate_binding VALUES('customer_strategy_manifest_gate',%s,%s,%s)",(tenant,subject,root));c.commit()
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(tenant,subject,root))
        c.execute("INSERT INTO snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,'fixture-a15')",(tenant,config,cfg_body))
        c.execute("INSERT INTO snapshot_v1.managed_openai_a01_review_binding VALUES(%s,%s,%s,%s,'A01','fixture-a15',%s,%s,%s,%s,%s)",(tenant,subject,root,key.job_id,config,source,a.max_input_tokens,a.max_output_tokens,a.reserved_microusd))
    with admin() as c:check('coinstalled_A13_and_A01_pins_seams',c.execute("SELECT snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams(),snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams()").fetchone(),(True,True,True,True))
    check('derive_before_hold_denied',phase('derive'),False)
    forged=copy.deepcopy(execution);forged['grant']['reserved_microusd']=20000
    check('forged_plan_or_cap_denied',phase('prepare',p=forged),False)
    check('forged_source_digest_denied',phase('prepare',w={**env['A01'],'source_version_sha':h('other')}),False)
    check('forged_credential_denied',phase('prepare',w={**env['A01'],'credential_generation':gen+1}),False)
    def revoke_config():
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true)",(tenant,))
            c.execute('INSERT INTO snapshot_v1.managed_openai_review_config_revoked(tenant_id,configuration_sha) VALUES(%s,%s)',(tenant,config))
    revoke_config()
    check('actual_config_revoked_denied',phase('prepare'),False)
    with admin() as c:
        c.execute('DELETE FROM snapshot_v1.managed_openai_review_config_revoked WHERE tenant_id=%s AND configuration_sha=%s',(tenant,config));c.commit()
        receipt=c.execute('SELECT receipt_id FROM snapshot_v1.a01_public_approval WHERE tenant_id=%s AND subject=%s ORDER BY receipt_id LIMIT 1',(tenant,subject)).fetchone()[0]
        c.execute('INSERT INTO snapshot_v1.a01_public_revocation(tenant_id,subject,receipt_id) VALUES(%s,%s,%s)',(tenant,subject,receipt));c.commit()
    check('actual_source_revoked_denied',phase('prepare'),False)
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute('DELETE FROM snapshot_v1.a01_public_revocation WHERE tenant_id=%s AND subject=%s AND receipt_id=%s',(tenant,subject,receipt));c.commit()
        c.execute('UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s',(tenant,));c.commit()
    check('actual_vault_rotated_denied',phase('prepare'),False)
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute('CREATE TEMP TABLE kept_vault AS SELECT * FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s',(tenant,))
        c.execute("UPDATE snapshot_v1.customer_api_vault SET active=false,key_ref=NULL,encryption_key_version=NULL,nonce=NULL,ciphertext=NULL,monthly_cap_minor=NULL WHERE tenant_id=%s",(tenant,));c.commit()
        check('actual_vault_revoked_denied',phase('prepare'),False)
        c.execute("UPDATE snapshot_v1.customer_api_vault v SET generation=%s,active=k.active,key_ref=k.key_ref,encryption_key_version=k.encryption_key_version,nonce=k.nonce,ciphertext=k.ciphertext,monthly_cap_minor=k.monthly_cap_minor FROM kept_vault k WHERE v.tenant_id=k.tenant_id",(gen,));c.commit()
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        c.execute("INSERT INTO snapshot_v1.customer_strategy_run_policy SELECT tenant_id,version+1,max_minutes,set_by,set_at,valid_until FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s",(tenant,));c.commit()
    check('actual_window_changed_denied',phase('prepare'),False)
    with admin() as c:c.execute('DELETE FROM snapshot_v1.customer_strategy_run_policy WHERE tenant_id=%s AND version=2',(tenant,));c.commit()
    check('all_negative_no_authority',counts(),(0,0,0,0,0,0))
    with admin() as c:check('no_preparation_receipt_before_stage',c.execute('SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a01_prepared').fetchone()[0],0)
    check('canonical_hold_approval_derived',phase('prepare'),True)
    with admin() as c:check('atomic_preparation_exact_plan_receipt',c.execute('SELECT execution_plan_sha,execution_plan FROM snapshot_v1.customer_strategy_manifest_a01_prepared WHERE tenant_id=%s AND subject=%s AND request_key=%s',(tenant,subject,root)).fetchone(),(commit,execution))
    check('prepare_replay_denied',phase('prepare'),False)
    check('still_no_provider_before_reservation',counts(),(1,0,0,0,0,0))
    check('derive_rejects_unbound_hold',phase('derive'),False)
    def revoke():return call('customer_strategy_limit_admin','SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(subject,root))
    def fixture_restore_revoke():
        with admin() as c:c.execute('DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)',(tenant,subject,root));c.commit()
    check('owner_revokes_after_prepare',revoke(),True)
    from internal.budget.postgres import StorageError
    try:A01AtomicHold(factory('a01_hold_writer'),expected_database=pg.DB).reserve(plan,enabled=True)
    except StorageError:check('revoked_hold_transaction_refused',True,True)
    else:raise AssertionError('hold after revocation accepted')
    with admin() as c:
        check('revoked_hold_rolls_back_reservation_outbox_and_binding',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE tenant_id=%s AND request_key=%s),(SELECT count(*) FROM snapshot_v1.outbox WHERE tenant_id=%s AND request_key=%s),(SELECT count(*) FROM snapshot_v1.a01_hold_binding)",(tenant,a.reservation_id,tenant,a.reservation_id)).fetchone(),(0,0,0))
    fixture_restore_revoke()
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute("CREATE TEMP TABLE kept_prepare AS SELECT * FROM snapshot_v1.customer_strategy_manifest_a01_prepared")
        c.execute("DELETE FROM snapshot_v1.customer_strategy_manifest_a01_prepared");c.commit()
        try:A01AtomicHold(factory('a01_hold_writer'),expected_database=pg.DB).reserve(plan,enabled=True)
        except StorageError:check('metadata_receipt_without_preparation_cannot_hold',True,True)
        else:raise AssertionError('hold without preparation provenance accepted')
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_a01_prepared SELECT * FROM kept_prepare");c.commit()
    other_job=customer._run['jobs']['A13']
    def set_other_state(state):
        with admin() as c:
            c.execute('SET session_replication_role=replica');c.execute("UPDATE snapshot_v1.queue_job SET state=%s,retry_at=CASE WHEN %s='RETRY_WAIT' THEN clock_timestamp()+interval '5 seconds' ELSE NULL END WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(state,state,tenant,subject,other_job));c.commit()
    for state in ('FAILED','UNKNOWN_EXTERNAL'):
        set_other_state(state)
        try:A01AtomicHold(factory('a01_hold_writer'),expected_database=pg.DB).reserve(plan,enabled=True)
        except StorageError:check('other_stage_'+state+'_hold_denied',True,True)
        else:raise AssertionError('hold after stage failure accepted')
        check('other_stage_'+state+'_derive_denied',phase('derive'),False)
        set_other_state('PLANNED')
    check('canonical_atomic_hold_reserved',A01AtomicHold(factory('a01_hold_writer'),expected_database=pg.DB).reserve(plan,enabled=True).reason,'reserved')
    check('canonical_bound_hold_present',counts(),(1,1,0,0,0,0))
    for state in ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT'):
        set_other_state(state)
        check('other_stage_'+state+'_after_hold_derivation_denied',phase('derive'),False)
        set_other_state('PLANNED')
    check('owner_revokes_after_bound_hold',revoke(),True)
    check('revoked_after_binding_derivation_denied',phase('derive'),False)
    check('no_grants_after_bound_hold_revoked',counts(),(1,1,0,0,0,0))
    fixture_restore_revoke()
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        for state in ('SETTLED','UNKNOWN_EXTERNAL'):
            c.execute("UPDATE snapshot_v1.outbox SET state=%s WHERE (tenant_id,request_key)=(%s,%s)",(state,tenant,a.reservation_id));c.commit()
            check('outbox_'+state+'_derivation_denied',phase('derive'),False)
        c.execute("UPDATE snapshot_v1.outbox SET state='HELD' WHERE (tenant_id,request_key)=(%s,%s)",(tenant,a.reservation_id));c.commit()
        c.execute("CREATE TEMP TABLE kept_manifest_reservation AS SELECT * FROM snapshot_v1.reservation WHERE (tenant_id,request_key)=(%s,%s)",(tenant,a.reservation_id))
        c.execute("DELETE FROM snapshot_v1.reservation WHERE (tenant_id,request_key)=(%s,%s)",(tenant,a.reservation_id));c.commit()
        check('missing_reservation_derivation_denied',phase('derive'),False)
        c.execute("INSERT INTO snapshot_v1.reservation SELECT * FROM kept_manifest_reservation");c.commit()
        c.execute("UPDATE snapshot_v1.reservation SET amount=amount+1 WHERE (tenant_id,request_key)=(%s,%s)",(tenant,a.reservation_id));c.commit()
        check('reservation_amount_mismatch_denied',phase('derive'),False)
        c.execute("UPDATE snapshot_v1.reservation SET amount=amount-1,period_start=period_start-interval '1 month' WHERE (tenant_id,request_key)=(%s,%s)",(tenant,a.reservation_id));c.commit()
        check('reservation_month_mismatch_denied',phase('derive'),False)
        c.execute("UPDATE snapshot_v1.reservation SET period_start=%s WHERE (tenant_id,request_key)=(%s,%s)",(period,tenant,a.reservation_id));c.commit()
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute("CREATE TEMP TABLE kept_prepare2 AS SELECT * FROM snapshot_v1.customer_strategy_manifest_a01_prepared")
        c.execute("DELETE FROM snapshot_v1.customer_strategy_manifest_a01_prepared");c.commit()
        check('bound_hold_without_preparation_cannot_derive',phase('derive'),False)
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_a01_prepared SELECT * FROM kept_prepare2");c.commit()
    check('derive_exact_attempt_and_provider_rows',phase('derive'),True)
    check('derive_replay_denied',phase('derive'),False)
    check('one_each_no_dispatch',counts(),(1,1,1,1,0,0))
    with admin() as c:
        row=c.execute("SELECT g.role_job_sha256,g.authority_sha256,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref,p.provider,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million FROM snapshot_v1.role_attempt_grant g JOIN snapshot_v1.production_provider_approval p USING(tenant_id,subject,job_id,lease_generation) WHERE g.job_id=%s",(key.job_id,)).fetchone()
        check('every_derived_digest_and_provider_field_exact',row,(vals['role_job_sha256'],vals['authority_sha256'],request.request_sha256,execution['provider']['payload_sha256'],config,vref,'openai',1000000,1000000))
        check('send_fence_installed',c.execute("SELECT tgenabled FROM pg_trigger WHERE tgname='manifest_a01_dispatch_stopped' AND tgrelid='snapshot_v1.production_dispatch'::regclass").fetchone()[0],'O')
    with admin() as c:
        before=counts()
        evidence_before=c.execute("SELECT (SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.customer_strategy_manifest x),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.customer_strategy_manifest_used x),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.customer_strategy_manifest_a01_prepared x),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.a01_hold_binding x),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.reservation x),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.outbox x)").fetchone()
        try:c.execute(down,prepare=False)
        except __import__('psycopg').errors.RaiseException as exc:check('populated_derivation_rollback_refused',exc.diag.message_primary,'manifest A01 authority evidence exists');c.rollback()
        else:raise AssertionError('populated derivation rollback accepted')
        check('populated_derivation_preserved_authority',counts(),before)
        check('populated_derivation_preserved_exact_receipt_and_hold',c.execute("SELECT (SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.customer_strategy_manifest x),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.customer_strategy_manifest_used x),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.customer_strategy_manifest_a01_prepared x),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.a01_hold_binding x),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.reservation x),(SELECT jsonb_agg(to_jsonb(x)) FROM snapshot_v1.outbox x)").fetchone(),evidence_before)
    # Actual canonical claim and attempt creation, then exact genuine dispatch procedure; no transport is instantiated.
    from internal.runtime.a01_claim import A01Claim
    from internal.runtime.worker import WorkerScope
    from internal.skills.role_attempts import RoleAttemptRepository
    from internal.skills.role_execution import AttemptBinding,AuditEvent
    scope=WorkerScope(tenant,subject,key.worker_actor)
    holder=A01Claim(factory('role_attempt_runtime'),scope=scope,job_key=key.job_id,scope_grant_id=a.scope_grant_id,credential_ref=vref,configuration_sha256=config,expected_database=pg.DB)
    if runtime_guard:
        def change(sql,args=()):
            with admin() as c:
                c.execute('SET session_replication_role=replica')
                c.execute(sql,args);c.commit()
        def denied_claim():
            with factory('role_attempt_runtime')() as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(tenant,key.worker_actor))
                try:
                    result=c.execute("SELECT snapshot_v1.claim_preapproved_a01(%s,%s,%s,%s,%s,%s,%s)",(tenant,subject,key.job_id,key.worker_actor,a.scope_grant_id,vref,config)).fetchone()[0]
                    c.commit();return result is None
                except psycopg.errors.InsufficientPrivilege as exc:
                    c.rollback();return exc.diag.message_primary=='manifest A01 current claim authority changed'
        revoke_config()
        check('postderive_config_revocation_denies_claim',denied_claim(),True)
        with admin() as c:c.execute('DELETE FROM snapshot_v1.managed_openai_review_config_revoked WHERE tenant_id=%s AND configuration_sha=%s',(tenant,config));c.commit()
        check('postderive_owner_revocation',revoke(),True)
        check('postderive_revocation_denies_actual_claim',denied_claim(),True)
        fixture_restore_revoke()
        change('UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s',(tenant,))
        check('postderive_same_ref_key_rotation_denies_claim',denied_claim(),True)
        change('UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s',(gen,tenant))
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            c.execute("CREATE TEMP TABLE kept_a01_runtime_map AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(tenant,subject,key.job_id))
            c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key)=(%s,%s,%s)",(tenant,subject,key.job_id));c.commit()
            check('missing_mapping_postderive_denies_claim',denied_claim(),True)
            c.execute('INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM kept_a01_runtime_map');c.commit()
        change('UPDATE snapshot_v1.a01_public_approval SET consent_until=consent_until-1 WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)',(tenant,subject,receipt))
        check('changed_source_commitment_denies_claim',denied_claim(),True)
        change('UPDATE snapshot_v1.a01_public_approval SET consent_until=consent_until+1 WHERE (tenant_id,subject,receipt_id)=(%s,%s,%s)',(tenant,subject,receipt))
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            c.execute("CREATE TEMP TABLE kept_a01_gate_binding AS SELECT * FROM snapshot_v1.customer_strategy_manifest_gate_binding")
            c.execute("DELETE FROM snapshot_v1.customer_strategy_manifest_gate_binding");c.commit()
            check('removed_offline_gate_binding_denies_claim',denied_claim(),True)
            c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_gate_binding SELECT * FROM kept_a01_gate_binding");c.commit()
        set_other_state('UNKNOWN_EXTERNAL')
        check('postderive_unknown_sibling_denies_claim',denied_claim(),True)
        set_other_state('PLANNED')
        with admin() as c:
            check('all_runtime_denials_leave_planned',c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,key.job_id)).fetchone(),('PLANNED',0))
            check('all_runtime_denials_preserve_evidence',counts(),(1,1,1,1,0,0))
            try:c.execute(runtime_down,prepare=False)
            except psycopg.errors.RaiseException as exc:check('runtime_populated_rollback_refused',exc.diag.message_primary,'manifest A01 runtime authority evidence exists');c.rollback()
            else:raise AssertionError('runtime populated rollback accepted')
            check('runtime_rollback_keeps_authority',counts(),(1,1,1,1,0,0))
    try:claimed=holder.claim()
    except Exception:
        if runtime_guard:
            with factory('role_attempt_runtime')() as c:
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(tenant,key.worker_actor))
                try:print('A01_RUNTIME_CLAIM_DIAGNOSTIC',c.execute("SELECT snapshot_v1.claim_preapproved_a01(%s,%s,%s,%s,%s,%s,%s)",(tenant,subject,key.job_id,key.worker_actor,a.scope_grant_id,vref,config)).fetchone(),flush=True);c.rollback()
                except psycopg.Error as exc:print('A01_RUNTIME_CLAIM_DIAGNOSTIC',exc.sqlstate,exc.diag.message_primary,exc.diag.context,flush=True);c.rollback()
        raise
    check('actual_canonical_claim_from_derived_rows',claimed is not None,True)
    repository=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True,provider_mode='openai')
    check('actual_derived_attempt_authority_current',repository.current(key)==a,True)
    # The real contract loader records its manifest and skill-pin audit before PRECLAIM.
    _,runtime_request=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=repository.current,evidence=plan.current,claim=repository.claim,finish=repository.finish,transport=lambda _:None,audit=repository.audit,enable_role_artifact_v2=True,provider='openai')._prepare(key,a)
    check('runtime_loader_pins_and_request_unchanged',runtime_request.request_sha256,request.request_sha256)
    check('actual_preclaim_audit',repository.audit(AuditEvent('PRECLAIM','AUTHORIZED',request.request_sha256)),True)
    check('actual_durable_attempt_created',repository.claim(AttemptBinding(a,request.request_sha256)) is not None,True)
    def deny_key_material(label):
        with factory('role_attempt_runtime')() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(tenant,key.worker_actor))
            check(label,c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,1,%s,%s)",(tenant,subject,key.job_id,key.worker_actor,vref,config)).fetchone()[0],0)
    deny_key_material('actual_claimed_worker_no_ciphertext')
    if runtime_guard:
        check('owner_revoked_before_presend',revoke(),True)
        check('revoked_manifest_denies_presend',repository.audit(AuditEvent('PRESEND','AUTHORIZED',request.request_sha256)),False)
        fixture_restore_revoke()
        change('UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s',(tenant,))
        check('same_ref_rotation_denies_presend',repository.audit(AuditEvent('PRESEND','AUTHORIZED',request.request_sha256)),False)
        change('UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s',(gen,tenant))
        with admin() as c:check('denied_presend_stays_claimed',c.execute("SELECT state FROM snapshot_v1.role_attempt WHERE job_id=%s",(key.job_id,)).fetchone()[0],'CLAIMED')
    check('actual_presend_audit',repository.audit(AuditEvent('PRESEND','AUTHORIZED',request.request_sha256)),True)
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(tenant,key.worker_actor))
        try:c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,%s,%s,%s,%s)",(tenant,subject,key.job_id,key.worker_actor,1,request.request_sha256,execution['provider']['payload_sha256'],a.model)).fetchall()
        except psycopg.errors.InsufficientPrivilege as exc:
            check('actual_dispatch_fence_rejected',exc.diag.message_primary,'manifest A01 send remains disabled');c.rollback()
        else:raise AssertionError('manifest dispatch unexpectedly authorized')
    deny_key_material('after_dispatch_denial_no_ciphertext')
    if os.getenv('MANAGED_OPENAI_COINSTALL_3')=='yes':
        with admin() as c:check('coinstalled_all_three_pins_after_A01_claim',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams()").fetchone(),(True,True,True,True,True,True))
    with admin() as c:check('coinstalled_A13_pins_and_seams_after_A01_claim',c.execute("SELECT snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams()").fetchone(),(True,True))
    with admin() as c:check('no_actual_dispatch_or_presend_rows',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.deepseek_dispatch_binding),(SELECT count(*) FROM snapshot_v1.deepseek_presend)").fetchone(),(0,0,0))
    print(json.dumps({'manifest_a01_pg16':True,'passed':len(tests),'checks':tests,'canonical_hold_rows':1,'canonical_attempt_grant_rows':1,'canonical_provider_approval_rows':1,'external_provider_calls':0,'dispatch_rows':0,'execution_authorized':False,'runtime_guard':runtime_guard}),flush=True)

if __name__=='__main__':
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('MANIFEST_A01_ONLY')!='yes' or os.getenv('MANIFEST_A01_RUNTIME_ONLY')!='yes' or os.getenv('GM_CASE')!='first' or os.getenv('SMARTON_OPENAI_A01_DISPOSABLE_ONLY')!='yes':raise SystemExit('disposable exact OpenAI fixture only')
    import customer_strategy_manifest_a01_case as hook
    hook.run=run
    import full_chain_055_harness as harness
    harness.main()
    raise AssertionError('must exit before worker')
