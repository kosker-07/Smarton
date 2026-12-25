"""Disposable A13 derivation; independent exact plan post-manifest, no provider sends."""
import json,copy,time,os,sys
from dataclasses import asdict,replace
from datetime import datetime,timezone,timedelta
from hashlib import sha256
from pathlib import Path
from psycopg.types.json import Jsonb
import psycopg
import customer_run_case as customer
import role_provider_055 as rp
import w07_service_harness as pg
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.skills.role_execution import Authority,ExecutionKey,RoleExecutionCoordinator,ApprovedEvidence,REVIEWED_MANIFEST,AttemptBinding,AuditEvent
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.role_attempts import RoleAttemptRepository,AttemptUnavailable,_digest
from internal.runtime.worker_authority import _reviewed,_json
from internal.runtime.a13_atomic_hold import A13AtomicHold,A13HoldRequest
from internal.runtime.a13_claim import A13Claim
from internal.runtime.worker import WorkerScope
from internal.budget.postgres import StorageError

def run(factory,db,admin,tenant,subject,vref,period):
    checks=[]
    def check(name,actual,wanted=True):
        if actual!=wanted:raise AssertionError((name,repr(actual)[:300],repr(wanted)[:200]))
        checks.append(name)
    def h(v):return sha256(v.encode() if type(v) is str else v).hexdigest()
    def call(role,stmt,args):
        with factory(role)() as c:
            value=c.execute(stmt,args).fetchone()[0];c.commit();return value
    migration=Path(__file__).resolve().parents[2]/'internal/db'
    root=customer._run['key'];jobid=customer._run['jobs']['A13'];worker='fixture-a13-manifest';scope='fixture-a13-manifest'
    with admin() as c:
        customer._logins(c,('customer_strategy_manifest_gate','customer_strategy_manifest_a13_gate','customer_strategy_manifest_a13_owner','customer_strategy_openai_metadata_reader'))
        for name in ('ga4_answer_stream_v1.proposal.sql','ga4_setup_proof_v1.proposal.sql','customer_strategy_manifest_v1.proposal.sql','customer_strategy_manifest_openai_metadata_v1.proposal.sql','customer_strategy_manifest_a13_openai_derivation.proposal.sql'):
            c.execute((migration/name).read_text(),prepare=False);c.commit()
        down=(migration/'customer_strategy_manifest_a13_openai_derivation_down.proposal.sql').read_text()
        c.execute(down,prepare=False);c.commit()
        check('empty_rollback_removes_objects',c.execute("SELECT to_regprocedure('snapshot_v1.prepare_manifest_a13(text,text,text,text,jsonb,jsonb)') IS NULL,NOT has_schema_privilege('customer_strategy_manifest_a13_gate','snapshot_v1','USAGE')").fetchone(),(True,True))
        c.execute((migration/'customer_strategy_manifest_a13_openai_derivation.proposal.sql').read_text(),prepare=False);c.commit()
        runtime_guard=os.getenv('MANIFEST_A13_RUNTIME_ONLY')=='yes'
        if runtime_guard:
            runtime_up=(migration/'customer_strategy_manifest_a13_openai_runtime.proposal.sql').read_text()
            runtime_down=(migration/'customer_strategy_manifest_a13_runtime_down.proposal.sql').read_text()
            c.execute(runtime_up,prepare=False);c.commit()
            c.execute(runtime_down,prepare=False);c.commit()
            check('runtime_empty_rollback',c.execute("SELECT to_regprocedure('snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)') IS NULL").fetchone()[0])
            c.execute(runtime_up,prepare=False);c.commit()
            check('runtime_exact_pins_and_seams',c.execute("SELECT snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams()").fetchone(),(True,True))
            check('runtime_private_no_direct_execute_or_raw',c.execute("SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_a13_runtime_current(text,text,text,text,bigint,text)','EXECUTE'),NOT has_any_column_privilege('role_attempt_runtime','snapshot_v1.customer_strategy_manifest_a13_prepared','SELECT'),NOT has_any_column_privilege('role_attempt_runtime','snapshot_v1.ga4_live_credential','SELECT')").fetchone(),(True,True,True))
    if os.getenv('MANAGED_OPENAI_COINSTALL_3')=='yes':
        with admin() as c:
            customer._logins(c,('customer_strategy_manifest_a02_gate',))
            for name in ('customer_strategy_manifest_a01_openai_derivation.proposal.sql','customer_strategy_manifest_a01_openai_runtime.proposal.sql','customer_strategy_manifest_a02_openai_derivation.proposal.sql','customer_strategy_manifest_a02_openai_runtime.proposal.sql'):
                c.execute((migration/name).read_text(),prepare=False);c.commit()
            check('coinstalled_all_three_OpenAI_runtime_pins_seams',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams()").fetchone(),(True,True,True,True,True,True))
    with db('snapshot_seed') as c:
        pg.bind(c,tenant);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_A13',true)",(tenant,worker))
    def bind(c):
        pg.bind(c,tenant);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(subject,))
    account='fixture-a13-manifest-account';binding=sha256(b'fixture current binding').digest();cred=sha256(b'fixture current credential reference').digest()
    with db('connector_seed') as c:
        bind(c);c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES(%s,%s,'ga4_firebase',%s,'property:read:sessions',1,floor(extract(epoch FROM clock_timestamp()))+3600)",(tenant,subject,account))
    with db('ga4_binding_approver') as c:
        bind(c);c.execute("INSERT INTO snapshot_v1.ga4_live_binding(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at) VALUES(%s,%s,%s,1,1,'222','333','Android','UTC',%s,clock_timestamp()+interval '1 hour')",(tenant,subject,account,binding))
        c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,%s,1,1,'222','333',1,%s,true,clock_timestamp()+interval '1 hour')",(tenant,subject,account,cred))
    stamp=int(time.time());day=(datetime.fromtimestamp(stamp,timezone.utc).date()-timedelta(days=1))
    report=dict(dateRanges=[dict(endDate=str(day),startDate=str(day))],dimensionFilter=dict(andGroup=dict(expressions=[dict(filter=dict(fieldName='streamId',stringFilter=dict(caseSensitive=True,matchType='EXACT',value='333'))),dict(filter=dict(fieldName='platform',stringFilter=dict(caseSensitive=True,matchType='EXACT',value='Android')))])),dimensions=[dict(name='streamId')],keepEmptyRows=False,limit='1',metrics=[dict(name='sessions')],offset='0')
    with db('ga4_observation_writer') as c:
        bind(c);receipt=c.execute("SELECT snapshot_v1.ga4_append_proven(%s,%s,%s,1,1,%s,'222','333','Android',%s,%s,%s,%s,7,%s,1,%s,%s,%s)",
        (tenant,subject,account,binding,sha256(_json(report)).digest(),sha256(b'fixture report answer').digest(),day,stamp,cred,sha256(b'GET https://analyticsadmin.googleapis.com/v1beta/properties/222/dataStreams/333').digest(),sha256(b'fixture admin answer').digest(),stamp)).fetchone()[0]
        check('canonical_admin_first_receipt',type(receipt) is bytes and len(receipt)==32)
    expected=dict(day=str(day),asOf=datetime.fromtimestamp(stamp,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),sessions=7,quality='observed_not_final',provider='GA4 Data API',receiptSha=receipt.hex())
    # Only the GA4 aggregate is independently source-verified by the proposal; the two fixture
    # inputs below are synthetic owner-committed bytes, not source-proven product artifacts.
    refs=[];contents={}
    for i,(kind,prov,bytes_value) in enumerate((('authorized_aggregate_marketing_results','AUTHORIZED_AGGREGATE',_json(expected)),('metric_definitions','VERIFIED_JOB_INPUT',b'fixture verified metric definitions'),('matching_currency_period','VERIFIED_JOB_INPUT',b'fixture verified currency and period')),1):
        ident='fixture-a13-manifest-input-'+str(i);contents[ident]=bytes_value;refs.append(ArtifactInput(ident,tenant,kind,h(bytes_value),prov,None,True))
    key=ExecutionKey(tenant,subject,jobid,worker,1);job=RoleJob(tenant,tuple(refs),(),worker)
    reviewed_cfg=OpenAIReviewedConfiguration(tenant,'openai',rp.MODEL,rp.TOKENIZER,rp.PRICE,2000,1000,1000000,1000000,int(time.time())+3600)
    cfg_body=_json({'domain':'smarton-managed-openai-config-v1-review','configuration':asdict(reviewed_cfg)}).decode('ascii')
    config=reviewed_cfg.commitment()
    with admin() as c:
        deadline,lease=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM clock_timestamp()))::bigint+55 FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,jobid)).fetchone()
        gen=c.execute('SELECT generation FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s',(tenant,)).fetchone()[0]
    now=int(time.time());authority=Authority(key,'A13','marketing-attribution','w10-v1','e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80','3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da',REVIEWED_MANIFEST,job,'policy-1',scope,1,'fixture-a13-manifest-hold',1,'operating','USD',10000,rp.MODEL,'gpt-primary',rp.PROVIDER,'fixture-a13-manifest-idem',deadline,lease,now+60,now+60,1000,1000,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
    g=dict(tenant_id=tenant,subject=subject,job_id=jobid,worker_actor=worker,lease_generation=1,role=authority.role,skill=authority.skill,version=authority.version,skill_sha256=authority.skill_sha256,envelope_sha256=authority.envelope_sha256,manifest_sha256=authority.manifest_sha256,role_job_sha256=_digest(job),authority_sha256=_digest(authority),policy_version=authority.policy_version,scope_grant_id=scope,scope_generation=1,reservation_id=authority.reservation_id,reservation_generation=1,reserved_microusd=10000,model=authority.model,route=authority.route,idempotency_key=authority.idempotency_key,deadline=deadline,lease_until=lease,grant_expires_at=authority.grant_expires_at,reservation_expires_at=authority.reservation_expires_at,max_input_tokens=1000,max_output_tokens=1000,fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
    with db('a13_consent_approver') as c:
        check('independent_provider_consent',c.execute("SELECT snapshot_v1.a13_approve_provider(%s,%s,%s,%s,1,%s,1,%s,%s,'222','333',%s,'openai',%s,true)",(tenant,subject,jobid,worker,scope,_digest(job),account,receipt.hex(),now+3600)).fetchone()[0])
    def evidence(_k,i):return ApprovedEvidence(tenant,i,next(x.digest for x in refs if x.id==i),contents[i],True,'openai',scope)
    contract,content=_reviewed()
    _,request=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({authority.model})},current=lambda _:None,evidence=evidence,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,provider='openai')._prepare(key,authority)
    execution={'grant':g,'provider':{'request_sha256':request.request_sha256,'payload_sha256':h(rp._payload(request)),'evidence_sha256':[x.sha256 for x in request.evidence]}}
    with admin() as c:
        proof=c.execute("""SELECT encode(sha256(convert_to(jsonb_build_array(to_jsonb(c),to_jsonb(o),to_jsonb(b),to_jsonb(x),to_jsonb(f),to_jsonb(p),to_jsonb(v))::text,'UTF8')),'hex')
 FROM snapshot_v1.a13_provider_consent c JOIN snapshot_v1.ga4_live_observation o ON (o.tenant_id,o.subject,o.receipt_sha256)=(c.tenant_id,c.subject,c.ga4_receipt_sha256)
 JOIN snapshot_v1.ga4_live_binding b ON (b.tenant_id,b.subject,b.account,b.grant_generation,b.binding_generation)=(o.tenant_id,o.subject,o.account,o.grant_generation,o.binding_generation)
 JOIN snapshot_v1.connector_grant x ON (x.tenant_id,x.subject,x.source,x.account,x.generation)=(o.tenant_id,o.subject,'ga4_firebase',o.account,o.grant_generation)
 JOIN snapshot_v1.ga4_live_request_form f ON (f.tenant_id,f.subject,f.receipt_sha256)=(o.tenant_id,o.subject,o.receipt_sha256)
 JOIN snapshot_v1.ga4_live_setup_proof p ON (p.tenant_id,p.subject,p.receipt_sha256)=(o.tenant_id,o.subject,o.receipt_sha256)
 JOIN snapshot_v1.ga4_live_credential v ON (v.tenant_id,v.subject,v.account,v.grant_generation,v.binding_generation,v.credential_generation)=(o.tenant_id,o.subject,o.account,o.grant_generation,o.binding_generation,f.credential_generation)
 WHERE c.job_id=%s""",(jobid,)).fetchone()[0]
    env={stage:dict(provider='openai',model=rp.MODEL,config_sha=config,credential_ref=vref,credential_generation=gen,source_version_sha=(proof if stage=='A13' else h('future-'+stage)),purpose='strategy-draft:'+stage,cap_micro=10000) for stage in ('A01','A02','A13','A14','GM')}
    gate='customer_strategy_manifest_a13_gate';owner='customer_strategy_manifest_a13_owner'
    def phase(name,p=None,w=None,role=gate):return call(role,'SELECT snapshot_v1.'+name+'(%s,%s,%s,%s,%s,%s)',(tenant,subject,root,jobid,Jsonb(w or env['A13']),Jsonb(p or execution)))
    check('unbound_gate_denied',phase('prepare_manifest_a13'),False)
    check('original_owner_manifest',call('customer_strategy_limit_admin',"SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+interval '5 minutes',50000,%s)",(subject,root,Jsonb(env))))
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(tenant,subject))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_gate_binding VALUES('customer_strategy_manifest_gate',%s,%s,%s)",(tenant,subject,root))
        for role,actor in ((owner,'strategy-owner'),(gate,'strategy-operator')):
            c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_a13_binding VALUES(%s,%s,%s,%s,%s,%s)",(role,tenant,subject,root,jobid,actor))
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(tenant,subject,root))
        c.execute("INSERT INTO snapshot_v1.managed_openai_review_configuration(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,'fixture-a15')",(tenant,config,cfg_body))
        c.execute("INSERT INTO snapshot_v1.managed_openai_review_binding VALUES('customer_strategy_openai_metadata_reader',%s,%s,%s,%s,'A13','fixture-a15',%s,%s,1000,1000,10000)",(tenant,subject,root,jobid,config,proof))
    check('actual_earlier_PG_metadata_reader_matches',call('customer_strategy_openai_metadata_reader',"SELECT snapshot_v1.attest_managed_openai_review_metadata(%s,%s,%s,%s,1000,1000,10000)",(config,proof,rp.MODEL,gen)))
    check('no_exact_plan_no_hold',phase('prepare_manifest_a13'),False)
    forged=copy.deepcopy(execution);forged['provider']['evidence_sha256'][0]=h('forged')
    check('fake_source_evidence_denied',phase('approve_manifest_a13_plan',p=forged,role=owner),False)
    wrong_budget=copy.deepcopy(execution);wrong_budget['grant']['reserved_microusd']=20000
    check('altered_cost_plan_denied',phase('approve_manifest_a13_plan',p=wrong_budget,role=owner),False)
    wrong_context=copy.deepcopy(execution);wrong_context['grant']['max_input_tokens']=1001
    check('altered_context_plan_denied',phase('approve_manifest_a13_plan',p=wrong_context,role=owner),False)
    check('independent_exact_later_plan',phase('approve_manifest_a13_plan',role=owner))
    check('owner_plan_replay_denied',phase('approve_manifest_a13_plan',role=owner),False)
    check('wrong_stage_plan_denied',phase('prepare_manifest_a13',w={**env['A13'],'purpose':'strategy-draft:A14'}),False)
    check('wrong_provider_descriptor_denied',phase('prepare_manifest_a13',w={**env['A13'],'provider':'deepseek','model':'deepseek-flash'}),False)
    check('gate_cannot_self_approve',not call(gate,'SELECT NOT has_function_privilege(current_user,%s,\'EXECUTE\')',('snapshot_v1.approve_manifest_a13_plan(text,text,text,text,jsonb,jsonb)',)),False)
    def counts():
        with admin() as c:return c.execute("SELECT (SELECT count(*) FROM snapshot_v1.a13_hold_approval),(SELECT count(*) FROM snapshot_v1.a13_hold_binding),(SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.deepseek_approval),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.a13_result_consent)").fetchone()
    def update(query,*args):
        with admin() as c:c.execute('SET session_replication_role=replica');c.execute(query,args)
    update("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s",tenant)
    check('vault_rotation_denied',phase('prepare_manifest_a13'),False)
    update("UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s",gen,tenant)
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute('CREATE TEMP TABLE kept_setup AS SELECT * FROM snapshot_v1.ga4_live_setup_proof')
        c.execute("DELETE FROM snapshot_v1.ga4_live_setup_proof WHERE receipt_sha256=%s",(receipt,));c.commit()
        check('missing_setup_proof_denied',phase('prepare_manifest_a13'),False)
        c.execute('INSERT INTO snapshot_v1.ga4_live_setup_proof SELECT * FROM kept_setup');c.commit()
    with db('ga4_binding_approver') as c:
        bind(c);c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,%s,1,1,'222','333',2,%s,true,clock_timestamp()+interval '1 hour')",(tenant,subject,account,sha256(b'rotated fixture').digest()))
    check('latest_ga4_credential_rotation_denied',phase('prepare_manifest_a13'),False)
    update("DELETE FROM snapshot_v1.ga4_live_credential WHERE tenant_id=%s AND credential_generation=2",tenant)
    update("UPDATE snapshot_v1.a13_provider_consent SET consent_until=1 WHERE job_id=%s",jobid)
    check('expired_provider_consent_denied',phase('prepare_manifest_a13'),False)
    update("UPDATE snapshot_v1.a13_provider_consent SET consent_until=%s WHERE job_id=%s",now+3600,jobid)
    check('provider_consent_taken_back',call('a13_consent_approver','SELECT snapshot_v1.a13_revoke_provider(%s,%s,%s,1)',(tenant,subject,jobid)))
    check('revoked_consent_denied',phase('prepare_manifest_a13'),False)
    update("DELETE FROM snapshot_v1.a13_consent_revocation WHERE job_id=%s",jobid)
    check('negatives_leave_no_authority',counts(),(0,0,0,0,0,0,0))
    def generic(stage,cap):
        return call('customer_strategy_manifest_gate','SELECT snapshot_v1.admit_customer_strategy_manifest_stage(%s,%s,%s,%s,%s,%s,%s)',(tenant,subject,root,customer._run['jobs'][stage],stage,Jsonb(env[stage]),cap))
    def cap_rows():
        with admin() as c:return c.execute("SELECT stage,cap_micro FROM snapshot_v1.customer_strategy_manifest_used WHERE request_key=%s ORDER BY stage",(root,)).fetchall()
    check('generic_sibling_overcap_denied',generic('A01',10001),False)
    check('generic_sibling_actual_admission',generic('A01',10000))
    check('generic_sibling_replay_denied',generic('A01',10000),False)
    check('canonical_hold_approval_derived',phase('prepare_manifest_a13'))
    check('exact_combined_cap_rows',cap_rows(),[('A01',10000),('A13',10000)])
    check('generic_a13_duplicate_denied',generic('A13',10000),False)
    check('duplicate_cap_unchanged',cap_rows(),[('A01',10000),('A13',10000)])
    check('no_replay_prepare',phase('prepare_manifest_a13'),False)
    check('no_provider_before_bound_hold',counts(),(1,0,0,0,0,0,0))
    check('derive_before_hold_denied',phase('derive_manifest_a13'),False)
    hold=A13AtomicHold(factory('a13_hold_writer'),expected_database=pg.DB)
    hold_req=A13HoldRequest(key,scope,1,_digest(job),lease)
    def manifest_revoke():return call('customer_strategy_limit_admin','SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(subject,root))
    check('manifest_taken_back_after_prepare',manifest_revoke())
    try:hold.reserve(hold_req,enabled=True)
    except StorageError:check('manifest_revoked_atomic_hold_denied',True)
    else:raise AssertionError('manifest revoked hold unexpectedly allowed')
    check('revoked_hold_no_binding_or_provider',counts(),(1,0,0,0,0,0,0))
    update("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE request_key=%s",root)
    def ledger():
        with admin() as c:return c.execute("SELECT cap,held,settled FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(tenant,period)).fetchone()
    before_hold=ledger()
    def denied_hold(name):
        try:decision=hold.reserve(hold_req,enabled=True).reason
        except StorageError:decision='unconfirmed'
        check(name,decision in ('stopped','conflict','limit','invalid','unconfirmed'))
        check(name+'_no_budget_mutation',ledger(),before_hold)
        check(name+'_no_binding_or_provider',counts(),(1,0,0,0,0,0,0))
    update("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s",tenant)
    denied_hold('post_prepare_vault_rotation')
    update("UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s",gen,tenant)
    check('post_prepare_provider_revoke',call('a13_consent_approver','SELECT snapshot_v1.a13_revoke_provider(%s,%s,%s,1)',(tenant,subject,jobid)))
    denied_hold('post_prepare_provider_revoked')
    update("DELETE FROM snapshot_v1.a13_consent_revocation WHERE job_id=%s",jobid)
    def revoke_config():
        with factory('snapshot_owner')() as c:
            c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true)",(tenant,))
            c.execute("INSERT INTO snapshot_v1.managed_openai_review_config_revoked(tenant_id,configuration_sha) VALUES(%s,%s)",(tenant,config))
    revoke_config()
    denied_hold('post_prepare_OpenAI_config_revoked')
    update("DELETE FROM snapshot_v1.managed_openai_review_config_revoked WHERE configuration_sha=%s",config)
    check('canonical_bound_hold_actual',hold.reserve(hold_req,enabled=True).reason,'reserved')
    check('one_bound_no_provider_yet',counts(),(1,1,0,0,0,0,0))
    for state in ('FAILED','UNKNOWN_EXTERNAL','RETRY_WAIT'):
        update("UPDATE snapshot_v1.queue_job SET state=%s,retry_at=CASE WHEN %s='RETRY_WAIT' THEN clock_timestamp()+interval '5 seconds' ELSE NULL END WHERE request_key=%s",state,state,customer._run['jobs']['A01'])
        check('other_stage_'+state+'_denied',phase('derive_manifest_a13'),False)
        update("UPDATE snapshot_v1.queue_job SET state='PLANNED',retry_at=NULL WHERE request_key=%s",customer._run['jobs']['A01'])
    update("UPDATE snapshot_v1.outbox SET state='UNKNOWN_EXTERNAL' WHERE tenant_id=%s AND request_key=%s",tenant,authority.reservation_id)
    check('unknown_reservation_denied',phase('derive_manifest_a13'),False)
    update("UPDATE snapshot_v1.outbox SET state='HELD' WHERE tenant_id=%s AND request_key=%s",tenant,authority.reservation_id)
    check('manifest_revoked_after_hold',manifest_revoke())
    check('revoked_derive_denied',phase('derive_manifest_a13'),False)
    existing_held=ledger()
    try:historical=hold.reserve(hold_req,enabled=True).reason
    except StorageError:historical='unconfirmed'
    check('revoked_held_replay_not_new_reservation',historical in ('replay','stopped','conflict','unconfirmed'))
    check('revoked_held_replay_no_budget_mutation',ledger(),existing_held)
    check('revoked_held_replay_no_authority',counts(),(1,1,0,0,0,0,0))
    check('revoked_held_replay_no_derivation',phase('derive_manifest_a13'),False)
    update("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE request_key=%s",root)
    check('no_rows_from_denials',counts(),(1,1,0,0,0,0,0))
    check('exact_attempt_and_provider_derivation',phase('derive_manifest_a13'))
    check('derive_replay_denied',phase('derive_manifest_a13'),False)
    check('one_each_no_result_consent_no_dispatch',counts(),(1,1,1,1,0,0,0))
    with admin() as c:
        row=c.execute("SELECT a.authority_sha256,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref,p.provider,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million FROM snapshot_v1.role_attempt_grant a JOIN snapshot_v1.production_provider_approval p USING(tenant_id,subject,job_id,lease_generation) WHERE a.job_id=%s",(jobid,)).fetchone()
        check('exact_derived_fields',row,(_digest(authority),request.request_sha256,execution['provider']['payload_sha256'],config,vref,'openai',1000000,1000000))
        try:c.execute(down,prepare=False)
        except psycopg.errors.RaiseException as exc:check('populated_rollback_refused',exc.diag.message_primary,'A13 derivation decisions exist');c.rollback()
        else:raise AssertionError('populated rollback')
    check('populated_rollback_authority_preserved',counts(),(1,1,1,1,0,0,0))
    adapter=A13Claim(factory('role_attempt_runtime'),scope=WorkerScope(tenant,subject,worker),job_key=jobid,scope_grant_id=scope,credential_ref=vref,configuration_sha256=config,expected_database=pg.DB)
    if runtime_guard:
        def denied_claim(name):
            try:decision=adapter.claim()
            except AttemptUnavailable:decision=None
            check(name,decision,None)
            with admin() as c:check(name+'_queue_planned',c.execute("SELECT state,generation FROM snapshot_v1.queue_job WHERE request_key=%s",(jobid,)).fetchone(),('PLANNED',0))
        canonical_ledger=ledger()
        canonical_counts=counts()
        revoke_config()
        denied_claim('runtime_OpenAI_config_revoked_denied_claim')
        update("DELETE FROM snapshot_v1.managed_openai_review_config_revoked WHERE configuration_sha=%s",config)
        check('runtime_owner_revoke_before_claim',manifest_revoke())
        denied_claim('runtime_manifest_revocation_denied_claim')
        update("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE request_key=%s",root)
        update("UPDATE snapshot_v1.customer_api_vault SET generation=generation+1 WHERE tenant_id=%s",tenant)
        denied_claim('runtime_same_ref_key_rotation_denied_claim')
        update("UPDATE snapshot_v1.customer_api_vault SET generation=%s WHERE tenant_id=%s",gen,tenant)
        with db('ga4_binding_approver') as c:
            bind(c);c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,%s,1,1,'222','333',2,%s,true,clock_timestamp()+interval '1 hour')",(tenant,subject,account,sha256(b'runtime rotated fixture').digest()))
        denied_claim('runtime_ga4_generation_denied_claim')
        update("DELETE FROM snapshot_v1.ga4_live_credential WHERE tenant_id=%s AND credential_generation=2",tenant)
        with admin() as c:
            c.execute('SET session_replication_role=replica');c.execute('CREATE TEMP TABLE runtime_kept_mapping AS SELECT * FROM snapshot_v1.customer_strategy_run_job WHERE job_key=%s',(jobid,))
            c.execute("DELETE FROM snapshot_v1.customer_strategy_run_job WHERE job_key=%s",(jobid,));c.commit()
            denied_claim('runtime_immutable_plan_mapping_removed_denied_claim')
            c.execute('INSERT INTO snapshot_v1.customer_strategy_run_job SELECT * FROM runtime_kept_mapping');c.commit()
        with admin() as c:
            old_grant=c.execute("SELECT expires_at FROM snapshot_v1.queue_grant WHERE tenant_id=%s AND subject=%s",(tenant,subject)).fetchone()[0]
        update("UPDATE snapshot_v1.queue_grant SET expires_at=clock_timestamp()+interval '1 second' WHERE tenant_id=%s AND subject=%s",tenant,subject)
        denied_claim('runtime_shortened_expiry_denied_claim')
        update("UPDATE snapshot_v1.queue_grant SET expires_at=%s WHERE tenant_id=%s AND subject=%s",old_grant,tenant,subject)
        check('runtime_claim_denials_preserve_ledger',ledger(),canonical_ledger)
        check('runtime_claim_denials_preserve_authority',counts(),canonical_counts)
        with admin() as c:
            try:c.execute(runtime_down,prepare=False)
            except psycopg.errors.RaiseException as exc:check('runtime_populated_rollback_refused',exc.diag.message_primary,'A13 runtime decisions exist');c.rollback()
            else:raise AssertionError('populated runtime rollback')
    check('actual_canonical_claim',adapter.claim() is not None)
    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True,provider_mode='openai')
    check('actual_current_authority',repo.current(key)==authority)
    if os.getenv('RESTRICTED_GPT_STARTUP_ONLY')=='yes':
        import subprocess,sys
        from internal.runtime.restricted_gpt_draft_startup import FIELDS,SIG
        assert runtime_guard and pg.HOST=='127.0.0.1' and int(pg.PORT)==55432
        with admin() as c:
            c.execute((migration/'restricted_gpt_a13_startup.proposal.sql').read_text(),prepare=False);c.commit()
            plan_sha=c.execute("SELECT execution_plan_sha FROM snapshot_v1.customer_strategy_manifest_a13_plan WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,root)).fetchone()[0]
            check('restricted_gpt_no_new_direct_grants',c.execute("SELECT NOT has_table_privilege('role_attempt_runtime','snapshot_v1.customer_strategy_manifest_a13_plan','SELECT'),NOT has_function_privilege('customer_strategy_requester',%s,'EXECUTE'),NOT has_function_privilege('customer_strategy_manifest_a13_gate',%s,'EXECUTE')",(SIG,SIG)).fetchone(),(True,True,True))
        ca=Path(os.environ['ROLE052_TEST_CA']).read_text()
        p=dict(purpose='restricted-gpt-mvp-a13-diagnosis-v1',database=pg.DB,host='127.0.0.1',port=55432,broker_uid=42161,broker_gid=42161,
           expires_at=min(lease,int(time.time())+40),ca_sha256=h(ca),tenant=tenant,subject=subject,request_key=root,job=jobid,actor=worker,generation=1,
           plan_sha256=plan_sha,request_sha256=request.request_sha256,payload_sha256=execution['provider']['payload_sha256'],source_receipt_sha256=receipt.hex(),
           scope_id=scope,scope_generation=1,job_sha256=_digest(job),configuration_sha256=config,credential_ref=vref,cap_microusd=10000,wanted_model='gpt-review')
        pre_ledger=ledger();pre_rows=counts()
        # Prove the exact metadata RPC itself before launching the isolated process.
        # In the hosted fixture only, classify SQL failure without exposing any data.
        with factory('role_attempt_runtime')() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(tenant,worker))
            try:direct=c.execute("SELECT "+SIG.split('(')[0]+"("+','.join(['%s']*len(FIELDS))+")",tuple(p[x] for x in FIELDS)).fetchone()
            except Exception as exc:raise AssertionError(('restricted_gpt_direct_sql',type(exc).__name__,getattr(exc,'sqlstate',None))) from None
            check('restricted_gpt_direct_current',direct,('HOLD_GPT_PROVIDER_REQUIRED',))
        result=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__).resolve().with_name('restricted_gpt_startup_process_case.py'))],
           input=json.dumps(dict(fixture='disposable-pg16-restricted-gpt-startup',host=pg.HOST,port=int(pg.PORT),database=pg.DB,password=pg.ROLES['role_attempt_runtime'],ca=ca,plan=p)).encode(),
           capture_output=True,timeout=35)
        # Fixture emits fixed enums or safe failure class/line, never credentials.
        tested=json.loads(result.stdout)
        check('restricted_gpt_actual_broker_process',result.returncode,0)
        for name,want in dict(exact_current='HOLD_GPT_PROVIDER_REQUIRED',wrong_payload='HOLD_SCOPE',wrong_receipt='HOLD_CURRENT_AUTHORITY',
           wrong_request='HOLD_UNBOUND_CUSTOMER_REQUEST',over_cap='HOLD_STARTUP_PLAN',wrong_process='HOLD_STARTUP_IDENTITY',ambient_credential='HOLD_STARTUP',root_denied='HOLD_STARTUP').items():
            check('restricted_gpt_'+name,tested.get(name),want)
        def inspect():
            return repo._run("SELECT "+SIG.split('(')[0]+"("+','.join(['%s']*len(FIELDS))+")",tuple(p[x] for x in FIELDS))
        check('restricted_gpt_owner_revoke',manifest_revoke())
        check('restricted_gpt_revoked_current_denied',inspect(),[('HOLD_CURRENT_AUTHORITY',)])
        update("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE request_key=%s",root)
        check('restricted_gpt_current_again',inspect(),[('HOLD_GPT_PROVIDER_REQUIRED',)])
        with admin() as c:old_cap=c.execute("SELECT cap_minor FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=%s",(period,)).fetchone()[0]
        with db('owner_spend_approver') as c:c.execute("UPDATE snapshot_v1.owner_monthly_spend_policy SET cap_minor=10001 WHERE period_start=%s",(period,))
        check('restricted_gpt_hard_usd100_policy',inspect(),[('HOLD_BUDGET',)])
        with db('owner_spend_approver') as c:c.execute("UPDATE snapshot_v1.owner_monthly_spend_policy SET cap_minor=%s WHERE period_start=%s",(old_cap,period))
        check('restricted_gpt_no_new_authority',counts(),pre_rows)
        check('restricted_gpt_no_budget_mutation',ledger(),pre_ledger)
        with admin() as c:
            c.execute((migration/'restricted_gpt_a13_startup_down.proposal.sql').read_text(),prepare=False);c.commit()
            check('restricted_gpt_exact_rollback',c.execute("SELECT to_regprocedure(%s) IS NULL",(SIG,)).fetchone()[0])
    _,actual=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({authority.model})},current=repo.current,evidence=evidence,claim=repo.claim,finish=repo.finish,transport=lambda _:None,audit=repo.audit,provider='openai')._prepare(key,authority)
    check('exact_real_request',actual.request_sha256,request.request_sha256)
    check('preclaim_audit',repo.audit(AuditEvent('PRECLAIM','AUTHORIZED',actual.request_sha256)))
    check('actual_attempt',repo.claim(AttemptBinding(authority,actual.request_sha256)) is not None)
    def assert_no_key_material(label):
        with factory('role_attempt_runtime')() as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(tenant,worker))
            check(label,c.execute("SELECT count(*) FROM snapshot_v1.resolve_customer_key_cipher(%s,%s,%s,%s,1,%s,%s)",(tenant,subject,jobid,worker,vref,config)).fetchone()[0],0)
    assert_no_key_material('actual_claimed_worker_has_no_ciphertext')
    if runtime_guard:
        def denied_presend(name):
            check(name,repo.audit(AuditEvent('PRESEND','AUTHORIZED',actual.request_sha256)),False)
            with admin() as c:check(name+'_still_claimed',c.execute("SELECT state FROM snapshot_v1.role_attempt WHERE job_id=%s",(jobid,)).fetchone()[0],'CLAIMED')
        check('runtime_manifest_revoke_before_presend',manifest_revoke())
        denied_presend('runtime_revocation_denied_presend')
        update("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE request_key=%s",root)
        with db('ga4_binding_approver') as c:
            bind(c);c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,%s,1,1,'222','333',2,%s,true,clock_timestamp()+interval '1 hour')",(tenant,subject,account,sha256(b'runtime presend rotation').digest()))
        denied_presend('runtime_ga4_latest_generation_denied_presend')
        update("DELETE FROM snapshot_v1.ga4_live_credential WHERE tenant_id=%s AND credential_generation=2",tenant)
        with admin() as c:
            c.execute('SET session_replication_role=replica');c.execute('CREATE TEMP TABLE runtime_kept_setup AS SELECT * FROM snapshot_v1.ga4_live_setup_proof')
            c.execute("DELETE FROM snapshot_v1.ga4_live_setup_proof WHERE receipt_sha256=%s",(receipt,));c.commit()
            denied_presend('runtime_missing_setup_denied_presend')
            c.execute('INSERT INTO snapshot_v1.ga4_live_setup_proof SELECT * FROM runtime_kept_setup');c.commit()
        check('runtime_presend_denials_preserve_ledger',ledger(),canonical_ledger)
        check('runtime_presend_denials_preserve_authority',counts(),canonical_counts)
    check('presend_audit',repo.audit(AuditEvent('PRESEND','AUTHORIZED',actual.request_sha256)))
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(tenant,worker))
        try:c.execute("SELECT * FROM snapshot_v1.consume_production_dispatch(%s,%s,%s,%s,1,%s,%s,%s)",(tenant,subject,jobid,worker,actual.request_sha256,execution['provider']['payload_sha256'],rp.MODEL)).fetchall()
        except psycopg.errors.InsufficientPrivilege as exc:check('normal_provider_send_fence',exc.diag.message_primary,'manifest A13 send remains disabled');c.rollback()
        else:raise AssertionError('manifest A13 dispatch unexpectedly permitted')
    assert_no_key_material('after_dispatch_denial_worker_has_no_ciphertext')
    if os.getenv('MANAGED_OPENAI_COINSTALL_3')=='yes':
        with admin() as c:check('coinstalled_all_three_pins_after_A13_claim',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams()").fetchone(),(True,True,True,True,True,True))
    with admin() as c:check('no_dispatch_or_result_consent',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.deepseek_dispatch_binding),(SELECT count(*) FROM snapshot_v1.a13_result_consent)").fetchone(),(0,0,0))
    print(json.dumps(dict(manifest_a13_pg16=True,passed=len(checks),checks=checks,external_provider_calls=0,dispatch_rows=0,execution_authorized=False,runtime_guard=runtime_guard)),flush=True)

if __name__=='__main__':
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('MANIFEST_A13_ONLY')!='yes' or os.getenv('MANIFEST_A13_RUNTIME_ONLY')!='yes' or os.getenv('GM_CASE')!='first' or os.getenv('SMARTON_OPENAI_A13_DISPOSABLE_ONLY')!='yes':raise SystemExit('disposable exact OpenAI fixture only')
    import customer_strategy_manifest_a13_case as hook
    hook.run=run
    import full_chain_055_harness as harness
    harness.main()
    raise AssertionError('must exit before any worker')
