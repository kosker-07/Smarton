"""A13 parallel late branch on same accepted A01/A02 metadata catalog.
Actual canonical GA4 form2 receipt and independent provider consent; other two
inputs are explicit owner-committed synthetic fixture bytes, not independently
GA4-source-proven. No A02 acceptance dependency, no A13 claim/send.
"""
import os,sys,time,json,copy
from datetime import datetime,timezone,timedelta
from pathlib import Path
from hashlib import sha256
from psycopg.types.json import Jsonb
import psycopg
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
from internal.runtime.worker_authority import _reviewed
from internal.skills.role_execution import Authority,ExecutionKey,RoleExecutionCoordinator,ApprovedEvidence,REVIEWED_MANIFEST,_json
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.role_attempts import _digest
from internal.skills.openai_transport import _payload
from internal.runtime.a13_atomic_hold import A13AtomicHold,A13HoldRequest
from internal.budget.postgres import StorageError

def h(v):return sha256(v if isinstance(v,bytes) else v.encode()).hexdigest()
def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A13_LATE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'
def run(factory,admin,t,s,root,check):
    safety()
    worker='fixture-a13-late';scope='fixture-a13-late-scope';gate='customer_strategy_manifest_a13_gate';owner='customer_strategy_manifest_a13_owner';generic_owner='customer_strategy_limit_admin'
    with admin() as c:
        j=c.execute("SELECT job_key FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,request_key,stage)=(%s,%s,%s,'A13')",(t,s,root)).fetchone()[0]
        base,owner_actor,operator_actor=c.execute("SELECT envelope->'A13',owner_actor,operator_actor FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root)).fetchone()
        marker=c.execute("SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',%s::text,%s::text,%s::text,'A13')::text,'UTF8')),'hex')",(t,s,root)).fetchone()[0]
        check('late_A13_original_owner_marker',base['source_version_sha'],marker)
        check('late_A13_parallel_no_A02_predecessor',c.execute("SELECT state,predecessor FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone(),('PLANNED',None))
        check('late_A13_actual_A02_not_accepted',c.execute("SELECT q.state FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key) WHERE m.request_key=%s AND m.stage='A02'",(root,)).fetchone()[0],'RUNNING')
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_a13_openai_late_source.proposal.sql').read_text(),prepare=False);c.commit()
        check('late_A13_prior_A01_A02_and_A13_pins_exact',c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.stage_launch_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams()").fetchone(),(True,)*5)
    def call(role,stmt,args=()):
        with factory(role)() as c:
            x=c.execute(stmt,args).fetchone()[0];c.commit();return x
    with factory('snapshot_seed')() as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'artifact_producer_A13',true)",(t,worker));c.commit()
    def bind(c):
        pg.bind(c,t);c.execute("SELECT set_config('smarton.connector_subject',%s,true)",(s,))
    account='fixture-a13-late-current';binding=sha256(b'fixture A13 late actual form2 binding').digest();cred=sha256(b'fixture A13 late current credential reference').digest()
    with factory('connector_seed')() as c:
        bind(c);c.execute("INSERT INTO snapshot_v1.connector_grant(tenant_id,subject,source,account,scope,generation,expires_at) VALUES(%s,%s,'ga4_firebase',%s,'property:read:sessions',1,floor(extract(epoch FROM clock_timestamp()))+3600)",(t,s,account));c.commit()
    with factory('ga4_binding_approver')() as c:
        bind(c);c.execute("INSERT INTO snapshot_v1.ga4_live_binding(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,platform,time_zone,binding_sha256,expires_at) VALUES(%s,%s,%s,1,1,'222','333','Android','UTC',%s,clock_timestamp()+interval '1 hour')",(t,s,account,binding))
        c.execute("INSERT INTO snapshot_v1.ga4_live_credential(tenant_id,subject,account,grant_generation,binding_generation,property_id,stream_id,credential_generation,credential_sha256,active,expires_at) VALUES(%s,%s,%s,1,1,'222','333',1,%s,true,clock_timestamp()+interval '1 hour')",(t,s,account,cred));c.commit()
    stamp=int(time.time());day=(datetime.fromtimestamp(stamp,timezone.utc).date()-timedelta(days=1))
    report=dict(dateRanges=[dict(endDate=str(day),startDate=str(day))],dimensionFilter=dict(andGroup=dict(expressions=[dict(filter=dict(fieldName='streamId',stringFilter=dict(caseSensitive=True,matchType='EXACT',value='333'))),dict(filter=dict(fieldName='platform',stringFilter=dict(caseSensitive=True,matchType='EXACT',value='Android')))])),dimensions=[dict(name='streamId')],keepEmptyRows=False,limit='1',metrics=[dict(name='sessions')],offset='0')
    with factory('ga4_observation_writer')() as c:
        bind(c);receipt=c.execute("SELECT snapshot_v1.ga4_append_proven(%s,%s,%s,1,1,%s,'222','333','Android',%s,%s,%s,%s,7,%s,1,%s,%s,%s)",
        (t,s,account,binding,sha256(_json(report)).digest(),sha256(b'fixture late A13 report answer').digest(),day,stamp,cred,sha256(b'GET https://analyticsadmin.googleapis.com/v1beta/properties/222/dataStreams/333').digest(),sha256(b'fixture late A13 admin answer').digest(),stamp)).fetchone()[0];c.commit()
    check('late_A13_actual_canonical_form2_receipt',type(receipt) is bytes and len(receipt)==32,True)
    with admin() as c:
        check('late_A13_actual_form2_setup_and_latest_credential',c.execute("""SELECT f.form,f.credential_generation,v.active,p.observed_at,o.total FROM snapshot_v1.ga4_live_request_form f JOIN snapshot_v1.ga4_live_setup_proof p USING(tenant_id,subject,receipt_sha256)
 JOIN snapshot_v1.ga4_live_observation o USING(tenant_id,subject,receipt_sha256)
 JOIN snapshot_v1.ga4_live_credential v ON (v.tenant_id,v.subject,v.account,v.grant_generation,v.binding_generation,v.credential_generation)=(o.tenant_id,o.subject,o.account,o.grant_generation,o.binding_generation,f.credential_generation)
 WHERE f.receipt_sha256=%s""",(receipt,)).fetchone(),(2,1,True,stamp,7))
    expected=dict(day=str(day),asOf=datetime.fromtimestamp(stamp,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),sessions=7,quality='observed_not_final',provider='GA4 Data API',receiptSha=receipt.hex())
    refs=[];contents={}
    for i,(kind,prov,bytes_value) in enumerate((('authorized_aggregate_marketing_results','AUTHORIZED_AGGREGATE',_json(expected)),('metric_definitions','VERIFIED_JOB_INPUT',b'fixture owner-committed metric definitions'),('matching_currency_period','VERIFIED_JOB_INPUT',b'fixture owner-committed currency/period')),1):
        ident='fixture-a13-late-input-'+str(i);contents[ident]=bytes_value;refs.append(ArtifactInput(ident,t,kind,h(bytes_value),prov,None,True))
    key=ExecutionKey(t,s,j,worker,1);job=RoleJob(t,tuple(refs),(),worker)
    with admin() as c:
        ddl,lease=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM clock_timestamp()))::bigint+50 FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone()
    now=int(time.time());authority=Authority(key,'A13','marketing-attribution','w10-v1','e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80','3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da',REVIEWED_MANIFEST,job,'policy-1',scope,1,'fixture-a13-late-hold',1,'operating','USD',10000,base['model'],'gpt-primary','openai','fixture-a13-late-idem',ddl,lease,now+60,now+60,1000,1000,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
    g=dict(tenant_id=t,subject=s,job_id=j,worker_actor=worker,lease_generation=1,role=authority.role,skill=authority.skill,version=authority.version,skill_sha256=authority.skill_sha256,envelope_sha256=authority.envelope_sha256,manifest_sha256=authority.manifest_sha256,role_job_sha256=_digest(job),authority_sha256=_digest(authority),policy_version=authority.policy_version,scope_grant_id=scope,scope_generation=1,reservation_id=authority.reservation_id,reservation_generation=1,reserved_microusd=authority.reserved_microusd,model=authority.model,route=authority.route,idempotency_key=authority.idempotency_key,deadline=ddl,lease_until=lease,grant_expires_at=authority.grant_expires_at,reservation_expires_at=authority.reservation_expires_at,max_input_tokens=1000,max_output_tokens=1000,fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
    check('late_A13_independent_provider_consent',call('a13_consent_approver',"SELECT snapshot_v1.a13_approve_provider(%s,%s,%s,%s,1,%s,1,%s,%s,'222','333',%s,'openai',%s,true)",(t,s,j,worker,scope,_digest(job),account,receipt.hex(),now+3600)),True)
    def evidence(_k,i):return ApprovedEvidence(t,i,next(x.digest for x in refs if x.id==i),contents[i],True,'openai',scope)
    contract,content=_reviewed()
    _,req=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({authority.model})},current=lambda _:None,evidence=evidence,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,provider='openai')._prepare(key,authority)
    execution={'grant':g,'provider':{'request_sha256':req.request_sha256,'payload_sha256':h(_payload(req)),'evidence_sha256':[x.sha256 for x in req.evidence]}}
    with admin() as c:
        proof=c.execute("""SELECT encode(sha256(convert_to(jsonb_build_array(to_jsonb(c),to_jsonb(o),to_jsonb(b),to_jsonb(x),to_jsonb(f),to_jsonb(p),to_jsonb(v))::text,'UTF8')),'hex')
 FROM snapshot_v1.a13_provider_consent c JOIN snapshot_v1.ga4_live_observation o ON (o.tenant_id,o.subject,o.receipt_sha256)=(c.tenant_id,c.subject,c.ga4_receipt_sha256)
 JOIN snapshot_v1.ga4_live_binding b ON (b.tenant_id,b.subject,b.account,b.grant_generation,b.binding_generation)=(o.tenant_id,o.subject,o.account,o.grant_generation,o.binding_generation)
 JOIN snapshot_v1.connector_grant x ON (x.tenant_id,x.subject,x.source,x.account,x.generation)=(o.tenant_id,o.subject,'ga4_firebase',o.account,o.grant_generation)
 JOIN snapshot_v1.ga4_live_request_form f ON (f.tenant_id,f.subject,f.receipt_sha256)=(o.tenant_id,o.subject,o.receipt_sha256)
 JOIN snapshot_v1.ga4_live_setup_proof p ON (p.tenant_id,p.subject,p.receipt_sha256)=(o.tenant_id,o.subject,o.receipt_sha256)
 JOIN snapshot_v1.ga4_live_credential v ON (v.tenant_id,v.subject,v.account,v.grant_generation,v.binding_generation,v.credential_generation)=(o.tenant_id,o.subject,o.account,o.grant_generation,o.binding_generation,f.credential_generation)
 WHERE c.job_id=%s""",(j,)).fetchone()[0]
    check('late_A13_actual_proof_not_marker',proof!=marker,True)
    effective={**base,'source_version_sha':proof}
    def phase(name,p=execution,w=effective,role=gate,tv=t,sv=s,jv=j):
        return call(role,'SELECT snapshot_v1.'+name+'(%s,%s,%s,%s,%s,%s)',(tv,sv,root,jv,Jsonb(w),Jsonb(p)))
    check('late_A13_unbound_stage_owner_denied',phase('approve_manifest_a13_plan',role=owner),False)
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
        for role,actor in ((owner,owner_actor),(gate,operator_actor)):c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_a13_binding VALUES(%s,%s,%s,%s,%s,%s)",(role,t,s,root,j,actor))
        c.commit()
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(t,s,root))
        c.execute("INSERT INTO snapshot_v1.managed_openai_review_binding VALUES('customer_strategy_openai_metadata_reader',%s,%s,%s,%s,'A13','fixture-a15',%s,%s,1000,1000,10000)",(t,s,root,j,base['config_sha'],proof));c.commit()
    check('late_A13_old_static_metadata_reader_not_misled',call('customer_strategy_openai_metadata_reader',"SELECT snapshot_v1.attest_managed_openai_review_metadata(%s,%s,%s,%s,1000,1000,10000)",(base['config_sha'],proof,base['model'],base['credential_generation'])),False)
    check('late_A13_no_owner_refinement_no_prepare',phase('prepare_manifest_a13'),False)
    check('late_A13_owner_cross_tenant_denied',phase('approve_manifest_a13_plan',role=owner,tv='Çam'),False)
    check('late_A13_owner_cross_subject_denied',phase('approve_manifest_a13_plan',role=owner,sv='Other'),False)
    check('late_A13_owner_wrong_job_denied',phase('approve_manifest_a13_plan',role=owner,jv='wrong-job'),False)
    check('late_A13_marker_not_actual_source_denied',phase('approve_manifest_a13_plan',role=owner,w=base),False)
    check('late_A13_forged_actual_source_hash_denied',phase('approve_manifest_a13_plan',role=owner,w={**effective,'source_version_sha':'0'*64}),False)
    forged=copy.deepcopy(execution);forged['provider']['evidence_sha256'][0]='1'*64
    check('late_A13_forged_actual_GA4_evidence_denied',phase('approve_manifest_a13_plan',role=owner,p=forged),False)
    wrongcap=copy.deepcopy(execution);wrongcap['grant']['reserved_microusd']=20000
    check('late_A13_owner_cannot_increase_cap',phase('approve_manifest_a13_plan',role=owner,p=wrongcap),False)
    with admin() as c:check('late_A13_failed_owner_attempts_atomic_no_refinement',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_a13_late_source WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a13_plan WHERE job_id=%s)",(j,j)).fetchone(),(0,0))
    check('late_A13_actual_owner_late_source_and_plan_atomic',phase('approve_manifest_a13_plan',role=owner),True)
    check('late_A13_duplicate_owner_approval_denied',phase('approve_manifest_a13_plan',role=owner),False)
    with admin() as c:
        row=c.execute("SELECT l.source_sha,l.ga4_receipt_sha,l.execution_plan_sha,m.envelope->'A13'->>'source_version_sha',p.execution_plan_sha FROM snapshot_v1.manifest_a13_late_source l JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key) JOIN snapshot_v1.customer_strategy_manifest_a13_plan p USING(tenant_id,subject,request_key,job_id) WHERE l.job_id=%s",(j,)).fetchone()
        check('late_A13_exact_source_and_immutable_base',(row[0],row[1],row[3]),(proof,receipt.hex(),marker))
        check('late_A13_exact_atomic_owner_plan_hash',row[2],row[4])
    check('late_A13_prepare_actual_GA4_descriptor',phase('prepare_manifest_a13'),True)
    check('late_A13_prepare_replay_denied',phase('prepare_manifest_a13'),False)
    hold=A13AtomicHold(factory('a13_hold_writer'),expected_database=pg.DB);hold_req=A13HoldRequest(key,scope,1,_digest(job),lease)
    check('late_A13_generic_owner_revokes_before_hold',call(generic_owner,'SELECT snapshot_v1.revoke_manifest_a13_late_source(%s,%s,%s)',(s,root,j)),True)
    try:r=hold.reserve(hold_req,enabled=True);denied=r.reason=='stopped'
    except StorageError:denied=True
    check('late_A13_revoked_source_no_hold',denied,True)
    with admin() as c:
        check('late_A13_no_money_authority_after_revocation',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s)",(authority.reservation_id,j)).fetchone(),(0,0))
        c.execute("DELETE FROM snapshot_v1.manifest_a13_late_source_revoked WHERE job_id=%s",(j,));c.commit()
    r=hold.reserve(hold_req,enabled=True);check('late_A13_actual_parallel_bound_hold',(r.reason,r.state),('reserved','HELD'))
    check('late_A13_actual_derived_OpenAI_authority',phase('derive_manifest_a13'),True)
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,worker))
        try:val=c.execute("SELECT snapshot_v1.claim_preapproved_a13(%s,%s,%s,%s,%s,%s,%s)",(t,s,j,worker,scope,base['credential_ref'],base['config_sha'])).fetchone()[0];c.rollback();denied=val is None
        except psycopg.errors.InsufficientPrivilege:c.rollback();denied=True
        check('late_A13_claim_intentionally_HOLD_pending_runtime_repin',denied,True)
    with admin() as c:
        check('late_A13_actual_parallel_planned_HELD',c.execute("""SELECT q.state,q.generation,p.provider,p.request_sha256,o.state,
          (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=q.request_key),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=q.request_key)
          FROM snapshot_v1.queue_job q JOIN snapshot_v1.production_provider_approval p ON (q.tenant_id,q.subject,q.request_key)=(p.tenant_id,p.subject,p.job_id)
          JOIN snapshot_v1.role_attempt_grant g ON (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(g.tenant_id,g.subject,g.job_id,g.lease_generation)
          JOIN snapshot_v1.outbox o ON (o.tenant_id,o.request_key)=(g.tenant_id,g.reservation_id) WHERE q.request_key=%s""",(j,)).fetchone(),('PLANNED',0,'openai',req.request_sha256,'HELD',0,0))
        check('late_A13_prior_A01_A02_profiles_exact',c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.stage_launch_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.manifest_a13_runtime_pins()").fetchone(),(True,)*4)
def install():
    safety()
    import openai_managed_a02_late_v4_claim_case as v4
    v4.install()
    path=Path(__file__).with_name('openai_managed_a02_stage_launch_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='a2bc3ac904aa206cac9d677a9bb0221a6ac470346861180e7dacb0da1e54ad07'
    marker="        check('stage_A02_A01_receipt_release_exact',c.execute(\"SELECT snapshot_v1.stage_launch_prereqs(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()\").fetchone(),(True,)*3)"
    extra="\n    from openai_managed_a13_late_source_case import run as continue_a13\n    continue_a13(factory,admin,t,s,root,check)"
    text=raw.decode();assert text.count(marker)==1;path.write_text(text.replace(marker,marker+extra,1))
    a01=Path(__file__).with_name('customer_strategy_manifest_a01_openai_case.py')
    data=a01.read_text();line=[x for x in data.splitlines() if "env['A02']['source_version_sha']=c.execute" in x];assert len(line)==1
    patch=line[0]+"\n    with admin() as c:env['A13']['source_version_sha']=c.execute(\"SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',%s::text,%s::text,%s::text,'A13')::text,'UTF8')),'hex')\",(tenant,subject,root)).fetchone()[0]"
    a01.write_text(data.replace(line[0],patch,1))
if __name__=='__main__':install()
