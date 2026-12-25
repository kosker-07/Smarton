"""Actual A13 accepted protected fixture -> independent normalized A14 source/hold, no send."""
import copy,os,sys,time,json
from datetime import datetime,timezone,timedelta
from pathlib import Path
from hashlib import sha256
from psycopg.types.json import Jsonb
from dataclasses import asdict
import psycopg
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
from internal.runtime.a14_aggregate_repository import A14AggregateRepository
from internal.runtime.a14_source_plan import A14SourcePlan,AGGREGATE
from internal.runtime.a14_historical_evidence import normalized,CAMPAIGNS,EXPERIMENTS
from internal.runtime.a14_atomic_hold import A14AtomicHold
from internal.runtime.worker_authority import _reviewed
from internal.skills.role_execution import Authority,ExecutionKey,RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.role_attempts import _digest
from internal.skills.openai_transport import _payload
from internal.budget.postgres import StorageError
import role_provider_055 as rp
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'runtime'))
from test_a14_historical_evidence import sample

def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A14_LATE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')

def h(v):return sha256(v if isinstance(v,bytes) else v.encode()).hexdigest()
def call(factory,role,stmt,args=()):
    with factory(role)() as c:
        x=c.execute(stmt,args).fetchone()[0];c.commit();return x

def pre_acceptance(factory,admin,t,s,root,key,check):
    safety()
    with admin() as c:
        j=c.execute("SELECT job_key FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,request_key,stage)=(%s,%s,%s,'A14')",(t,s,root)).fetchone()[0]
        check('late_A14_before_actual_A13_acceptance',c.execute("SELECT state FROM snapshot_v1.queue_job WHERE request_key=%s",(key.job_id,)).fetchone()[0],'RUNNING')
    with factory('snapshot_seed')() as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,'fixture-a14-late','artifact_producer_A14',true)",(t,));c.commit()
    args=(t,s,j,'fixture-a14-late',key.job_id,key.lease_generation,datetime.now(timezone.utc)+timedelta(minutes=10))
    check('late_A14_no_aggregate_before_actual_A13_acceptance',call(factory,'a14_aggregate_approver','SELECT snapshot_v1.a14_aggregate_approve(%s,%s,%s,%s,%s,%s,%s)',args),None)

def run(factory,admin,t,s,root,a13key,digest,proof,verdict,receipt,check):
    safety();worker='fixture-a14-late';scope='fixture-a14-late-scope';owner='customer_strategy_limit_admin';gate='customer_strategy_manifest_a14_gate'
    with admin() as c:
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_a14_openai_late_source.proposal.sql').read_text(),prepare=False);c.commit()
        j,base=c.execute("SELECT j.job_key,m.envelope->'A14' FROM snapshot_v1.customer_strategy_run_job j JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key) WHERE (j.tenant_id,j.subject,j.request_key,j.stage)=(%s,%s,%s,'A14')",(t,s,root)).fetchone()
        check('late_A14_actual_accepted_predecessor',c.execute("SELECT q.state,q.draft_sha256,d.predecessor FROM snapshot_v1.queue_job q CROSS JOIN snapshot_v1.queue_job d WHERE (q.tenant_id,q.subject,q.request_key,d.tenant_id,d.subject,d.request_key)=(%s,%s,%s,%s,%s,%s)",(t,s,a13key.job_id,t,s,j)).fetchone(),('ACCEPTED',digest,a13key.job_id))
        marker=c.execute("SELECT snapshot_v1.manifest_a14_late_marker(%s,%s,%s)",(t,s,root)).fetchone()[0]
        check('late_A14_original_immutable_marker',base['source_version_sha'],marker)
        check('late_A14_all_three_upstream_actual_accepted',c.execute("SELECT m.stage,q.state FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (m.tenant_id,m.subject,m.job_key)=(q.tenant_id,q.subject,q.request_key) WHERE m.request_key=%s AND m.stage IN ('A01','A02','A13') ORDER BY m.stage",(root,)).fetchall(),[('A01','ACCEPTED'),('A02','ACCEPTED'),('A13','ACCEPTED')])
        prior=c.execute("SELECT (SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.production_usage_receipt x),(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM snapshot_v1.artifact_receipt a)").fetchone()
    args=(t,s,j,worker,a13key.job_id,a13key.lease_generation,datetime.now(timezone.utc)+timedelta(minutes=10))
    check('late_A14_independent_result_consent',call(factory,'a13_consent_approver','SELECT snapshot_v1.a13_approve_result(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,true)',(t,s,a13key.job_id,a13key.lease_generation,digest,'A14',j,1,base['model'],int(time.time())+600)),True)
    ag=call(factory,'a14_aggregate_approver','SELECT snapshot_v1.a14_aggregate_approve(%s,%s,%s,%s,%s,%s,%s)',args)
    check('late_A14_distinct_actual_aggregate',isinstance(ag,str) and len(ag)==64 and ag!=digest,True)
    got=A14AggregateRepository(factory('a14_aggregate_reader'),expected_database=pg.DB).read(*args[:4])
    check('late_A14_exact_aggregate_repository',got.digest if got else None,ag)
    with admin() as c:
        obj=c.execute("SELECT payload FROM snapshot_v1.a13_validated_aggregate WHERE (tenant_id,subject,source_job,source_generation,digest)=(%s,%s,%s,%s,%s)",(t,s,a13key.job_id,a13key.lease_generation,ag)).fetchone()[0]
        check('late_A14_normalized_exact_actual_GA4_accepted_lineage',(obj['sourceArtifactSHA256'],obj['sourceReceiptSHA256'],obj['independentVerdictSHA256'],obj['verifiedTestSHA256'],obj['total']),(digest,receipt,verdict,proof,7))
    key=ExecutionKey(t,s,j,worker,1)
    campaign,experiment=sample(datetime.now(timezone.utc).date())
    cb=normalized(CAMPAIGNS,[campaign]);eb=normalized(EXPERIMENTS,[experiment])
    c_ref=ArtifactInput('a14-'+'3'*32,t,CAMPAIGNS,h(cb),'VERIFIED_JOB_INPUT',None,True)
    e_ref=ArtifactInput('a14-'+'4'*32,t,EXPERIMENTS,h(eb),'VERIFIED_JOB_INPUT',None,True)
    g_ref=ArtifactInput('a13-aggregate-'+ag,t,AGGREGATE,ag,'AGENT_ARTIFACT','A13',True,producer_id=a13key.worker_actor)
    refs=(g_ref,c_ref,e_ref);job=RoleJob(t,refs,(),worker)
    plan=A14SourcePlan(key=key,job=job,scope_id=scope,scope_generation=1,planned_connections=factory('a14_plan_reader'),running_connections=factory('a14_worker_reader'),expected_database=pg.DB,provider='openai')
    check('late_A14_no_history_no_source_plan',plan.ready(),False)
    for ref,raw in ((c_ref,cb),(e_ref,eb)):
        stmt,values=rp.consent('SELECT snapshot_v1.a14_approve_history(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(t,s,ref.id,j,worker,1,scope,1,_digest(job),ref.kind,ref.digest,int(time.time())+600,True))
        check('late_A14_independent_history_approval_'+ref.kind,call(factory,'a14_history_approver',stmt,values),True)
        check('late_A14_immutable_history_import_'+ref.kind,call(factory,'a14_history_importer','SELECT snapshot_v1.a14_import_history(%s,%s,%s,%s,%s)',(t,s,ref.id,ref.kind,raw)),True)
    check('late_A14_no_seal_no_source_plan',plan.ready(),False)
    args=(*plan._args(),ag,a13key.worker_actor,c_ref.id,c_ref.digest,e_ref.id,e_ref.digest)
    check('late_A14_independent_exact_three_source_seal',call(factory,'a14_plan_approver','SELECT snapshot_v1.a14_seal_sources(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',args),True)
    check('late_A14_actual_three_normalized_sources',plan.ready(),True)
    with admin() as c:
        ddl,lease=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM clock_timestamp()))::bigint+50 FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone()
        source=c.execute("SELECT encode(sha256(convert_to(%s::jsonb::text,'UTF8')),'hex')",(Jsonb([[r.kind,r.id,r.digest,r.producer_id] for r in sorted(refs,key=lambda v:v.kind)]),)).fetchone()[0]
    now=int(time.time());a=Authority(key,'A14','marketing-analytics','w10-v1','2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7','ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169',REVIEWED_MANIFEST,job,'role-artifact-v2',scope,1,'fixture-a14-late-hold',1,'operating','USD',10000,base['model'],'gpt-primary','openai','fixture-a14-late-idem',ddl,lease,now+55,now+55,1000,1000,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
    g=dict(tenant_id=t,subject=s,job_id=j,worker_actor=worker,lease_generation=1,role=a.role,skill=a.skill,version=a.version,skill_sha256=a.skill_sha256,envelope_sha256=a.envelope_sha256,manifest_sha256=a.manifest_sha256,role_job_sha256=_digest(job),authority_sha256=_digest(a),policy_version=a.policy_version,scope_grant_id=scope,scope_generation=1,reservation_id=a.reservation_id,reservation_generation=1,reserved_microusd=a.reserved_microusd,model=a.model,route=a.route,idempotency_key=a.idempotency_key,deadline=ddl,lease_until=lease,grant_expires_at=a.grant_expires_at,reservation_expires_at=a.reservation_expires_at,max_input_tokens=1000,max_output_tokens=1000,fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
    contract,content=_reviewed()
    _,req=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:None,evidence=plan.planned,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True,provider='openai')._prepare(key,a)
    p={'grant':g,'provider':{'request_sha256':req.request_sha256,'payload_sha256':h(_payload(req)),'evidence_sha256':[x.sha256 for x in req.evidence]}}
    effective={**base,'source_version_sha':source}
    def approve(w=effective,execution=p,jv=j,sv=s):
        return call(factory,owner,'SELECT snapshot_v1.approve_manifest_a14_late_plan(%s,%s,%s,%s,%s)',(sv,root,jv,Jsonb(w),Jsonb(execution)))
    def prepare(w=effective,execution=p):
        return call(factory,gate,'SELECT snapshot_v1.prepare_manifest_a14(%s,%s,%s,%s,%s,%s)',(t,s,root,j,Jsonb(w),Jsonb(execution)))
    def counts():
        with admin() as c:return c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_a14_late_source WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a14_plan WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.a14_hold_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.a14_hold_binding WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt_grant WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s)",(j,)*8).fetchone()
    try:call(factory,owner,'SELECT snapshot_v1.approve_manifest_a14_plan(%s,%s,%s,%s)',(s,root,j,Jsonb(p)))
    except psycopg.errors.InsufficientPrivilege:check('late_A14_static_owner_plan_cannot_bypass_marker',True,True)
    else:raise AssertionError('marker owner bypass')
    check('late_A14_wrong_subject',approve(sv='Other'),False)
    check('late_A14_wrong_job',approve(jv=a13key.job_id),False)
    check('late_A14_marker_not_evidence',approve(w=base),False)
    check('late_A14_forged_source',approve(w={**effective,'source_version_sha':'0'*64}),False)
    bad=copy.deepcopy(p);bad['provider']['evidence_sha256'][0]='1'*64
    check('late_A14_forged_evidence',approve(execution=bad),False)
    bad=copy.deepcopy(p);bad['grant']['reserved_microusd']=20000
    check('late_A14_cap_cannot_increase',approve(execution=bad),False)
    check('late_A14_invalid_refinement_no_writes',counts(),(0,)*8)
    check('late_A14_atomic_owner_exact_plan',approve(),True)
    check('late_A14_immutable_duplicate_denied',approve(),False)
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_a14_binding VALUES(%s,%s,%s,%s,%s)",(gate,t,s,root,j));c.commit()
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(t,s,root))
        c.execute("INSERT INTO snapshot_v1.managed_openai_a14_review_binding VALUES(%s,%s,%s,%s,'A14','fixture-a15',%s,%s,1000,1000,10000)",(t,s,root,j,base['config_sha'],source));c.commit()
    check('late_A14_no_generic_cap_no_prepare',prepare(),False)
    check('late_A14_generic_cap_original_marker',call(factory,'customer_strategy_manifest_gate',"SELECT snapshot_v1.admit_customer_strategy_manifest_stage(%s,%s,%s,%s,'A14',%s,10000)",(t,s,root,j,Jsonb(base))),True)
    check('late_A14_forged_prepare_source_denied',prepare(w={**effective,'source_version_sha':'0'*64}),False)
    check('late_A14_exact_prepare',prepare(),True)
    check('late_A14_prepare_replay',prepare(),False)
    check('late_A14_only_hold_approval',counts(),(1,1,1,0,0,0,0,0))
    holder=A14AtomicHold(factory('a14_hold_writer'),expected_database=pg.DB)
    def hold_denied():
        try:return holder.reserve(plan,enabled=True).reason=='stopped'
        except StorageError:return True
    check('late_A14_independent_owner_revoked',call(factory,owner,'SELECT snapshot_v1.revoke_manifest_a14_late_source(%s,%s,%s)',(s,root,j)),True)
    check('late_A14_revoked_no_hold',hold_denied(),True)
    with admin() as c:
        check('late_A14_revoked_no_reservation',c.execute("SELECT count(*) FROM snapshot_v1.reservation WHERE request_key=%s",(a.reservation_id,)).fetchone()[0],0)
        c.execute("DELETE FROM snapshot_v1.manifest_a14_late_source_revoked WHERE job_id=%s",(j,));c.commit()
    check('late_A14_independent_history_revoked',call(factory,'a14_history_approver','SELECT snapshot_v1.a14_revoke_history(%s,%s,%s)',(t,s,c_ref.id)),True)
    check('late_A14_revoked_history_no_hold',hold_denied(),True)
    with admin() as c:
        c.execute("DELETE FROM snapshot_v1.a14_history_revocation WHERE receipt_id=%s",(c_ref.id,));c.commit()
    r=holder.reserve(plan,enabled=True)
    check('late_A14_actual_canonical_hold_and_authority',(r.reason,r.state),('reserved','HELD'))
    check('late_A14_exact_derived_authority_no_send',counts(),(1,1,1,1,1,1,0,0))
    with admin() as c:
        check('late_A14_exact_immutable_refinement',c.execute("SELECT l.source_sha,l.aggregate_sha,l.source_job,l.execution_plan_sha=p.execution_plan_sha,m.envelope->'A14'->>'source_version_sha' FROM snapshot_v1.manifest_a14_late_source l JOIN snapshot_v1.customer_strategy_manifest_a14_plan p USING(tenant_id,subject,request_key,job_id) JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key) WHERE l.job_id=%s",(j,)).fetchone(),(source,ag,a13key.job_id,True,marker))
        check('late_A14_exact_HELD_PLANNED_no_send',c.execute("SELECT q.state,q.generation,o.state,p.provider,p.request_sha256 FROM snapshot_v1.queue_job q JOIN snapshot_v1.production_provider_approval p ON (q.tenant_id,q.subject,q.request_key)=(p.tenant_id,p.subject,p.job_id) JOIN snapshot_v1.role_attempt_grant g ON (g.tenant_id,g.subject,g.job_id)=(p.tenant_id,p.subject,p.job_id) JOIN snapshot_v1.outbox o ON (o.tenant_id,o.request_key)=(g.tenant_id,g.reservation_id) WHERE q.request_key=%s",(j,)).fetchone(),('PLANNED',0,'HELD','openai',req.request_sha256))
        check('late_A14_prior_receipts_unchanged',c.execute("SELECT (SELECT jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text) FROM snapshot_v1.production_usage_receipt x),(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM snapshot_v1.artifact_receipt a)").fetchone(),prior)
        check('late_A14_prior_stage_pins_unchanged',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams()").fetchone(),(True,)*5)
    print(json.dumps({'actual_A14_late_owner_hold':True,'actual_A14_sends':0,'actual_A13_accepted_source':True,'external_provider_calls':0}),flush=True)

def install():
    safety()
    from openai_a01_a02_a13_accepted_same_catalog_hook import install as prior
    prior()
    base=Path(__file__).with_name('customer_strategy_manifest_a01_openai_case.py')
    raw=base.read_text();line=[x for x in raw.splitlines() if "env['A13']['source_version_sha']=c.execute" in x];assert len(line)==1
    addition=line[0].replace("env['A13']","env['A14']").replace("'A13')","'A14')")
    base.write_text(raw.replace(line[0],line[0]+'\n'+addition,1))
    path=Path(__file__).with_name('openai_managed_a13_stage_positive_case.py');raw=path.read_text()
    mark="        digest,proof,verdict,receipt=complete(factory,admin,t,s,key,a,req,repo,attempt,isolated,check)"
    assert raw.count(mark)==1
    raw=raw.replace(mark,"        from openai_managed_a14_late_actual_case import pre_acceptance,run as continue_a14\n        pre_acceptance(factory,admin,t,s,root,key,check)\n"+mark,1)
    mark="        print(json.dumps({'actual_A01_synthetic_wire_calls':1,'actual_A02_synthetic_wire_calls':1,'actual_A13_synthetic_wire_calls':1,'actual_external_provider_calls':0,'A02_output_accepted':True,'independent_A13_receipt':True,'A13_output_accepted':True}),flush=True)"
    assert raw.count(mark)==1
    path.write_text(raw.replace(mark,mark+"\n        continue_a14(factory,admin,t,s,root,key,digest,proof,verdict,receipt,check)",1))
if __name__=='__main__':install()
