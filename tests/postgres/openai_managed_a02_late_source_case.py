"""Actual managed A01 loopback accepted artifact -> separately approved A02 HELD.
Disposable continuation only. No A02 claim/send and no external provider.
"""
import os,sys,time,json
from pathlib import Path
from hashlib import sha256
from psycopg.types.json import Jsonb
import psycopg
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
from internal.runtime.a02_typed_evidence import AdultAggregate,MarketPriorities,MARKET,AGGREGATE
from internal.runtime.a02_source_plan import A02SourcePlan
from internal.runtime.a02_atomic_hold import A02AtomicHold
from internal.runtime.worker_authority import _reviewed
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.role_execution import ExecutionKey,Authority,RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.role_attempts import _digest
from internal.skills.openai_transport import _payload
from internal.budget.postgres import StorageError

def h(v):return sha256(v if isinstance(v,bytes) else v.encode()).hexdigest()
def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_MANAGED_A02_LATE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('MANAGED_A01_RESPONSE_CASE')=='positive'

def run(factory,db,admin,t,s,previous,a,derived,parent_sha,review_sha,proof_sha,check):
    safety()
    owner='customer_strategy_limit_admin';gate='customer_strategy_manifest_a02_gate'
    with admin() as c:
        root=c.execute("SELECT request_key FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,job_key,stage)=(%s,%s,%s,'A01')",(t,s,previous.job_id)).fetchone()[0]
        j=c.execute("SELECT job_key FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,request_key,stage)=(%s,%s,%s,'A02')",(t,s,root)).fetchone()[0]
        base=c.execute("SELECT envelope->'A02' FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root)).fetchone()[0]
        marker=c.execute("SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',%s::text,%s::text,%s::text,'A02')::text,'UTF8')),'hex')",(t,s,root)).fetchone()[0]
        check('late_A02_original_owner_marker',base['source_version_sha'],marker)
        check('late_A02_actual_managed_A01_receipt_predecessor',c.execute("SELECT q.state,q.draft_sha256,v.normalized_output_sha FROM snapshot_v1.queue_job q JOIN snapshot_v1.manifest_broker_response_reviewed v ON (q.tenant_id,q.subject,q.request_key)=(v.tenant_id,v.subject,v.job_id) WHERE q.request_key=%s",(previous.job_id,)).fetchone(),('ACCEPTED',parent_sha,parent_sha))
        check('late_A02_preexisting_artifact_exact',c.execute("SELECT derived_id,digest,source_artifact_sha256,review_sha256,proof_sha256 FROM snapshot_v1.a01_public_derived WHERE (tenant_id,subject,source_job)=(%s,%s,%s)",(t,s,previous.job_id)).fetchone(),(derived[0],derived[1],parent_sha,review_sha,proof_sha))
        raw_derived=bytes(c.execute("SELECT content FROM snapshot_v1.a01_public_derived WHERE (tenant_id,subject,derived_id)=(%s,%s,%s)",(t,s,derived[0])).fetchone()[0])
        c.execute((Path(__file__).resolve().parents[2]/'internal/db/customer_strategy_manifest_a02_openai_late_source.proposal.sql').read_text(),prepare=False);c.commit()
        check('late_A02_existing_A01_release_exact_pins',c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams()").fetchone(),(True,)*4)
        check('late_A02_owner_no_raw_or_worker_grant',c.execute("SELECT NOT has_table_privilege(%s,'snapshot_v1.a01_public_derived','SELECT'),NOT has_table_privilege(%s,'snapshot_v1.manifest_a02_late_source','INSERT'),NOT has_function_privilege('role_attempt_runtime','snapshot_v1.approve_manifest_a02_late_source(text,text,text,text,text,text,text)','EXECUTE')",(owner,owner)).fetchone(),(True,)*3)
    def call(role,stmt,args=()):
        with factory(role)() as c:
            result=c.execute(stmt,args).fetchone()[0];c.commit();return result
    worker='fixture-a02';scope='fixture-a02-late-scope';key=ExecutionKey(t,s,j,worker,1)
    now=int(time.time());week=345600+(now-345600)//604800*604800-604800
    agg=AdultAggregate(week,100,'learning_support',30,False)
    pri=MarketPriorities(now-60,'TR','EU','adult_awareness','organic_search','high')
    typed=(ArtifactInput('a02-'+'1'*32,t,MARKET,pri.digest,'OWNER_POLICY',None,True),
           ArtifactInput('a02-'+'2'*32,t,AGGREGATE,agg.digest,'AUTHORIZED_AGGREGATE',None,True))
    actual_ref=ArtifactInput(derived[0],t,'A01_public_competitor_profile',derived[1],'AGENT_ARTIFACT','A01',True,producer_id=previous.worker_actor)
    job=RoleJob(t,(*typed,actual_ref),(),worker);job_sha=_digest(job)
    plan=A02SourcePlan(key=key,job=job,scope_id=scope,scope_generation=1,planned_connections=factory('a02_plan_reader'),typed_connections=factory('a02_source_reader'),derived_connections=factory('a01_derived_reader'),expected_database=pg.DB,provider='openai')
    check('late_A02_no_unapproved_sources',plan.ready(),False)
    for role,ref,kind,doc in (('a02_market_approver',typed[0],MARKET,pri),('a02_aggregate_approver',typed[1],AGGREGATE,agg)):
        check('late_A02_independent_'+kind+'_approval',call(role,'SELECT snapshot_v1.a02_approve_source(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(t,s,ref.id,j,worker,1,scope,1,job_sha,kind,doc.digest,now+1800,True)),True)
    check('late_A02_import_market',call('a02_market_importer','SELECT snapshot_v1.a02_import_market(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(t,s,typed[0].id,pri.effective_at_utc_epoch,pri.primary_market,pri.secondary_market,pri.objective,pri.channel,pri.priority)),True)
    check('late_A02_import_aggregate',call('a02_aggregate_importer','SELECT snapshot_v1.a02_import_aggregate(%s,%s,%s,%s,%s,%s,%s,%s,%s)',(t,s,typed[1].id,agg.period_start_utc_epoch,agg.adult_sample_count,agg.need_category,agg.need_count,agg.suppressed,True)),True)
    check('late_A02_no_predecessor_consent',plan.ready(),False)
    check('late_A02_actual_accepted_predecessor_consent',call('a01_derived_approver','SELECT snapshot_v1.a01_approve_derived(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(t,s,derived[0],j,worker,1,scope,1,job_sha,derived[1],now+1200,True)),True)
    check('late_A02_exact_actual_predecessor_bytes',plan.planned_set(key)[derived[0]].content,raw_derived)
    check('late_A02_three_current_source_plan',plan.ready(),True)
    with admin() as c:
        ddl,lease=c.execute("SELECT floor(extract(epoch FROM deadline))::bigint,floor(extract(epoch FROM clock_timestamp()))::bigint+45 FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone()
        source=c.execute("""SELECT encode(sha256(convert_to(((SELECT jsonb_agg(jsonb_build_array(to_jsonb(a),v.normalized_sha256,v.imported_at) ORDER BY a.receipt_id)
          FROM snapshot_v1.a02_source_approval a JOIN snapshot_v1.a02_source_snapshot v USING(tenant_id,subject,receipt_id)
          WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(%s,%s,%s,1))||(SELECT jsonb_build_array(jsonb_build_array(to_jsonb(c),to_jsonb(d)-'content'))
          FROM snapshot_v1.a01_public_derived_consent c JOIN snapshot_v1.a01_public_derived d USING(tenant_id,subject,derived_id)
          WHERE (c.tenant_id,c.subject,c.target_job,c.target_generation)=(%s,%s,%s,1)))::text,'UTF8')),'hex')""",(t,s,j,t,s,j)).fetchone()[0]
    now=int(time.time())
    a2=Authority(key,'A02','marketing-customer-research','w10-v1','afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0','d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c',REVIEWED_MANIFEST,job,'role-artifact-v2',scope,1,
      'fixture-a02-late-hold',1,'operating','USD',10000,a.model,'gpt-primary','openai','fixture-a02-late-idem',ddl,lease,now+50,now+50,
      a.max_input_tokens,a.max_output_tokens,'AUTHORIZED_PILOT',True,True,True,True,1,'model_inference','model_inference')
    vals=dict(tenant_id=t,subject=s,job_id=j,worker_actor=worker,lease_generation=1,role=a2.role,skill=a2.skill,version=a2.version,skill_sha256=a2.skill_sha256,envelope_sha256=a2.envelope_sha256,manifest_sha256=a2.manifest_sha256,role_job_sha256=job_sha,authority_sha256=_digest(a2),policy_version=a2.policy_version,scope_grant_id=scope,scope_generation=1,reservation_id=a2.reservation_id,reservation_generation=1,reserved_microusd=a2.reserved_microusd,model=a2.model,route=a2.route,idempotency_key=a2.idempotency_key,deadline=ddl,lease_until=lease,grant_expires_at=a2.grant_expires_at,reservation_expires_at=a2.reservation_expires_at,max_input_tokens=a2.max_input_tokens,max_output_tokens=a2.max_output_tokens,fixture_only=False,active=True,kill_switch_clear=True,inputs_reviewed=True)
    contract,content=_reviewed()
    _,req=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,model_routes={'gpt-primary':frozenset({a2.model})},current=lambda _:None,evidence=plan.planned,claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,enable_role_artifact_v2=True,provider='openai')._prepare(key,a2)
    p={'grant':vals,'provider':{'request_sha256':req.request_sha256,'payload_sha256':h(_payload(req)),'evidence_sha256':[x.sha256 for x in req.evidence]}}
    effective={**base,'source_version_sha':source}
    check('late_A02_true_source_not_marker',source!=marker,True)
    def phase(which,w=effective):
        return call(gate,'SELECT snapshot_v1.'+which+'_manifest_a02(%s,%s,%s,%s,%s,%s)',(t,s,root,j,Jsonb(w),Jsonb(p)))
    check('late_A02_owner_exact_plan',call(owner,'SELECT snapshot_v1.approve_manifest_a02_plan(%s,%s,%s,%s)',(s,root,j,Jsonb(p))),True)
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_a02_binding VALUES(%s,%s,%s,%s,%s)",(gate,t,s,root,j));c.commit()
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(t,s,root))
        c.execute("INSERT INTO snapshot_v1.managed_openai_a02_review_binding VALUES(%s,%s,%s,%s,'A02','fixture-a15',%s,%s,%s,%s,%s)",(t,s,root,j,base['config_sha'],source,a2.max_input_tokens,a2.max_output_tokens,a2.reserved_microusd));c.commit()
    check('late_A02_no_owner_source_refinement_no_prepare',phase('prepare'),False)
    def approve(sv=s,kv=root,jv=j,sourcev=source,did=derived[0],dsha=derived[1],parent=parent_sha):
        return call(owner,'SELECT snapshot_v1.approve_manifest_a02_late_source(%s,%s,%s,%s,%s,%s,%s)',(sv,kv,jv,sourcev,did,dsha,parent))
    check('late_A02_cross_subject_denied',approve(sv='Other'),False)
    check('late_A02_wrong_run_denied',approve(kv='other-fixture-run'),False)
    check('late_A02_wrong_job_denied',approve(jv=previous.job_id),False)
    check('late_A02_wrong_derived_identity_denied',approve(did='a01-public-'+'1'*64,dsha='1'*64),False)
    check('late_A02_wrong_parent_digest_denied',approve(parent='2'*64),False)
    check('late_A02_wrong_actual_source_digest_denied',approve(sourcev='3'*64),False)
    check('late_A02_owner_append_only_actual_source',approve(),True)
    check('late_A02_duplicate_owner_approval_denied',approve(),False)
    with admin() as c:check('late_A02_exact_committed_source_and_immutable_base',c.execute("SELECT r.source_sha,r.source_artifact_sha,r.derived_sha,r.review_sha,r.proof_sha,m.envelope->'A02'->>'source_version_sha' FROM snapshot_v1.manifest_a02_late_source r JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key) WHERE r.job_id=%s",(j,)).fetchone(),(source,parent_sha,derived[1],review_sha,proof_sha,marker))
    check('late_A02_generic_gate_rejects_rewritten_descriptor',call('customer_strategy_manifest_gate',"SELECT snapshot_v1.admit_customer_strategy_manifest_stage(%s,%s,%s,%s,'A02',%s,10000)",(t,s,root,j,Jsonb(effective))),False)
    check('late_A02_generic_gate_immutable_cap_only',call('customer_strategy_manifest_gate',"SELECT snapshot_v1.admit_customer_strategy_manifest_stage(%s,%s,%s,%s,'A02',%s,10000)",(t,s,root,j,Jsonb(base))),True)
    check('late_A02_marker_cannot_prepare_as_actual_evidence',phase('prepare',base),False)
    check('late_A02_prepare_exact_effective_descriptor',phase('prepare'),True)
    check('late_A02_prepare_replay_denied',phase('prepare'),False)
    holder=A02AtomicHold(factory('a02_hold_writer'),expected_database=pg.DB)
    check('late_A02_owner_revocation_before_hold',call(owner,'SELECT snapshot_v1.revoke_manifest_a02_late_source(%s,%s,%s)',(s,root,j)),True)
    try:r=holder.reserve(plan,enabled=True);denied=r.reason=='stopped'
    except StorageError:denied=True
    check('late_A02_revoked_refinement_blocks_hold',denied,True)
    with admin() as c:
        check('late_A02_revocation_no_money_or_provider',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE request_key=%s),(SELECT count(*) FROM snapshot_v1.production_provider_approval WHERE job_id=%s)",(a2.reservation_id,j)).fetchone(),(0,0))
        # Restore only disposable evidence for independent positive.
        c.execute("DELETE FROM snapshot_v1.manifest_a02_late_source_revoked WHERE job_id=%s",(j,));c.commit()
    r=holder.reserve(plan,enabled=True);check('late_A02_actual_bound_hold',(r.reason,r.state),('reserved','HELD'))
    check('late_A02_actual_derived_OpenAI_authority',phase('derive'),True)
    with admin() as c:
        check('late_A02_actual_same_catalog_A01_A02_plan_hold',c.execute("""SELECT q.state,q.generation,p.provider,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref,o.state,
          (SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=q.request_key),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=q.request_key)
          FROM snapshot_v1.queue_job q JOIN snapshot_v1.production_provider_approval p ON (q.tenant_id,q.subject,q.request_key)=(p.tenant_id,p.subject,p.job_id)
          JOIN snapshot_v1.role_attempt_grant g ON (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(g.tenant_id,g.subject,g.job_id,g.lease_generation)
          JOIN snapshot_v1.outbox o ON (o.tenant_id,o.request_key)=(g.tenant_id,g.reservation_id)
          WHERE q.request_key=%s""",(j,)).fetchone(),('PLANNED',0,'openai',req.request_sha256,p['provider']['payload_sha256'],base['config_sha'],base['credential_ref'],'HELD',0,0))
    with factory('role_attempt_runtime')() as c:
        c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,worker))
        try:
            result=c.execute("SELECT snapshot_v1.claim_preapproved_a02(%s,%s,%s,%s,%s,%s,%s)",(t,s,j,worker,scope,base['credential_ref'],base['config_sha'])).fetchone()[0]
            c.rollback();denied=result is None
        except psycopg.errors.InsufficientPrivilege:c.rollback();denied=True
        check('late_A02_claim_intentionally_HOLD_pending_runtime_repin',denied,True)
    with admin() as c:
        check('late_A02_no_dispatch_or_attempt_final',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.role_attempt WHERE job_id=%s)",(j,j)).fetchone(),(0,0))
        check('late_A02_prior_A01_receipt_pins_still_exact',c.execute("SELECT snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.broker_wire_prereqs()").fetchone(),(True,True))

def install():
    safety()
    path=Path(__file__).with_name('openai_managed_a01_loopback_positive_case.py')
    raw=path.read_bytes();assert sha256(raw).hexdigest()=='10f46a9eef25806065e272fd8e7439ba0224416972753b47e720804eaa371de4'
    marker="            check('managed_response_accepted_role_no_autocharge',budget(),result['before'])"
    extra="\n            from openai_managed_a02_late_source_case import run as continue_a02\n            continue_a02(factory,db,admin,t,s,key,a,derived,digest,verdict,independent.proof_sha256,check)"
    text=raw.decode();assert text.count(marker)==1;path.write_text(text.replace(marker,marker+extra,1))
    import openai_managed_a01_loopback_positive_case as loopback
    loopback.install()
    a01=Path(__file__).with_name('customer_strategy_manifest_a01_openai_case.py')
    data=a01.read_text()
    line=[x for x in data.splitlines() if x.startswith("    env={stage:dict(provider='openai'")];assert len(line)==1
    patch=line[0]+"\n    with admin() as c:env['A02']['source_version_sha']=c.execute(\"SELECT encode(sha256(convert_to(jsonb_build_array('smarton-managed-late-source-v1',%s::text,%s::text,%s::text,'A02')::text,'UTF8')),'hex')\",(tenant,subject,root)).fetchone()[0]"
    a01.write_text(data.replace(line[0],patch,1))
if __name__=='__main__':install()
