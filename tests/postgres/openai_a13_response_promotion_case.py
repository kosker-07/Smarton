"""Actual reviewed A13 policy-1 output -> private promotion and independent A15.

The caller supplies an already independently confirmed and receipted exact
managed A13 response. No provider dispatch, wire, billing or A14 execution.
The existing A13 promotion and independent acceptance APIs are reused.
"""
from hashlib import sha256
from tempfile import TemporaryDirectory
import json,os
import w07_service_harness as pg
from internal.skills.role_execution import AttemptBinding,AuditEvent,Completion,State,_json
from internal.runtime.worker_authority import PrivateDraftStore
from internal.runtime.a13_promotion import A13Promotion
from internal.connectors.ga4_live import GA4StrategyReader
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob
from internal.queue.postgres import PostgresQueue

def h(raw):return sha256(raw).hexdigest()
def complete(factory,admin,t,s,key,a,req,repo,attempt,independent,check):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A13_RESPONSE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert a.role=='A13' and a.policy_version=='policy-1' and independent.role=='A13' and independent.policy_version=='policy-1'
    j=key.job_id;e=independent.evidence;u=independent.usage;digest=independent.normalized_sha256;raw=independent.normalized
    refs={x.kind:x for x in a.role_job.inputs};evidence={x.artifact_id:x.content for x in req.evidence}
    aggregate_ref=refs['authorized_aggregate_marketing_results']
    expected=json.loads(evidence[aggregate_ref.id]);assert h(evidence[aggregate_ref.id])==aggregate_ref.digest
    with admin() as c:
        account,receipt=c.execute("""SELECT o.account,l.ga4_receipt_sha FROM snapshot_v1.manifest_a13_late_source l
          JOIN snapshot_v1.a13_provider_consent x USING(tenant_id,subject,job_id)
          JOIN snapshot_v1.ga4_live_observation o ON (o.tenant_id,o.subject,o.receipt_sha256)=(x.tenant_id,x.subject,x.ga4_receipt_sha256)
          WHERE l.job_id=%s AND encode(o.receipt_sha256,'hex')=l.ga4_receipt_sha""",(j,)).fetchone()
        actual=c.execute("""SELECT f.form,o.total,f.credential_generation,v.active FROM snapshot_v1.ga4_live_request_form f
          JOIN snapshot_v1.ga4_live_observation o USING(tenant_id,subject,receipt_sha256)
          JOIN snapshot_v1.ga4_live_credential v ON (v.tenant_id,v.subject,v.account,v.grant_generation,v.binding_generation,v.credential_generation)=(o.tenant_id,o.subject,o.account,o.grant_generation,o.binding_generation,f.credential_generation)
          WHERE (f.tenant_id,f.subject,f.receipt_sha256)=(%s,%s,decode(%s,'hex'))""",(t,s,receipt)).fetchone()
        check('stage_A13_dual_exact_GA4_form2_lineage',(receipt,actual[0],actual[1],actual[3]),(expected['receiptSha'],2,expected['sessions'],True))
        check('stage_A13_dual_actual_receipt_before_output',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE job_key=%s),(SELECT state FROM snapshot_v1.role_attempt WHERE job_id=%s)",(j,j,j)).fetchone(),(1,0,'PRESEND'))
        money_before=c.execute("""SELECT r.amount,b.held,b.settled,(SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key) FROM snapshot_v1.reservation r JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key=%s""",(t,a.reservation_id)).fetchone()
    ga4_reader=GA4StrategyReader(factory('ga4_strategy_reader'),expected_database=pg.DB)
    def ga4_current(k):
        value=ga4_reader.read(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,account,receipt)
        return type(value) is dict and _json(value)==_json(expected)
    check('stage_A13_dual_live_form2_current_before_finish',ga4_current(key),True)
    bind=AttemptBinding(a,req.request_sha256)
    check('stage_A13_dual_canonical_precommit',repo.audit(AuditEvent('PRECOMMIT','REVIEW_PENDING',req.request_sha256,digest)),True)
    completion=Completion(State.REVIEW_PENDING,req.request_sha256,digest,raw,e.reply_sha256,u)
    check('stage_A13_dual_exact_canonical_review_pending',repo.finish(attempt,bind,completion),State.REVIEW_PENDING)
    check('stage_A13_dual_replay_finish_denied',repo.finish(attempt,bind,completion),None)
    check('stage_A13_dual_policy1_not_automatic_execution',(json.loads(raw)['result_schema_version'],json.loads(raw)['status'],'artifact' in json.loads(raw),'execution_authorized' in json.loads(raw)),(1,'DRAFT',False,False))
    with TemporaryDirectory() as directory:
        store=PrivateDraftStore(directory)
        try:
            promoter=A13Promotion(factory('a13_promotion_writer'),expected_database=pg.DB,private_store=store,authority_current=ga4_current,ga4_account=account,ga4_receipt_sha=receipt)
            check('stage_A13_dual_missing_draft_denied',promoter.promote(key,digest),False)
            check('stage_A13_dual_private_exact_output',store.put(key,digest,raw),True)
            check('stage_A13_dual_actual_promotion',promoter.promote(key,digest),True)
            check('stage_A13_dual_duplicate_promotion_denied',promoter.promote(key,digest),False)
            with admin() as c:
                check('stage_A13_dual_exact_queue_review_pending',c.execute("SELECT state,generation,producer,draft_sha256 FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone(),('REVIEW_PENDING',key.lease_generation,key.worker_actor,digest))
                check('stage_A13_dual_exact_artifact_receipt',c.execute("SELECT receipt_id,digest,actor_role,provenance,kind FROM snapshot_v1.artifact_receipt WHERE job_key=%s",(j,)).fetchone(),('draft-'+digest,digest,'A13','AGENT_ARTIFACT','A13_attribution_evidence'))
            arts=ArtifactAuthority(factory('artifact_writer'),factory('artifact_evidence_writer'),factory('artifact_reviewer'),factory('artifact_reader'),expected_database=pg.DB)
            reviewer='fixture-a15';tester='fixture-evidence';a15=ArtifactActor(t,reviewer,'A15',True);ev=ArtifactActor(t,tester,'EVIDENCE',True);job=ArtifactJob(s,j,key.lease_generation)
            target=arts.read(a15,job,'draft-'+digest,review_target=True)
            check('stage_A13_dual_A15_exact_target',target.digest,digest)
            def verify_exact(raw_bytes):
                value=json.loads(raw_bytes)
                assert h(raw_bytes)==digest and value['role']=='A13' and value['status']=='DRAFT' and value['result_schema_version']==1 and value['route']=='gpt-primary'
                assert set(value['evidence_ids'])==set(evidence) and value['proposed_actions']==[{'action':'draft_attribution_evidence','artifact_hash':None}] and not value['blockers'] and not value['artifact_hashes']
                assert json.loads(evidence[aggregate_ref.id])==expected and h(evidence[aggregate_ref.id])==aggregate_ref.digest and expected['receiptSha']==receipt
                assert 'artifact' not in value and 'execution_authorized' not in value
                return h(_json({'kind':'A13-managed-exact-form2-input-check-v1','output':digest,'ga4Receipt':receipt,'inputDigests':sorted(x.digest for x in a.role_job.inputs)}))
            persisted=next(x.read_bytes() for x in __import__('pathlib').Path(directory).glob('*.json') if h(x.read_bytes())==digest)
            proof=verify_exact(persisted)
            check('stage_A13_dual_actual_independent_test',arts.record_verified_test(ev,job,'test-'+proof,proof,target,verified_test=True),'registered')
            proof_ref=arts.read(a15,job,'test-'+proof)
            check('stage_A13_dual_A15_recheck_exact_persisted',verify_exact(persisted),proof)
            verdict=h(_json({'kind':'A13-managed-independent-PASS-v1','target':digest,'evidence':proof,'reviewer':reviewer}))
            check('stage_A13_dual_actual_A15_PASS',arts.record_independent_review(a15,job,'review-'+verdict,verdict,target,proof_ref,'PASS',independently_verified=True),'registered')
            queue=PostgresQueue(factory('queue_runtime'),factory('queue_reviewer'))
            check('stage_A13_dual_actual_queue_accept_after_PASS',queue.accept(t,s,j,reviewer,digest),True)
            with admin() as c:
                check('stage_A13_dual_exact_accepted_artifact',c.execute("SELECT state,draft_sha256 FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone(),('ACCEPTED',digest))
                check('stage_A13_dual_money_unchanged',c.execute("""SELECT r.amount,b.held,b.settled,(SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key) FROM snapshot_v1.reservation r JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key=%s""",(t,a.reservation_id)).fetchone(),money_before)
            return digest,proof,verdict,receipt
        finally:store.close()
