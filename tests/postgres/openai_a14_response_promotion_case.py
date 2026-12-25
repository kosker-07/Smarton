"""A14 exact managed response promotion and independent A15 acceptance fixture only."""
from hashlib import sha256
from tempfile import TemporaryDirectory
from pathlib import Path
import json,os
import w07_service_harness as pg
from internal.skills.role_execution import AttemptBinding,AuditEvent,Completion,State,_json
from internal.runtime.worker_authority import PrivateDraftStore
from internal.runtime.a14_promotion import A14Promotion
from internal.runtime.a14_aggregate_repository import checked as aggregate_checked
from internal.runtime.a14_historical_evidence import CAMPAIGNS,EXPERIMENTS,checked as history_checked,linked
from internal.runtime.a14_source_plan import AGGREGATE
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob
from internal.queue.postgres import PostgresQueue

def h(raw):return sha256(raw).hexdigest()
def complete(factory,admin,t,s,key,a,req,repo,attempt,independent,plan,check):
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A14_RESPONSE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert a.role=='A14' and a.policy_version=='role-artifact-v2' and independent.role=='A14' and independent.policy_version=='role-artifact-v2'
    j=key.job_id;e=independent.evidence;u=independent.usage;digest=independent.normalized_sha256;raw=independent.normalized
    refs={x.kind:x for x in a.role_job.inputs};evidence={x.artifact_id:x.content for x in req.evidence}
    assert set(refs)=={AGGREGATE,CAMPAIGNS,EXPERIMENTS}
    sources={k:evidence[r.id] for k,r in refs.items()}
    assert all(h(sources[k])==r.digest for k,r in refs.items())
    assert aggregate_checked(refs[AGGREGATE].digest,sources[AGGREGATE]) is not None
    assert history_checked(CAMPAIGNS,sources[CAMPAIGNS]) and history_checked(EXPERIMENTS,sources[EXPERIMENTS]) and linked(sources[CAMPAIGNS],sources[EXPERIMENTS])
    aggregate=json.loads(sources[AGGREGATE])
    with admin() as c:
        check('stage_A14_actual_receipt_before_output',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE job_key=%s),(SELECT state FROM snapshot_v1.role_attempt WHERE job_id=%s)",(j,j,j)).fetchone(),(1,0,'PRESEND'))
        actual=c.execute("""SELECT a.payload FROM snapshot_v1.a13_validated_aggregate a JOIN snapshot_v1.a14_aggregate_handoff h USING(tenant_id,subject,source_job,source_generation) WHERE (h.tenant_id,h.subject,h.target_job,a.digest)=(%s,%s,%s,%s)""",(t,s,j,refs[AGGREGATE].digest)).fetchone()[0]
        check('stage_A14_actual_aggregate_exact_lineage',actual,aggregate)
        money_before=c.execute("""SELECT r.amount,b.held,b.settled,(SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key) FROM snapshot_v1.reservation r JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key=%s""",(t,a.reservation_id)).fetchone()
    check('stage_A14_sources_current_before_finish',plan.all_current(key),True)
    bind=AttemptBinding(a,req.request_sha256)
    check('stage_A14_canonical_precommit',repo.audit(AuditEvent('PRECOMMIT','REVIEW_PENDING',req.request_sha256,digest)),True)
    positive_only=os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
    if not positive_only:
        # Canonical 014 finish deliberately records UNKNOWN_EXTERNAL for
        # mismatched receipt telemetry. This destructive negative is exercised
        # in a separate rollback-only disposable transaction; a real committed
        # UNKNOWN is never reverted, retried or treated as a positive attempt.
        from internal.skills.role_attempts import _digest
        with factory('role_attempt_runtime')() as c:
            try:
                c.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                c.execute("SELECT set_config('smarton.tenant',%s,true),set_config('smarton.attempt_worker',%s,true)",(t,key.worker_actor))
                result=c.execute("SELECT snapshot_v1.finish_role_attempt("+','.join(['%s']*15)+")",(t,s,j,key.worker_actor,key.lease_generation,attempt.attempt_id,attempt.reservation_id,_digest(a),req.request_sha256,'REVIEW_PENDING',digest,'0'*64,u.input_tokens,u.output_tokens,u.cost_microusd)).fetchone()
                check('stage_A14_mismatched_reply_finish_unknown_rollback',result,('UNKNOWN_EXTERNAL',))
            finally:c.rollback()
        with admin() as c:
            check('stage_A14_rollback_negative_preserves_original_PRESEND',c.execute("SELECT state,output_sha256 FROM snapshot_v1.role_attempt WHERE job_id=%s",(j,)).fetchone(),('PRESEND',None))
            check('stage_A14_rollback_negative_no_artifact',c.execute("SELECT count(*) FROM snapshot_v1.artifact_receipt WHERE job_key=%s",(j,)).fetchone(),(0,))
            check('stage_A14_rollback_negative_money_unchanged',c.execute("""SELECT r.amount,b.held,b.settled,(SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key) FROM snapshot_v1.reservation r JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key=%s""",(t,a.reservation_id)).fetchone(),money_before)
    completion=Completion(State.REVIEW_PENDING,req.request_sha256,digest,raw,e.reply_sha256,u)
    check('stage_A14_exact_canonical_review_pending',repo.finish(attempt,bind,completion),State.REVIEW_PENDING)
    if not positive_only:check('stage_A14_replay_finish_denied',repo.finish(attempt,bind,completion),None)
    with TemporaryDirectory() as directory:
        store=PrivateDraftStore(directory)
        try:
            promoter=A14Promotion(factory('a14_promotion_writer'),expected_database=pg.DB,private_store=store,authority_current=plan.all_current)
            if not positive_only:check('stage_A14_missing_draft_denied',promoter.promote(key,digest),False)
            check('stage_A14_private_exact_output',store.put(key,digest,raw),True)
            check('stage_A14_actual_promotion',promoter.promote(key,digest),True)
            if not positive_only:check('stage_A14_duplicate_promotion_denied',promoter.promote(key,digest),False)
            with admin() as c:
                check('stage_A14_exact_queue_review_pending',c.execute("SELECT state,generation,producer,draft_sha256 FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone(),('REVIEW_PENDING',key.lease_generation,key.worker_actor,digest))
                check('stage_A14_exact_artifact_receipt',c.execute("SELECT receipt_id,digest,actor_role,provenance,kind FROM snapshot_v1.artifact_receipt WHERE job_key=%s",(j,)).fetchone(),('draft-'+digest,digest,'A14','AGENT_ARTIFACT','A14_performance_report'))
                check('stage_A14_exact_source_lineage',c.execute("SELECT source_kind,source_receipt_id,source_sha256,source_producer FROM snapshot_v1.a14_output_source WHERE job_id=%s ORDER BY source_kind",(j,)).fetchall(),sorted((r.kind,r.id,r.digest,r.producer_id) for r in refs.values()))
            arts=ArtifactAuthority(factory('artifact_writer'),factory('artifact_evidence_writer'),factory('artifact_reviewer'),factory('artifact_reader'),expected_database=pg.DB)
            reviewer='fixture-a15';tester='fixture-evidence';a15=ArtifactActor(t,reviewer,'A15',True);ev=ArtifactActor(t,tester,'EVIDENCE',True);job=ArtifactJob(s,j,key.lease_generation)
            target=arts.read(a15,job,'draft-'+digest,review_target=True)
            check('stage_A14_A15_exact_target',target.digest,digest)
            def verify_exact(raw_bytes):
                v=json.loads(raw_bytes)
                assert h(raw_bytes)==digest and v['role']=='A14' and v['status']=='DRAFT' and v['result_schema_version']==2 and v['route']=='gpt-primary'
                assert v['execution_authorized'] is False and v['artifact_state']=='DRAFT_REVIEW_REQUIRED' and v['artifact']['kind']=='A14_performance_report'
                assert set(v['evidence_ids'])==set(evidence) and v['proposed_actions']==[{'action':'draft_performance_report','artifact_hash':None}] and not v['blockers'] and not v['artifact_hashes']
                classes={}
                for item in v['artifact']['items']:classes.setdefault(item['classification'],set()).update(item['evidence_ids'])
                assert refs[AGGREGATE].id in classes.get('observed_metric',set())
                assert refs[CAMPAIGNS].id in classes.get('matched_period_interpretation',set())
                assert refs[EXPERIMENTS].id in classes.get('experiment_hypothesis',set())
                # Fixture requires an explicit UNKNOWN marker for unobserved experiment outcomes; no silent zero or fabricated lift.
                assert any('UNKNOWN' in x['en'].upper() for x in v['artifact']['limitations'])
                assert linked(sources[CAMPAIGNS],sources[EXPERIMENTS])
                return h(_json({'kind':'A14-managed-three-source-check-v1','output':digest,'inputDigests':sorted(x.digest for x in a.role_job.inputs),'sourceArtifact':aggregate['sourceArtifactSHA256'],'experimentResults':'UNKNOWN'}))
            persisted=next(x.read_bytes() for x in Path(directory).glob('*.json') if h(x.read_bytes())==digest)
            # Keep the additional managed A14 semantic (UNKNOWN experiment)
            # test; the committed artifact review must also use the exact
            # canonical 042/048 independently read three-source digest domain,
            # otherwise the later GM seal rightly rejects this handoff.
            managed_proof=verify_exact(persisted)
            from internal.runtime.a02_a14_review import ReviewSources,verify_content,pass_digest
            review_sources=ReviewSources(factory('a02a14_review_reader'),expected_database=pg.DB)
            kind='A14_performance_report'
            source_rows=review_sources.sources(key,kind,digest,tester)
            check('stage_A14_canonical_independent_exact_three_source_rows',sorted((r[0],r[1],r[2]) for r in source_rows),sorted((r.kind,r.id,r.digest) for r in refs.values()))
            check('stage_A14_canonical_independent_source_bytes_match_request',all(sources[r[0]]==r[3] for r in source_rows),True)
            canonical=verify_content(persisted,digest,kind,source_rows)
            proof=canonical.proof_sha
            check('stage_A14_actual_independent_test',arts.record_verified_test(ev,job,'test-'+proof,proof,target,verified_test=True),'registered')
            proof_ref=arts.read(a15,job,'test-'+proof)
            check('stage_A14_A15_recheck_exact_persisted',verify_exact(persisted),managed_proof)
            check('stage_A14_A15_independent_canonical_source_recheck',verify_content(persisted,digest,kind,review_sources.sources(key,kind,digest,reviewer)),canonical)
            verdict=pass_digest(canonical,reviewer)
            check('stage_A14_actual_A15_PASS',arts.record_independent_review(a15,job,'review-'+verdict,verdict,target,proof_ref,'PASS',independently_verified=True),'registered')
            queue=PostgresQueue(factory('queue_runtime'),factory('queue_reviewer'))
            check('stage_A14_actual_queue_accept_after_PASS',queue.accept(t,s,j,reviewer,digest),True)
            check('stage_A14_actual_canonical_accepted_current_for_GM',review_sources.accepted(key,kind,digest),True)
            with admin() as c:
                check('stage_A14_exact_accepted_artifact',c.execute("SELECT state,draft_sha256 FROM snapshot_v1.queue_job WHERE request_key=%s",(j,)).fetchone(),('ACCEPTED',digest))
                check('stage_A14_money_unchanged',c.execute("""SELECT r.amount,b.held,b.settled,(SELECT count(*) FROM snapshot_v1.budget_receipt e WHERE e.tenant_id=r.tenant_id AND e.request_key=r.request_key) FROM snapshot_v1.reservation r JOIN snapshot_v1.budget b USING(tenant_id,kind,period_start,currency) WHERE r.tenant_id=%s AND r.request_key=%s""",(t,a.reservation_id)).fetchone(),money_before)
            from openai_actual_upstream_custody_case import capture,verify
            capture(admin,key,'A14',digest,persisted,check)
            verify(admin,check,roles=('A01','A02','A13','A14'))
            return digest,proof,verdict
        finally:store.close()
