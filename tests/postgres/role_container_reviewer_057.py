"""Disposable-only real evidence/reviewer process; no worker/provider role."""
import json,os
from pathlib import Path
from hashlib import sha256
from internal.runtime.role_process_preflight import load_mount,manifest_roles,verify_roles
from internal.runtime.worker_authority import read_secret
from internal.skills.role_execution import ExecutionKey
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob,ArtifactReference
from internal.runtime.a01_public_derived import A01ReviewSourceReader,verify_public_content,exact_review_pass_digest
from internal.runtime.a02_a14_review import ReviewSources,verify_content,pass_digest
from internal.queue.postgres import PostgresQueue,QueueStorageError
import psycopg
def need(x):
    if not x:raise AssertionError('fixture reviewer invariant')
def main():
    need(os.getenv('SMARTON_057_DISPOSABLE_ONLY')=='yes')
    plan,cfg=load_mount()
    need(plan.database=='smarton_w07_service' and all(x['host']=='role057-pg16' and x.get('port','5432')=='5432' for x in cfg.values()))
    strict=manifest_roles(Path('/app/deploy/smarton/role-release-049.review.json').read_bytes())
    def connect(role):return psycopg.connect(**cfg[role],autocommit=False)
    def factory(role):
        def only():
            need(role in cfg)
            return connect(role)
        return only
    need(verify_roles(plan,connect,strict))
    need(not any(r in cfg for r in ('queue_runtime','role_attempt_runtime','production_usage_reviewer','artifact_writer')))
    inp=Path('/fixture-input')
    need({p.name for p in inp.iterdir()}=={'fixture.json','artifact.json'})
    s=json.loads(read_secret(inp/'fixture.json',16384));raw=read_secret(inp/'artifact.json',65536)
    need(set(s)=={'role','phase','producer','parentSHA','proofSHA','verdictSHA','target'} and s['role'] in ('A01','A02','A14') and s['phase'] in ('evidence','review','accept'))
    role=s['role'];phase=s['phase'];parent=s['parentSHA'];proof_sha=s['proofSHA'];verdict=s['verdictSHA']
    need(sha256(raw).hexdigest()==parent==plan.role_job_sha)
    key=ExecutionKey(plan.scope.tenant,plan.scope.subject,plan.job,s['producer'],plan.generation)
    actor=ArtifactActor(key.tenant,plan.scope.actor,'EVIDENCE' if phase=='evidence' else 'A15',True)
    need(actor.actor_id not in (key.worker_actor,key.subject))
    job=ArtifactJob(key.subject,key.job_id,key.lease_generation)
    process=('A01' if role=='A01' else 'A02_A14')+('_EVIDENCE_REVIEW' if phase=='evidence' else '_INDEPENDENT_REVIEW')
    need(plan.process==process)
    if role=='A01':
        src=A01ReviewSourceReader(factory('a01_review_source_reader'),expected_database=plan.database)
        rows=src.read(key,parent_digest=parent,review_actor=actor.actor_id)
        check=verify_public_content(raw,parent,rows);actual_proof=check.proof_sha256
        actual_verdict=None if phase=='evidence' else exact_review_pass_digest(check,actor.actor_id)
    else:
        kind='A02_market_matrix' if role=='A02' else 'A14_performance_report'
        src=ReviewSources(factory('a02a14_review_reader'),expected_database=plan.database)
        rows=src.sources(key,kind,parent,actor.actor_id)
        check=verify_content(raw,parent,kind,rows);actual_proof=check.proof_sha
        actual_verdict=None if phase=='evidence' else pass_digest(check,actor.actor_id)
    need(actual_proof==proof_sha)
    authority=ArtifactAuthority(*(factory(r) for r in ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader')),expected_database=plan.database)
    if phase=='evidence':
        need('artifact_reviewer' not in cfg and 'queue_reviewer' not in cfg)
        target=ArtifactReference(**s['target'])
        need((target.digest,target.producer_id,target.provenance)==(parent,key.worker_actor,'IMMUTABLE_ARTIFACT'))
        result=authority.record_verified_test(actor,job,'test-'+proof_sha,proof_sha,target,verified_test=True)
        need(result=='registered')
    else:
        need('artifact_evidence_writer' not in cfg and actual_verdict==verdict)
        target=authority.read(actor,job,'draft-'+parent,review_target=True)
        proof=authority.read(actor,job,'test-'+proof_sha)
        need(target is not None and proof is not None and (target.digest,target.producer_id,proof.digest,proof.target_sha256)==(parent,key.worker_actor,proof_sha,parent))
        if phase=='review':
            result=authority.record_independent_review(actor,job,'review-'+verdict,verdict,target,proof,'PASS',independently_verified=True)
            need(result=='registered')
        else:
            vr=authority.read(actor,job,'review-'+verdict)
            need(vr is not None and (vr.digest,vr.target_sha256,vr.reviewer_id,vr.verdict)==(verdict,parent,actor.actor_id,'PASS'))
            queue=PostgresQueue.for_reviewer(factory('queue_reviewer'));need(queue.ready())
            try:
                with queue._tx(key.tenant):raise AssertionError('worker path')
            except QueueStorageError as e:need(str(e)=='runtime_unavailable')
            else:raise AssertionError('runtime authority')
            result=queue.accept(key.tenant,key.subject,key.job_id,actor.actor_id,parent)
            need(result is True)
    print(json.dumps({'result':result,'phase':phase,'actualTlsRoles':len(cfg),'sourceProofSHA':actual_proof,'verdictSHA':actual_verdict,'externalProviderCalls':0}),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as exc:
        from internal.runtime.role_process_preflight import StartupBlocked
        print(json.dumps({'fixtureFailure':type(exc).__name__,'fixedReason':str(exc) if type(exc)is StartupBlocked else 'fixture_invariant_or_dependency'}),flush=True)
        raise SystemExit(78) from None
