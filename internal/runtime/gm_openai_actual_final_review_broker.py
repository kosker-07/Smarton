"""Review-only isolated actual GM final proof and A15 acceptance composition.
No model, route, credential release, publication, settlement or external call.
Each caller supplies only the scoped role factories for its independent phase.
"""
from dataclasses import asdict
from hashlib import sha256
from internal.skills.role_execution import ExecutionKey
from internal.artifacts.postgres import ArtifactAuthority,ArtifactActor,ArtifactJob,ArtifactReference
from internal.runtime.gm_final_review import GMFinalReview,verify_gm_content,pass_digest

def run_final(mode,key,parent,raw,private_sources,evidence_actor,reviewer_actor,connects,*,database,target_value=None,proof_value=None):
    if type(key) is not ExecutionKey or len({key.subject,key.worker_actor,evidence_actor,reviewer_actor})!=4:raise ValueError('final actor scope')
    def denied():raise ValueError('final role unavailable')
    def factory(role):return connects.get(role,denied)
    artifacts=ArtifactAuthority(factory('artifact_writer'),factory('artifact_evidence_writer'),factory('artifact_reviewer'),factory('artifact_reader'),expected_database=database)
    j=ArtifactJob(key.subject,key.job_id,key.lease_generation);ev=ArtifactActor(key.tenant,evidence_actor,'EVIDENCE',True);rv=ArtifactActor(key.tenant,reviewer_actor,'A15',True)
    if mode=='target':
        target=artifacts.read(rv,j,'draft-'+parent,review_target=True)
        if target is None or target.digest!=parent or target.producer_id!=key.worker_actor:raise ValueError('final target')
        return {'target':asdict(target)}
    if mode=='project':
        from internal.runtime.gm_customer_draft_writer import GMCustomerDraftWriter
        if type(raw) is not bytes or sha256(raw).hexdigest()!=parent:raise ValueError('final protected parent')
        projector=GMCustomerDraftWriter(factory('gm_customer_draft_writer'),expected_database=database,private_resolver=lambda k,d:raw if (k,d)==(key,parent) else None)
        if not projector.project(key,parent,reviewer_actor):raise ValueError('final customer projection')
        return {'parent_sha':parent,'projected':True,'execution_authorized':False}
    if mode not in ('evidence','a15') or type(raw) is not bytes or sha256(raw).hexdigest()!=parent:raise ValueError('final protected parent')
    api=GMFinalReview(factory('gm_final_review_writer'),expected_database=database)
    rows=api.sources(key,parent,evidence_actor if mode=='evidence' else reviewer_actor)
    if len(rows)!=6:raise ValueError('final canonical source rows')
    def private(k,d):
        if k.tenant!=key.tenant or k.subject!=key.subject:raise ValueError('final source scope')
        value=private_sources.get((k.job_id,k.lease_generation,k.worker_actor,d))
        if type(value) is not bytes or sha256(value).hexdigest()!=d:raise ValueError('final protected source')
        return value
    check=verify_gm_content(key,raw,parent,rows,private,evidence_actor)
    proof_id='gm-final-proof-'+parent[:24]
    if mode=='evidence':
        target=ArtifactReference(**target_value)
        if target.digest!=parent or target.producer_id!=key.worker_actor or target.id!='draft-'+parent or target.tenant!=key.tenant:raise ValueError('final evidence target')
        if artifacts.record_verified_test(ev,j,proof_id,check.proof_sha,target,verified_test=True)!='registered':raise ValueError('final evidence receipt')
        return {'proof_sha':check.proof_sha,'proof_id':proof_id,'source_count':6}
    target=artifacts.read(rv,j,'draft-'+parent,review_target=True);proof=artifacts.read(rv,j,proof_id)
    if target is None or target.digest!=parent or target.producer_id!=key.worker_actor or proof is None or proof.digest!=check.proof_sha or proof.digest!=proof_value:raise ValueError('final independent proof')
    verdict=pass_digest(check,reviewer_actor)
    if artifacts.record_independent_review(rv,j,'gm-final-verdict-'+parent[:24],verdict,target,proof,'PASS',independently_verified=True)!='registered':raise ValueError('final A15 receipt')
    if not api.accept(key,parent,reviewer_actor) or not api.accepted_current(key,parent,reviewer_actor):raise ValueError('final canonical acceptance')
    if api.accept(key,parent,reviewer_actor):raise ValueError('final replay')
    return {'parent_sha':parent,'proof_sha':check.proof_sha,'verdict_sha':verdict,'source_count':6,'accepted_current':True,'replay_denied':True,'execution_authorized':False}
