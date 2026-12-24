"""GM composition: exact source proof every current/transport call, no fallback."""
from internal.runtime.gm_preclaim import GMScopedProof,reverify_running_proof
from internal.runtime.gm_input_bundle import bind_gm_sources
from internal.runtime.gm_input_repository import GMInputRepository
from internal.runtime.gm_claim import GMClaim
from internal.runtime.gm_promotion import GMPromotion
from internal.runtime.worker import WorkerScope,QueueWorker
from internal.runtime.worker_authority import PrivateDraftStore
from internal.queue.postgres import PostgresQueue
from internal.skills.role_attempts import RoleAttemptRepository,_digest
from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST,State
from internal.skills.openai_transport import OpenAIResponsesTransport
from internal.skills.deepseek_strategy_transport import DeepSeekStrategyTransport,MODEL as DEEPSEEK_MODEL
import time
def build_gm_worker(*,queue,scope,preclaim,inputs,private_resolver,repo,attempt_connections,promotion_connections,private_store,
                    expected_database,credential_ref,configuration_sha256,model,manifest,content,transport,approved_job_sha,approved_authority_sha,provider='openai'):
    if (type(queue) is not PostgresQueue or type(scope) is not WorkerScope or type(preclaim) is not GMScopedProof or preclaim.phase!='PLANNED'
        or type(inputs) is not GMInputRepository or not callable(private_resolver) or type(repo) is not RoleAttemptRepository
        or not repo._production_mode or repo._key!=preclaim.key or type(private_store) is not PrivateDraftStore or provider not in ('openai','deepseek') or repo._provider_mode!=provider
        or type(transport) is not (OpenAIResponsesTransport if provider=='openai' else DeepSeekStrategyTransport)
        or (scope.tenant,scope.subject,scope.actor)!=(preclaim.key.tenant,preclaim.key.subject,preclaim.key.worker_actor) or type(model) is not str or not (model.startswith('gpt-') if provider=='openai' else model==DEEPSEEK_MODEL)):
        raise ValueError('GM worker authority unavailable')
    key=preclaim.key;sid=preclaim.scope_grant_id
    claim=GMClaim(attempt_connections,scope=scope,job_key=key.job_id,scope_grant_id=sid,credential_ref=credential_ref,
        configuration_sha256=configuration_sha256,expected_database=expected_database)
    def bind(k,s):
        return bind_gm_sources(k,s,inputs.resolve,private_resolver,clock=time.time,provider=provider)
    def current_binding(k):
        if k!=key:return None
        b=reverify_running_proof(preclaim,k,sid,inputs,bind,clock=time.time)
        return b if b is not None and _digest(b.role_job)==approved_job_sha else None
    promoter=GMPromotion(promotion_connections,expected_database=expected_database,private_store=private_store,
        authority_current=lambda k:current_binding(k) is not None)
    def current(k):
        b=current_binding(k)
        if b is None:return None
        a=repo.current(k)
        if (a is None or a.role!='GM' or a.skill!='marketing-marketing-plan' or a.policy_version!='gm-strategy-v2'
            or a.role_job!=b.role_job or a.scope_grant_id!=sid or a.model!=model or a.provider!=provider or a.route!='gpt-primary'
            or _digest(a)!=approved_authority_sha):return None
        return a
    def evidence(k,i):
        b=current_binding(k)
        if b is None:return None
        return next((x for x in b.evidence if x.artifact_id==i),None)
    def safe_transport(request):
        # Repeat proof + exact approved role-job + private byte hashes before
        # invoking actual transport. DB permit callback must additionally use
        # shared 043+GM union authority in same dispatch tx. No retry/fallback.
        a=current(key)
        if a is None:raise RuntimeError('GM source gate changed')
        b=current_binding(key)
        if b is None or request.evidence!=b.evidence:raise RuntimeError('GM request inputs changed')
        return transport(request)
    def finish(claimed,binding,completion):
        state=repo.finish(claimed,binding,completion)
        if state is State.REVIEW_PENDING and not private_store.put(key,completion.output_sha256,completion.output_bytes):return None
        return state
    def ready():
        return claim.ready() and claim.vault_ready() and promoter.ready() and (inputs.proof(key,sid,'PLANNED')==preclaim or current_binding(key) is not None)
    def coordinator_for(k):
        if current(k) is None:raise ValueError('GM running authority unavailable')
        return RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
            model_routes={'gpt-primary':frozenset({model})},current=current,evidence=evidence,claim=repo.claim,
            finish=finish,transport=safe_transport,audit=repo.audit,enable_gm_strategy_v2=True,provider=provider)
    return QueueWorker(queue,scope,ready=ready,coordinator_for=coordinator_for,atomic_promote=promoter.promote,
        job_key=key.job_id,authorized_claim=claim.claim)
