"""Trusted A01 worker composition; never a user-controlled plugin or fallback."""
from internal.runtime.a01_source_plan import A01SourcePlan
from internal.runtime.a01_claim import A01Claim
from internal.runtime.a01_promotion import A01Promotion
from internal.runtime.worker import QueueWorker,WorkerScope
from internal.runtime.worker_authority import PrivateDraftStore
from internal.queue.postgres import PostgresQueue
from internal.skills.role_attempts import RoleAttemptRepository
from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST,State
from internal.skills.openai_transport import OpenAIResponsesTransport
from internal.skills.deepseek_strategy_transport import DeepSeekStrategyTransport,MODEL as DEEPSEEK_MODEL

def build_a01_source_worker(*,queue,scope,plan,repo,attempt_connections,promotion_connections,private_store,
                            expected_database,credential_ref,configuration_sha256,model,manifest,content,transport,provider='openai'):
    if (type(queue) is not PostgresQueue or type(scope) is not WorkerScope or type(plan) is not A01SourcePlan
        or type(repo) is not RoleAttemptRepository or not repo._production_mode or repo._key!=plan.key
        or provider not in ('openai','deepseek') or repo._provider_mode!=provider or plan.provider!=provider
        or type(private_store) is not PrivateDraftStore or type(transport) is not (OpenAIResponsesTransport if provider=='openai' else DeepSeekStrategyTransport)
        or (scope.tenant,scope.subject,scope.actor)!=(plan.key.tenant,plan.key.subject,plan.key.worker_actor)
        or type(model) is not str or not (model.startswith('gpt-') if provider=='openai' else model==DEEPSEEK_MODEL)):
        raise ValueError('A01 worker authority unavailable')
    claim=A01Claim(attempt_connections,scope=scope,job_key=plan.key.job_id,scope_grant_id=plan.scope_id,
        credential_ref=credential_ref,configuration_sha256=configuration_sha256,expected_database=expected_database)
    promoter=A01Promotion(promotion_connections,expected_database=expected_database,private_store=private_store,
        authority_current=plan.both_current)
    def ready():
        return claim.ready() and claim.vault_ready() and promoter.ready() and (plan.ready() or plan.both_current(plan.key))
    def current(key):
        if key!=plan.key or not plan.both_current(key):return None
        a=repo.current(key)
        if (a is None or a.role!='A01' or a.skill!='marketing-competitor-profiling' or a.policy_version!='role-artifact-v2'
            or a.role_job!=plan.job or a.scope_grant_id!=plan.scope_id or a.scope_generation!=plan.scope_generation
            or a.model!=model or a.provider!=provider or a.route!='gpt-primary'):return None
        return a
    def finish(claimed,binding,completion):
        state=repo.finish(claimed,binding,completion)
        if state is State.REVIEW_PENDING:
            if not private_store.put(plan.key,completion.output_sha256,completion.output_bytes):return None
        return state
    def coordinator_for(key):
        if current(key) is None:raise ValueError('A01 running authority unavailable')
        return RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
            model_routes={'gpt-primary':frozenset({model})},current=current,evidence=plan.current,claim=repo.claim,
            finish=finish,transport=transport,audit=repo.audit,enable_role_artifact_v2=True,provider=provider)
    return QueueWorker(queue,scope,ready=ready,coordinator_for=coordinator_for,atomic_promote=promoter.promote,
        job_key=plan.key.job_id,authorized_claim=claim.claim)
