"""Actual disposable worker startup with synthetic send only; not packaged."""
import os
from pathlib import Path
from contextlib import closing
import psycopg
import w07_service_harness as pg
import role_provider_055 as rp
from internal.runtime.role_process_preflight import PROCESS_ROLES,manifest_roles,verify_connection
from internal.runtime.a01_source_plan import A01SourcePlan
from internal.runtime.a02_source_plan import A02SourcePlan
from internal.runtime.a14_source_plan import A14SourcePlan
from internal.runtime.a01_worker import build_a01_source_worker
from internal.runtime.a02_worker import build_a02_source_worker
from internal.runtime.a14_worker import build_a14_source_worker
from internal.runtime.gm_worker import build_gm_worker
from internal.runtime.gm_input_repository import GMInputRepository
from internal.queue.postgres import PostgresQueue,QueueStorageError
from internal.skills.role_attempts import RoleAttemptRepository
from internal.skills.openai_transport import OpenAIResponsesTransport
from internal.skills.production_receipt import ProductionUsageReviewer
from internal.skills.model_output import Usage
from internal.vault.customer_keys import TenantKeyResolver,ProviderMode

def start_worker(role,*,scope,plan,store,manifest,content,model,credential_ref,configuration_sha256,cipher,synthetic_send,expect,
                 gm_private_resolver=None,gm_approved_job_sha=None,gm_approved_authority_sha=None,gm_role_job=None):
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.getenv('SMARTON_055_DISPOSABLE_ONLY'))!=('127.0.0.1','55432','smarton_ci','shared_role_union_disposable_test_only','yes'):
        raise AssertionError('055 fixture only')
    if role not in ('A01','A02','A14','GM') or not callable(synthetic_send):raise AssertionError('055 fixture worker type')
    process=role+'_WORKER';roles=PROCESS_ROLES[process]
    ca=Path(os.environ['ROLE052_TEST_CA']).resolve()
    strict=manifest_roles((pg.ROOT/'deploy/smarton/role-release-049.review.json').read_bytes())
    credentials={r:pg.ROLES[r] for r in roles}
    def connect(r):
        if r not in credentials:raise AssertionError('055 unauthorized connection')
        return psycopg.connect(host='127.0.0.1',port=55432,dbname=pg.DB,user=r,password=credentials[r],sslmode='verify-full',sslrootcert=str(ca),connect_timeout=5,autocommit=False)
    def factory(r):
        if r not in credentials:raise AssertionError('055 unauthorized connection')
        return lambda:connect(r)
    # New per-process startup authenticates each exact credential with TLS
    # before handing narrow closures to real builder. No review/hold/import.
    for r in roles:
        with closing(connect(r)) as db:expect('055_'+role+'_tls_role_'+r,verify_connection(db,r,pg.DB,strict),True)
    expect('055_'+role+'_no_reviewer_or_holder','queue_reviewer' not in credentials and not any('hold_writer' in r or 'approver' in r for r in roles),True)
    queue=PostgresQueue.for_worker(factory('queue_runtime'))
    expect('055_'+role+'_runtime_queue_ready',queue.ready(),True)
    try:
        with queue._tx(scope.tenant,review=True):raise AssertionError('review credential unexpectedly available')
    except QueueStorageError as e:expect('055_'+role+'_queue_review_denied',str(e),'review_unavailable')
    else:raise AssertionError('review path accepted')
    key=plan.key;provider='openai' if role=='GM' else rp.PROVIDER
    job=gm_role_job if role=='GM' else plan.job
    if role=='A01':
        new_plan=A01SourcePlan(key=key,job=job,scope_id=plan.scope_id,scope_generation=plan.scope_generation,
            planned_connections=factory('a01_plan_reader'),running_connections=factory('a01_source_reader'),expected_database=pg.DB,provider=provider)
    elif role=='A02':
        new_plan=A02SourcePlan(key=key,job=job,scope_id=plan.scope_id,scope_generation=plan.scope_generation,
            planned_connections=factory('a02_plan_reader'),typed_connections=factory('a02_source_reader'),
            derived_connections=factory('a01_derived_reader'),expected_database=pg.DB,provider=provider)
    elif role=='A14':
        new_plan=A14SourcePlan(key=key,job=job,scope_id=plan.scope_id,scope_generation=plan.scope_generation,
            planned_connections=factory('a14_plan_reader'),running_connections=factory('a14_worker_reader'),expected_database=pg.DB,provider=provider)
    else:
        inputs=GMInputRepository(factory('gm_input_reader'),expected_database=pg.DB)
        if inputs.proof(key,plan.scope_grant_id,'PLANNED')!=plan:raise AssertionError('055 GM planned proof changed')
    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=pg.DB,production_mode=True,provider_mode=provider)
    def fixture_callback(body,credential,timeout):
        if credential!='sk-synthetic-never-sent-a01':raise AssertionError('055 fixture credential only')
        return synthetic_send(body,credential,timeout)
    transport=OpenAIResponsesTransport(consume_permit=repo.consume_dispatch,reverify_permit=repo.reverify_dispatch,token_count=lambda *_:100,
       resolve_credential=TenantKeyResolver(repo,cipher,key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True),
       verify_usage=ProductionUsageReviewer(factory('production_usage_reviewer'),key,lambda e:Usage(e.input_tokens,e.output_tokens,12),expected_database=pg.DB),
       allowed_models=frozenset({model}),enabled=True,send_once=fixture_callback)
    if provider=='deepseek':transport=rp.transport(repo,key,factory,pg.DB,synthetic_send)
    common=dict(queue=queue,scope=scope,repo=repo,attempt_connections=factory('role_attempt_runtime'),promotion_connections=factory(role.lower()+'_promotion_writer'),
      private_store=store,expected_database=pg.DB,credential_ref=credential_ref,configuration_sha256=configuration_sha256,model=model,manifest=manifest,content=content,transport=transport)
    if role=='GM':
        worker=build_gm_worker(**common,preclaim=plan,inputs=inputs,private_resolver=gm_private_resolver,
            approved_job_sha=gm_approved_job_sha,approved_authority_sha=gm_approved_authority_sha)
    else:
        worker={'A01':build_a01_source_worker,'A02':build_a02_source_worker,'A14':build_a14_source_worker}[role](**common,plan=new_plan,provider=provider)
    expect('055_'+role+'_actual_worker_ready',worker._ready(),True)
    return worker

def start_review(role,phase,expect):
    """Separate source/test vs independent PASS/queue acceptance factories."""
    from internal.artifacts.postgres import ArtifactAuthority
    from internal.runtime.a02_a14_review import ReviewSources
    from internal.runtime.a01_public_derived import A01ReviewSourceReader
    if role not in ('A01','A02','A14') or phase not in ('EVIDENCE','INDEPENDENT'):
        raise AssertionError('055 review shape')
    label='A01' if role=='A01' else 'A02_A14'
    process=label+'_'+phase+'_REVIEW'
    roles=PROCESS_ROLES[process]
    if os.getenv('SMARTON_055_DISPOSABLE_ONLY')!='yes' or pg.HOST!='127.0.0.1' or pg.PORT!='55432':raise AssertionError('055 fixture only')
    ca=Path(os.environ['ROLE052_TEST_CA']).resolve()
    strict=manifest_roles((pg.ROOT/'deploy/smarton/role-release-049.review.json').read_bytes())
    credentials={r:pg.ROLES[r] for r in roles}
    def connect(r):
        if r not in credentials:raise AssertionError('055 unmounted reviewer role')
        return psycopg.connect(host='127.0.0.1',port=55432,dbname=pg.DB,user=r,password=credentials[r],sslmode='verify-full',sslrootcert=str(ca),connect_timeout=5)
    def factory(r):return lambda:connect(r)
    for r in roles:
        with closing(connect(r)) as db:expect('055_'+role+'_'+phase+'_tls_role_'+r,verify_connection(db,r,pg.DB,strict),True)
    expect('055_'+role+'_'+phase+'_separate_roles',not set(roles)&set(PROCESS_ROLES[role+'_WORKER']) and (('artifact_reviewer' in roles)==(phase=='INDEPENDENT')) and (('artifact_evidence_writer' in roles)==(phase=='EVIDENCE')),True)
    # The ArtifactAuthority calls only the operation-specific factory.
    # Deliberately absent roles are rejecting closures, not borrowed DSNs.
    authority=ArtifactAuthority(*(factory(r) for r in ('artifact_writer','artifact_evidence_writer','artifact_reviewer','artifact_reader')),expected_database=pg.DB)
    source=(A01ReviewSourceReader(factory('a01_review_source_reader'),expected_database=pg.DB) if role=='A01'
            else ReviewSources(factory('a02a14_review_reader'),expected_database=pg.DB))
    queue=PostgresQueue.for_reviewer(factory('queue_reviewer')) if phase=='INDEPENDENT' else None
    if queue is not None:
        expect('055_'+role+'_review_queue_ready',queue.ready(),True)
        try:
            with queue._tx('Lale',review=False):raise AssertionError('worker credential unexpectedly available')
        except QueueStorageError as e:expect('055_'+role+'_review_claim_denied',str(e),'runtime_unavailable')
        else:raise AssertionError('runtime path accepted')
    return source,authority,queue
