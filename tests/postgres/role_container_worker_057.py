"""Disposable-only worker container entry; never packaged in production."""
import json,os
from pathlib import Path
from hashlib import sha256
from internal.runtime.role_process_preflight import load_mount,manifest_roles,verify_roles,PROCESS_ROLES
from internal.runtime.worker_authority import read_secret,PrivateDraftStore,_reviewed
from internal.runtime.worker import Tick
from internal.runtime.a01_worker import build_a01_source_worker
from internal.runtime.a02_worker import build_a02_source_worker
from internal.runtime.a14_worker import build_a14_source_worker
from internal.runtime.gm_worker import build_gm_worker
from internal.runtime.a01_source_plan import A01SourcePlan
from internal.runtime.a02_source_plan import A02SourcePlan
from internal.runtime.a14_source_plan import A14SourcePlan
from internal.runtime.gm_preclaim import GMScopedProof
from internal.runtime.gm_input_repository import GMInputRepository
from internal.queue.postgres import PostgresQueue,QueueStorageError
from internal.skills.role_execution import ExecutionKey
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.role_attempts import RoleAttemptRepository,_digest
from internal.skills.openai_transport import OpenAIResponsesTransport
from internal.skills.production_receipt import ProductionUsageReviewer
from internal.skills.model_output import Usage
from internal.vault.customer_keys import TenantKeyResolver,ProviderMode,VaultCipher
import psycopg
def expect(x):
    if not x:raise AssertionError('fixture invariant')
def h(raw):return sha256(raw).hexdigest()
def main():
    expect(os.getenv('SMARTON_057_DISPOSABLE_ONLY')=='yes')
    plan,cfg=load_mount()
    expect(plan.process in ('A01_WORKER','A02_WORKER','A14_WORKER','GM_WORKER') and plan.database=='smarton_w07_service')
    expect(all(c['host']=='role057-pg16' and c.get('port','5432')=='5432' for c in cfg.values()))
    role=plan.process.split('_')[0]
    strict=manifest_roles(Path('/app/deploy/smarton/role-release-049.review.json').read_bytes())
    def connect(r):return psycopg.connect(**cfg[r],autocommit=False)
    def factory(r):
        expect(r in cfg)
        return lambda:connect(r)
    expect(verify_roles(plan,connect,strict))
    expect('queue_reviewer' not in cfg and not any('hold_writer' in r for r in cfg))
    inp=Path('/fixture-input')
    spec=json.loads(read_secret(inp/'fixture.json',65536))
    expect(set(spec)=={'mode','role','refs','scopeGeneration','credentialRef','configuration','model','expectedPayload','reply','responseId','gm'})
    expect(spec['role']==role and spec['scopeGeneration']==plan.scope_generation and spec['mode'] in ('ready','tick'))
    key=ExecutionKey(plan.scope.tenant,plan.scope.subject,plan.job,plan.scope.actor,plan.generation)
    job=RoleJob(key.tenant,tuple(ArtifactInput(**r) for r in spec['refs']),(),key.worker_actor)
    expect(_digest(job)==plan.role_job_sha)
    queue=PostgresQueue.for_worker(factory('queue_runtime'))
    # Real queue runtime-only readiness. Review path cannot open a DB.
    try:
        with queue._tx(key.tenant,review=True):raise AssertionError('review path')
    except QueueStorageError as exc:expect(str(exc)=='review_unavailable')
    else:raise AssertionError('review open')
    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,lambda _:job,expected_database=plan.database,production_mode=True)
    if role=='A01':
        source=A01SourcePlan(key=key,job=job,scope_id=plan.scope_grant,scope_generation=plan.scope_generation,
            planned_connections=factory('a01_plan_reader'),running_connections=factory('a01_source_reader'),expected_database=plan.database)
    elif role=='A02':
        source=A02SourcePlan(key=key,job=job,scope_id=plan.scope_grant,scope_generation=plan.scope_generation,
            planned_connections=factory('a02_plan_reader'),typed_connections=factory('a02_source_reader'),
            derived_connections=factory('a01_derived_reader'),expected_database=plan.database)
    elif role=='A14':
        source=A14SourcePlan(key=key,job=job,scope_id=plan.scope_grant,scope_generation=plan.scope_generation,
            planned_connections=factory('a14_plan_reader'),running_connections=factory('a14_worker_reader'),expected_database=plan.database)
    else:
        g=spec['gm']
        expect(set(g)=={'seal','tuple','expires','authority','sources'})
        source=GMScopedProof(key,plan.scope_grant,'PLANNED',g['seal'],g['tuple'],g['expires'])
        inputs=GMInputRepository(factory('gm_input_reader'),expected_database=plan.database)
        # Exact four immutable input artifacts only, no broad private store.
        allowed={(ExecutionKey(**r['key']),r['digest']):r['file'] for r in g['sources']}
        expect(len(allowed)==4)
        expect(set(x.name for x in (inp/'sources').iterdir())==set(allowed.values()))
        def private_resolver(k,d):
            name=allowed.get((k,d))
            if name is None:return None
            expect(name==h(json.dumps([k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation,d],sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii'))+'.json')
            raw=read_secret(inp/'sources'/name,65536)
            return raw if h(raw)==d else None
    if role!='GM':expect(spec['gm'] is None and set(x.name for x in inp.iterdir())=={'fixture.json'})
    else:expect(set(x.name for x in inp.iterdir())=={'fixture.json','sources'})
    model=spec['model'];calls=[]
    expect(model=='gpt-approved-test' or (isinstance(model,str) and model.startswith('gpt-')))
    def fixture_send(body,credential,timeout):
        expect(credential=='sk-synthetic-never-sent-a01' and h(body)==spec['expectedPayload'])
        expect(not calls);calls.append(h(body))
        return json.dumps({'id':spec['responseId'],'status':'completed','model':model,'output':[{'type':'message','role':'assistant','status':'completed','content':[{'type':'output_text','text':json.dumps(spec['reply'])}]}],'usage':{'input_tokens':10,'output_tokens':5}}).encode()
    cipher=VaultCipher(lambda _:b'z'*32,'fixture-v1')
    transport=OpenAIResponsesTransport(consume_permit=repo.consume_dispatch,reverify_permit=repo.reverify_dispatch,token_count=lambda *_:100,
       resolve_credential=TenantKeyResolver(repo,cipher,key,mode=ProviderMode.CUSTOMER_API_KEY,delivery_authorized=True),
       verify_usage=ProductionUsageReviewer(factory('production_usage_reviewer'),key,lambda e:Usage(e.input_tokens,e.output_tokens,12),expected_database=plan.database),
       allowed_models=frozenset({model}),enabled=True,send_once=fixture_send)
    manifest,content=_reviewed();store=PrivateDraftStore('/fixture-output')
    try:
        common=dict(queue=queue,scope=plan.scope,repo=repo,attempt_connections=factory('role_attempt_runtime'),promotion_connections=factory(role.lower()+'_promotion_writer'),
          private_store=store,expected_database=plan.database,credential_ref=spec['credentialRef'],configuration_sha256=spec['configuration'],model=model,manifest=manifest,content=content,transport=transport)
        if role=='GM':
            worker=build_gm_worker(**common,preclaim=source,inputs=inputs,private_resolver=private_resolver,
                approved_job_sha=plan.role_job_sha,approved_authority_sha=g['authority'])
        else:worker={'A01':build_a01_source_worker,'A02':build_a02_source_worker,'A14':build_a14_source_worker}[role](**common,plan=source)
        if spec['mode']=='ready':
            ready=worker._ready() and queue.ready()
            expect(not calls)
            print(json.dumps({'ready':ready,'actualTlsRoles':len(cfg),'reviewDenied':True,'syntheticCallbacks':0,'externalProviderCalls':0}),flush=True)
        else:
            result=worker.tick()
            files=[p for p in store.path.iterdir() if p.is_file() and not p.name.startswith('.')]
            output=h(files[0].read_bytes()) if len(files)==1 else None
            print(json.dumps({'tick':result.value,'outputSHA256':output,'callbackPayloads':calls,'actualTlsRoles':len(cfg),'reviewDenied':True,'syntheticCallbacks':len(calls),'externalProviderCalls':0}),flush=True)
    finally:store.close()
if __name__=='__main__':
    try:main()
    except Exception as exc:
        from internal.runtime.role_process_preflight import StartupBlocked
        print(json.dumps({'fixtureFailure':type(exc).__name__,'fixedReason':str(exc) if type(exc)is StartupBlocked else 'fixture_invariant_or_dependency'}),flush=True)
        raise SystemExit(78) from None
