"""Disposable-only worker container entry; never packaged in production."""
import json,os,re,time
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
    started=time.monotonic();phases={};query_stats={}
    plan,cfg=load_mount()
    expect(plan.process in ('A01_WORKER','A02_WORKER','A14_WORKER','GM_WORKER') and plan.database=='smarton_w07_service')
    expect(all(c['host']=='role057-pg16' and c.get('port','5432')=='5432' for c in cfg.values()))
    role=plan.process.split('_')[0]
    strict=manifest_roles(Path('/app/deploy/smarton/role-release-049.review.json').read_bytes())
    warm=os.getenv('SMARTON_065_WARM_GM_FIXTURE')=='yes'
    expect(not warm or role=='GM')
    class TimedConnection(psycopg.Connection):
        def execute(self,query,params=None,*,prepare=None,binary=False):
            t=time.monotonic()
            try:return super().execute(query,params,prepare=prepare,binary=binary)
            finally:
                if role=='GM':
                    names=re.findall(r'snapshot_v1\.([a-z0-9_]+)\(',query) if type(query)is str else []
                    name=names[0] if names else 'other'
                    item=query_stats.setdefault(name,[0,0]);item[0]+=1;item[1]+=round((time.monotonic()-t)*1000)
    def connect(r):return TimedConnection.connect(**cfg[r],autocommit=False)
    def factory(r):
        expect(r in cfg)
        return lambda:connect(r)
    expect(verify_roles(plan,connect,strict))
    phases['verified_roles_ms']=round((time.monotonic()-started)*1000)
    expect('queue_reviewer' not in cfg and not any('hold_writer' in r for r in cfg))
    inp=Path('/fixture-input')
    original_spec=read_secret(inp/'fixture.json',65536)
    spec=json.loads(original_spec)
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
    if warm:
        expect(spec['mode']=='tick' and spec['expectedPayload'] is None and g['authority'] is None)
        expect(all(private_resolver(k,d) is not None for k,d in allowed))
        phases['warm_preflight_ms']=round((time.monotonic()-started)*1000)
        print(json.dumps({'fixtureWarmReady':True,'actualTlsRoles':len(cfg),'noExecution':True}),flush=True)
        end=time.monotonic()+35
        binding=inp/'binding.json'
        while not binding.exists() and time.monotonic()<end:time.sleep(.02)
        expect(binding.is_file() and read_secret(inp/'fixture.json',65536)==original_spec)
        sealed=json.loads(read_secret(binding,4096))
        expect(type(sealed)is dict and set(sealed)=={'authority','payload'} and all(type(v)is str and re.fullmatch('[a-f0-9]{64}',v) for v in sealed.values()))
        expect({x.name for x in inp.iterdir()}=={'fixture.json','sources','binding.json'})
        g['authority']=sealed['authority'];spec['expectedPayload']=sealed['payload']
        phases['sealed_binding_ms']=round((time.monotonic()-started)*1000)
    active_started=time.monotonic()
    expect(model=='gpt-approved-test' or (isinstance(model,str) and model.startswith('gpt-')))
    def fixture_send(body,credential,timeout):
        expect(credential=='sk-synthetic-never-sent-a01' and h(body)==spec['expectedPayload'])
        expect(not calls);calls.append(h(body))
        phases['synthetic_callback_active_ms']=round((time.monotonic()-active_started)*1000)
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
            phases['worker_tick_start_active_ms']=round((time.monotonic()-active_started)*1000)
            result=worker.tick()
            phases['worker_tick_end_active_ms']=round((time.monotonic()-active_started)*1000)
            files=[p for p in store.path.iterdir() if p.is_file() and not p.name.startswith('.')]
            output=h(files[0].read_bytes()) if len(files)==1 else None
            print(json.dumps({'tick':result.value,'outputSHA256':output,'callbackPayloads':calls,'actualTlsRoles':len(cfg),'reviewDenied':True,'syntheticCallbacks':len(calls),'externalProviderCalls':0,'fixtureTiming':{'phases':phases,'topSqlMs':sorted(query_stats.items(),key=lambda x:-x[1][1])[:12]} if role=='GM' else {}}),flush=True)
    finally:store.close()
if __name__=='__main__':
    try:main()
    except Exception as exc:
        from internal.runtime.role_process_preflight import StartupBlocked
        print(json.dumps({'fixtureFailure':type(exc).__name__,'fixedReason':str(exc) if type(exc)is StartupBlocked else 'fixture_invariant_or_dependency'}),flush=True)
        raise SystemExit(78) from None
