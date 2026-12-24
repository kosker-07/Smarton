"""Separate GM strategy process: one fixed job, one provider, one attempt.

Proposal, disabled by default and not part of any release. A13 keeps its own
process (worker_launch). Every input is a root-owned immutable secret mount;
nothing is taken from a browser, a model or a module name in the environment.
The owner's authorization names one provider. Only that provider's key is mounted
and only its transport is built; there is no fallback to the other one.
"""
import json,os,re,signal,sys,time
from hashlib import sha256
from pathlib import Path
from threading import Event

ROOT=Path('/run/secrets')
AUTHORIZATION='smarton-gm-authorization'
DRAFTS=Path('/var/lib/smarton/private-drafts')
MANIFEST=Path(__file__).resolve().parents[2]/'deploy/smarton/role-release-049.review.json'
PROVIDERS={'openai':re.compile(r'gpt-(?!fixture)[A-Za-z0-9][A-Za-z0-9._-]{0,71}',re.ASCII),'deepseek':re.compile('deepseek-flash')}
REFS={'openai':r'ref-[A-Za-z0-9_-]{1,90}','deepseek':'deepseek-ref-[a-f0-9]{32}'}
_FIELDS={'provider','model','job','scopeGrant','roleJobSHA256','authoritySHA256','payloadSHA256','configurationSHA256','credentialRef',
    'approvedInputTokens','maxOutputTokens','inputRate','outputRate','capMicroUSD','expiresAt'}
class GMUnavailable(RuntimeError):
    """Fixed codes only."""

def _need(ok,code):
    if not ok:raise GMUnavailable(code)

def _authorization(raw,plan,now):
    from internal.runtime.role_process_preflight import parse
    d=parse(raw)
    _need(type(d) is dict and type(d.get('provider')) is str,'authorization shape')
    _need(d['provider'] in PROVIDERS,'provider not composed')
    digests=('tokenizerSHA256','pricingSHA256') if d['provider']=='deepseek' else ()
    _need(set(d)==_FIELDS|set(digests),'authorization shape')
    _need(type(d['model']) is str and PROVIDERS[d['provider']].fullmatch(d['model']),'model')
    _need((d['job'],d['scopeGrant'],d['roleJobSHA256'])==(plan.job,plan.scope_grant,plan.role_job_sha),'authorization job')
    _need(all(type(d[k]) is str and re.fullmatch('[a-f0-9]{64}',d[k]) for k in ('authoritySHA256','payloadSHA256','configurationSHA256',*digests)),'authorization digest')
    _need(type(d['credentialRef']) is str and re.fullmatch(REFS[d['provider']],d['credentialRef']),'credential reference')
    _need(all(type(d[k]) is int and 1<=d[k]<=hi for k,hi in (('approvedInputTokens',1_048_576 if digests else 100000),('maxOutputTokens',100000),('inputRate',10**12),('outputRate',10**12),('capMicroUSD',10**12))),'limits')
    if digests:
        from internal.skills.deepseek_strategy_transport import INPUT_RATE,OUTPUT_RATE,CONTEXT_TOKENS
        # No tokenizer runs here, so the reservation covers all the provider can count.
        _need((d['inputRate'],d['outputRate'])==(INPUT_RATE,OUTPUT_RATE) and d['maxOutputTokens']<=4096 and d['approvedInputTokens']==CONTEXT_TOKENS,'limits')
    _need(type(d['expiresAt']) is int and now<d['expiresAt'],'authorization expired')
    _need((d['approvedInputTokens']*d['inputRate']+d['maxOutputTokens']*d['outputRate']+999999)//1000000<=d['capMicroUSD'],'cost ceiling')
    return d

def create_gm_worker(stop):
    """Returns the worker and the end of its one authorization."""
    _need(os.environ.get('SMARTON_GM_WORKER_ENABLE')=='authorized','disabled')
    _need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_')) or k.lower().endswith('_proxy') or k in ('PYTHONPATH','PYTHONHOME','PYTHONUSERBASE','PYTHONPLATLIBDIR','PYTHONPYCACHEPREFIX','PYTHONSTARTUP','SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ),'ambient authority')
    from internal.runtime import role_process_preflight as pre
    from internal.runtime.worker_authority import read_secret,PrivateDraftStore,_reviewed
    from internal.vault.customer_keys import load_delivery_configuration,load_master_key,VaultCipher,TenantKeyResolver
    vault=load_delivery_configuration(os.environ)
    _need(vault.customer_key_enabled,'customer key delivery')
    plan=pre.read_plan(read_secret(ROOT/pre.PLAN,16384))
    _need(plan.process=='GM_WORKER','process')
    raw=read_secret(ROOT/AUTHORIZATION,16384);d=_authorization(raw,plan,time.time())
    deepseek=d['provider']=='deepseek'
    # Exactly one master key: the other provider's key is not even readable here.
    mounted=pre.inventory('GM_WORKER')|{AUTHORIZATION,('smarton-deepseek-vault-master-' if deepseek else 'smarton-vault-master-')+vault.encryption_key_version}
    _need(frozenset(x.name for x in ROOT.iterdir())==mounted,'secret inventory')
    from internal.vault.deepseek_keys import load_deepseek_master_key,DeepSeekCipher,DeepSeekKeyResolver
    (load_deepseek_master_key if deepseek else load_master_key)(vault.encryption_key_version)
    read_secret(ROOT/pre.CA,65536)
    roles=pre.PROCESS_ROLES['GM_WORKER']
    config={r:pre.parse_dsn(read_secret(ROOT/pre.dsn_name(r),4096),r,plan.database) for r in roles}
    _need(len({(c['host'],c.get('port','5432')) for c in config.values()})==1 and len({c['password'] for c in config.values()})==len(roles),'database configuration')
    import psycopg
    kept={}
    class Kept(psycopg.Connection):
        # The authority functions take ~0.3 s to plan on a new connection and run
        # about ninety times. Keeping one idle connection per role keeps the plans;
        # every check still runs, in its own transaction, against current rows.
        def close(self):
            idle=not self.closed and self.info.transaction_status==psycopg.pq.TransactionStatus.IDLE
            if idle and self.info.user not in kept:kept[self.info.user]=self
            else:super().close()
    def factory(role):
        def connect():
            db=kept.pop(role,None)
            if db is None:return Kept.connect(**config[role],autocommit=False)
            # A kept session proves nothing about today: same identity, role still
            # allowed to log in and connect, no setting or temporary object left.
            # A changed password is not visible here; the process lives one grant.
            try:
                db.execute('RESET ALL')
                ok=db.execute("""SELECT session_user=%s AND current_user=%s AND current_database()=%s AND pg_my_temp_schema()=0 AND r.rolcanlogin
                    AND (r.rolvaliduntil IS NULL OR r.rolvaliduntil>clock_timestamp()) AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)
                    AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                    AND has_database_privilege(r.oid,current_database(),'CONNECT') FROM pg_catalog.pg_roles r WHERE r.rolname=session_user""",(role,role,plan.database)).fetchone()==(True,)
                db.commit()
            except Exception:ok=False
            if ok:return db
            psycopg.Connection.close(db)
            raise GMUnavailable('database session')
        return connect
    pre.verify_roles(plan,lambda role:factory(role)(),pre.manifest_roles(MANIFEST.read_bytes()))
    from internal.queue.postgres import PostgresQueue
    from internal.runtime.gm_input_bundle import bind_gm_sources
    from internal.runtime.gm_input_repository import GMInputRepository
    from internal.runtime.gm_worker import build_gm_worker
    from internal.skills.model_output import Usage
    from internal.skills.openai_transport import OpenAIResponsesTransport
    from internal.skills.deepseek_strategy_transport import DeepSeekStrategyTransport,TokenCountEvidence
    from internal.skills.production_receipt import ProductionUsageReviewer
    from internal.skills.role_attempts import RoleAttemptRepository,_digest
    from internal.skills.role_execution import ExecutionKey
    scope=plan.scope;key=ExecutionKey(scope.tenant,scope.subject,plan.job,scope.actor,plan.generation)
    store=PrivateDraftStore(DRAFTS)
    def private(k,digest):return (store.path/store._name(k,digest)).read_bytes() if store.contains(k,digest) else None
    inputs=GMInputRepository(factory('gm_input_reader'),expected_database=plan.database)
    planned=inputs.proof(key,plan.scope_grant,'PLANNED')
    _need(planned is not None,'no planned GM job')
    job=[]
    def role_job(k):
        # Metadata only, pinned by the approved digest, so one build is enough.
        # build_gm_worker still re-reads all six sources before every step.
        if k!=key:return None
        if not job:
            bound=bind_gm_sources(k,plan.scope_grant,inputs.resolve,private,clock=time.time,provider=d['provider'])
            if bound is None or _digest(bound.role_job)!=plan.role_job_sha:return None
            job.append(bound.role_job)
        return job[0]
    repo=RoleAttemptRepository(factory('role_attempt_runtime'),key,role_job,expected_database=plan.database,production_mode=True,provider_mode=d['provider'])
    def current():return not stop.is_set() and time.time()<d['expiresAt'] and read_secret(ROOT/AUTHORIZATION,16384)==raw
    def exact(permit):
        if deepseek:return permit if permit is not None and current() and (permit.model,permit.configuration_sha256,permit.credential_ref,permit.approved_input_tokens,
            permit.owner_cap_microusd,permit.tokenizer_sha256,permit.pricing_sha256)==(d['model'],d['configurationSHA256'],d['credentialRef'],d['approvedInputTokens'],d['capMicroUSD'],d['tokenizerSHA256'],d['pricingSHA256']) else None
        return permit if permit is not None and current() and (permit.model,permit.configuration_sha256,permit.credential_ref,permit.approved_input_tokens,permit.input_rate_microusd_per_million,
            permit.output_rate_microusd_per_million,permit.owner_cap_microusd)==(d['model'],d['configurationSHA256'],d['credentialRef'],d['approvedInputTokens'],d['inputRate'],d['outputRate'],d['capMicroUSD']) else None
    def tokens(body,model,configuration):
        # The approved number is not believed: a token of a byte-level tokenizer
        # covers at least one byte, so the exact body has no more tokens than bytes.
        # This bounds what we send, not what the provider may add (hidden framing,
        # reasoning). A reported usage above the approval stays UNKNOWN, hold kept.
        _need((sha256(body).hexdigest(),model,configuration)==(d['payloadSHA256'],d['model'],d['configurationSHA256']),'payload')
        return TokenCountEvidence(d['payloadSHA256'],configuration,'',len(body),'BYTE_BOUND') if deepseek else len(body)
    def cost(e):
        if (e.configuration_sha256,e.payload_sha256,e.model)!=(d['configurationSHA256'],d['payloadSHA256'],d['model']):return None
        value=(e.input_tokens*d['inputRate']+e.output_tokens*d['outputRate']+999999)//1000000
        return Usage(e.input_tokens,e.output_tokens,value) if value<=d['capMicroUSD'] else None
    consume=lambda req,digest:exact(repo.consume_dispatch(req,digest)) if current() and digest==d['payloadSHA256'] and req.max_output_tokens==d['maxOutputTokens'] else None
    reverify=lambda req,digest:exact(repo.reverify_dispatch(req,digest))
    if deepseek:transport=DeepSeekStrategyTransport(consume_permit=consume,reverify_permit=reverify,token_count=tokens,
        resolve_credential=DeepSeekKeyResolver(repo,DeepSeekCipher(load_deepseek_master_key,vault.encryption_key_version),enabled=vault.delivery_authorized),
        verify_usage=ProductionUsageReviewer(factory('production_usage_reviewer'),key,cost,expected_database=plan.database,provider_mode='deepseek',provider_marker=True),enabled=True)
    else:transport=OpenAIResponsesTransport(consume_permit=consume,reverify_permit=reverify,token_count=tokens,
        resolve_credential=TenantKeyResolver(repo,VaultCipher(load_master_key,vault.encryption_key_version),key,mode=vault.mode,delivery_authorized=vault.delivery_authorized),
        verify_usage=ProductionUsageReviewer(factory('production_usage_reviewer'),key,cost,expected_database=plan.database),
        allowed_models=frozenset({d['model']}),enabled=True)
    manifest,content=_reviewed()
    worker=build_gm_worker(queue=PostgresQueue.for_worker(factory('queue_runtime')),scope=scope,preclaim=planned,inputs=inputs,private_resolver=private,repo=repo,
        attempt_connections=factory('role_attempt_runtime'),promotion_connections=factory('gm_promotion_writer'),private_store=store,expected_database=plan.database,
        credential_ref=d['credentialRef'],configuration_sha256=d['configurationSHA256'],model=d['model'],manifest=manifest,content=content,transport=transport,
        approved_job_sha=plan.role_job_sha,approved_authority_sha=d['authoritySHA256'],provider=d['provider'])
    return worker,d['expiresAt']

def main():
    stop=Event()
    signal.signal(signal.SIGTERM,lambda *_:stop.set());signal.signal(signal.SIGINT,lambda *_:stop.set())
    try:worker,deadline=create_gm_worker(stop)
    except GMUnavailable as reason:
        print('gm worker: HOLD ('+str(reason)+')',flush=True);return 78
    except Exception:
        print('gm worker: HOLD (configuration or authority unavailable)',flush=True);return 78
    from internal.runtime.worker import Tick
    while not stop.is_set():
        result=worker.tick()
        if result is Tick.REVIEW_PENDING:
            print('gm worker: draft waiting for review',flush=True);return 0
        if result is not Tick.IDLE:
            print('gm worker: HOLD (unconfirmed work, no retry)',flush=True);return 78
        if time.time()>=deadline:
            print('gm worker: HOLD (authorization ended without work)',flush=True);return 78
        stop.wait(max(0,min(5,deadline-time.time())))
    print('gm worker: stopped before work',flush=True);return 78

if __name__=='__main__':sys.exit(main())
