"""Test-only driver: real worker tick in isolated root-owned role mounts."""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import time
import json,os,re,secrets,subprocess,tempfile
import w07_service_harness as pg
from internal.runtime.role_process_preflight import PROCESS_ROLES,PLAN,CA,REVIEW_MANIFEST_SHA,dsn_name,inventory
from internal.runtime.worker import Tick
from internal.skills.role_attempts import _digest
from internal.skills.role_execution import ExecutionKey
def h(raw):return sha256(raw).hexdigest()
def command(args,*,check=True):
    r=subprocess.run(args,capture_output=True,timeout=60)
    if check and r.returncode:raise AssertionError('fixture command failed:'+args[0]+':'+args[1])
    return r
def secure_write(target,raw,runner):
    with tempfile.NamedTemporaryFile(dir=runner,prefix='role057-input-') as f:
        f.write(raw);f.flush()
        command(['sudo','install','-o','root','-g','65534','-m','0440',f.name,str(target)])
    if command(['sudo','stat','-c','%u:%g:%a',str(target)]).stdout.strip()!=b'0:65534:440':raise AssertionError('fixture secret ownership')
class IsolatedWorker:
    def __init__(self,role,*,scope,plan,store,model,credential_ref,configuration_sha256,reply,response_id,expected_payload,calls,expect,
                 gm_approved_authority_sha=None,gm_role_job=None,gm_source_items=None,defer_gm_authority=False):
        if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.getenv('SMARTON_057_DISPOSABLE_ONLY'))!=('127.0.0.1','55432','smarton_ci','shared_role_union_disposable_test_only','yes'):raise AssertionError('fixture only')
        if defer_gm_authority and (role!='GM' or os.getenv('SMARTON_065_FULL_CHAIN_DISPOSABLE_ONLY')!='yes' or gm_approved_authority_sha is not None or expected_payload is not None):raise AssertionError('fixture GM preparation only')
        self._gm_unbound=defer_gm_authority is True
        self.role=role;self.process=role+'_WORKER';self.key=plan.key;self.store=store;self.calls=calls;self.expect=expect;self.run=0
        self.runner=Path(os.environ['RUNNER_TEMP']).resolve()
        expect('057_'+role+'_actual_internal_network',json.loads(command(['docker','network','inspect','role057-internal']).stdout)[0]['Internal'],True)
        mounts=Path(os.environ['ROLE057_MOUNTS']).resolve()
        if mounts.parent!=self.runner or mounts.name!='role057-mounts':raise AssertionError('fixture mount root')
        self.root=mounts/(role.lower()+'-'+secrets.token_hex(8));self.root.mkdir(mode=0o700)
        self.secrets=self.root/'secrets';self.inp=self.root/'input';self.out=self.root/'output'
        for p in (self.secrets,self.inp):command(['sudo','install','-d','-o','root','-g','65534','-m','0750',str(p)])
        command(['sudo','install','-d','-o','65534','-g','65534','-m','0700',str(self.out)])
        if role=='GM':
            job=gm_role_job
            grant=plan.scope_grant_id;scope_generation=1
            sources=[]
            folder=self.inp/'sources';command(['sudo','install','-d','-o','root','-g','65534','-m','0750',str(folder)])
            for k,d,raw in gm_source_items:
                if h(raw)!=d:raise AssertionError('GM exact fixture source')
                name=store._name(k,d)
                secure_write(folder/name,raw,self.runner)
                sources.append({'key':asdict(k),'digest':d,'file':name})
            if len(sources)!=4:raise AssertionError('GM four predecessor artifacts')
            gm={'seal':plan.seal_sha256,'tuple':plan.source_tuple_sha256,'expires':plan.expires_at,'authority':gm_approved_authority_sha,'sources':sources}
        else:
            job=plan.job;grant=plan.scope_id;scope_generation=plan.scope_generation;gm=None
        if job.handoffs:raise AssertionError('fixture has no next handoffs')
        doc={'process':self.process,'tenant':scope.tenant,'subject':scope.subject,'actor':scope.actor,'database':pg.DB,
            'job':self.key.job_id,'generation':self.key.lease_generation,'scopeGrant':grant,'scopeGeneration':scope_generation,
            'roleJobSHA256':_digest(job),'sourceManifestSHA256':REVIEW_MANIFEST_SHA}
        secure_write(self.secrets/PLAN,json.dumps(doc,separators=(',',':')).encode(),self.runner)
        secure_write(self.secrets/CA,Path(os.environ['ROLE057_CA']).read_bytes(),self.runner)
        roles=PROCESS_ROLES[self.process]
        for r in roles:
            password=pg.ROLES[r]
            if len(password)<32:raise AssertionError('fixture password length')
            value=f'host=role057-pg16 port=5432 dbname={pg.DB} user={r} password={password} sslmode=verify-full sslrootcert=/run/secrets/{CA} connect_timeout=3'
            secure_write(self.secrets/dsn_name(r),value.encode(),self.runner)
        expect('057_'+role+'_exact_secret_set',set(command(['sudo','ls','-A',str(self.secrets)]).stdout.decode().splitlines()),inventory(self.process))
        self.spec={'role':role,'refs':[asdict(r) for r in job.inputs],'scopeGeneration':scope_generation,'credentialRef':credential_ref,'configuration':configuration_sha256,
            'model':model,'expectedPayload':expected_payload,'reply':reply,'responseId':response_id,'gm':gm}
        self._warm_id=None
        if self._gm_unbound:self._warm_start()
    def _warm_start(self):
        # Same exact least-role container and immutable mounts, started
        # before any timed grant exists. Only preflight can run until
        # the once-written, root-owned binding appears.
        secure_write(self.inp/'fixture.json',json.dumps({**self.spec,'mode':'tick'},separators=(',',':'),allow_nan=False).encode(),self.runner)
        label='057_GM_tick_1'
        cid=command(['docker','create','--label','smarton.fixture=065-warm','--network','role057-internal','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
          '--pids-limit','64','--memory','256m','--user','65534:65534','--env','SMARTON_057_DISPOSABLE_ONLY=yes','--env','SMARTON_065_WARM_GM_FIXTURE=yes',
          '--mount',f'type=bind,source={self.secrets},target=/run/secrets,readonly',
          '--mount',f'type=bind,source={self.inp},target=/fixture-input,readonly',
          '--mount',f'type=bind,source={self.out},target=/fixture-output','role057-worker-fixture']).stdout.decode().strip()
        if not re.fullmatch('[a-f0-9]{64}',cid):raise AssertionError('fixture container id')
        try:
            info=json.loads(command(['docker','inspect',cid]).stdout)[0];hc=info['HostConfig']
            self.expect(label+'_nonroot_internal_readonly',(info['Config']['User'],hc['NetworkMode'],hc['ReadonlyRootfs'],hc['CapDrop']),('65534:65534','role057-internal',True,['ALL']))
            self.expect(label+'_no_new_privileges',any(x.startswith('no-new-privileges') for x in hc['SecurityOpt']),True)
            self.expect(label+'_exact_mounts',sorted((m['Destination'],m['RW'],m['Source']) for m in info['Mounts']),sorted([('/run/secrets',False,str(self.secrets)),('/fixture-input',False,str(self.inp)),('/fixture-output',True,str(self.out))]))
            command(['docker','start',cid])
            end=time.monotonic()+20
            ready=None
            while time.monotonic()<end:
                logs=command(['docker','logs',cid],check=False).stdout.decode().strip()
                if logs:
                    ready=json.loads(logs.splitlines()[0]);break
                time.sleep(.05)
            self.expect('065_GM_warm_exact_tls_before_grant',ready,{'fixtureWarmReady':True,'actualTlsRoles':len(PROCESS_ROLES[self.process]),'noExecution':True})
            self._warm_id=cid
        except BaseException:
            command(['docker','rm','-f',cid],check=False);raise
    def _warm_result(self):
        cid=self._warm_id;self._warm_id=None
        try:
            command(['docker','wait',cid])
            state=json.loads(command(['docker','inspect',cid]).stdout)[0]['State']
            log=command(['docker','logs',cid]).stdout.decode().strip().splitlines()
            if state['ExitCode']!=0 or len(log)!=2:
                print(json.dumps({'fixture_child_failed':'065_warm_GM','exitCode':state['ExitCode'],'logLines':len(log)}),flush=True)
                raise AssertionError('065 warm GM execution failed')
            data=json.loads(log[-1]);label='057_GM_tick_1'
            self.expect(label+'_tls_roles',data['actualTlsRoles'],len(PROCESS_ROLES[self.process]))
            self.expect(label+'_no_external_and_review_denied',(data['externalProviderCalls'],data['reviewDenied']),(0,True))
            print(json.dumps({'fixture_GM_phase_timing':data.get('fixtureTiming',{})}),flush=True)
            return data
        finally:
            command(['docker','rm','-f',cid],check=False)
            command(['sudo','rm','-f',str(self.inp/'binding.json')])
    def bind_exact_gm_request(self,authority_sha,payload_sha):
        if not self._gm_unbound or self.role!='GM' or self.run!=0 or self.spec['gm']['authority'] is not None or self.spec['expectedPayload'] is not None:raise AssertionError('fixture GM binding state')
        if not all(type(x)is str and re.fullmatch('[a-f0-9]{64}',x) for x in (authority_sha,payload_sha)):raise AssertionError('fixture exact SHA')
        self.spec['gm']['authority']=authority_sha
        self.spec['expectedPayload']=payload_sha
        if self._warm_id is None:raise AssertionError('fixture warm GM missing')
        if any(command(['sudo','test','-e',str(self.inp/name)],check=False).returncode==0 for name in ('binding.json','binding.pending')):raise AssertionError('fixture once binding')
        secure_write(self.inp/'binding.pending',json.dumps({'authority':authority_sha,'payload':payload_sha},separators=(',',':')).encode(),self.runner)
        command(['sudo','mv',str(self.inp/'binding.pending'),str(self.inp/'binding.json')])
        self._gm_unbound=False
    def _process(self,mode):
        if self._gm_unbound:raise AssertionError('fixture GM cannot execute before exact grant binding')
        self.run+=1
        if self._warm_id is not None:
            if self.run!=1 or mode!='tick':raise AssertionError('fixture warm first tick only')
            return self._warm_result()
        secure_write(self.inp/'fixture.json',json.dumps({**self.spec,'mode':mode},separators=(',',':'),allow_nan=False).encode(),self.runner)
        label='057_'+self.role+'_'+mode+'_'+str(self.run)
        cid=command(['docker','create','--network','role057-internal','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
          '--pids-limit','64','--memory','256m','--user','65534:65534','--env','SMARTON_057_DISPOSABLE_ONLY=yes',
          '--mount',f'type=bind,source={self.secrets},target=/run/secrets,readonly',
          '--mount',f'type=bind,source={self.inp},target=/fixture-input,readonly',
          '--mount',f'type=bind,source={self.out},target=/fixture-output','role057-worker-fixture']).stdout.decode().strip()
        if not re.fullmatch('[a-f0-9]{64}',cid):raise AssertionError('fixture container id')
        try:
            info=json.loads(command(['docker','inspect',cid]).stdout)[0];hc=info['HostConfig']
            self.expect(label+'_nonroot_internal_readonly',(info['Config']['User'],hc['NetworkMode'],hc['ReadonlyRootfs'],hc['CapDrop']),('65534:65534','role057-internal',True,['ALL']))
            self.expect(label+'_no_new_privileges',any(x.startswith('no-new-privileges') for x in hc['SecurityOpt']),True)
            self.expect(label+'_exact_mounts',sorted((m['Destination'],m['RW'],m['Source']) for m in info['Mounts']),sorted([('/run/secrets',False,str(self.secrets)),('/fixture-input',False,str(self.inp)),('/fixture-output',True,str(self.out))]))
            started=command(['docker','start','-a',cid],check=False)
            state=json.loads(command(['docker','inspect',cid]).stdout)[0]['State']
            if state['ExitCode']!=0:
                print(json.dumps({'fixture_child_failed':label,'exitCode':state['ExitCode'],'diagnostic':started.stdout.decode(errors='replace').strip()[:256],'stderrBytes':len(started.stderr)}),flush=True)
                raise AssertionError(label+'_failed')
            data=json.loads(started.stdout.decode().strip())
            if self.role=='GM':print(json.dumps({'fixture_GM_phase_timing':data.get('fixtureTiming',{})}),flush=True)
            self.expect(label+'_tls_roles',data['actualTlsRoles'],len(PROCESS_ROLES[self.process]))
            self.expect(label+'_no_external_and_review_denied',(data['externalProviderCalls'],data['reviewDenied']),(0,True))
            return data
        finally:command(['docker','rm','-f',cid],check=False)
    def _ready(self):
        data=self._process('ready');self.expect('057_'+self.role+'_ready_no_callback',data['syntheticCallbacks'],0)
        return data['ready']
    def tick(self):
        data=self._process('tick')
        if data['syntheticCallbacks']:
            self.expect('057_'+self.role+'_exactly_one_callback',data['callbackPayloads'],[self.spec['expectedPayload']])
            self.calls.extend(data['callbackPayloads'])
        if data['tick']=='REVIEW_PENDING':
            digest=data['outputSHA256']
            if not re.fullmatch('[a-f0-9]{64}',digest or ''):raise AssertionError('child private output digest')
            name=self.store._name(self.key,digest);path=self.out/name
            raw=command(['sudo','cat',str(path)]).stdout
            self.expect('057_'+self.role+'_exact_private_return',h(raw),digest)
            self.expect('057_'+self.role+'_copy_exact_output',self.store.put(self.key,digest,raw),True)
        return Tick(data['tick'])
def start_container_worker(role,**kwargs):return IsolatedWorker(role,**kwargs)

def isolated_review(role,phase,*,key,actor,parent,raw,proof_sha,expect,target=None,verdict=None):
    """New container per evidence test, independent PASS, and queue accept."""
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.getenv('SMARTON_057_DISPOSABLE_ONLY'))!=('127.0.0.1','55432','smarton_ci','shared_role_union_disposable_test_only','yes'):raise AssertionError('fixture only')
    runner=Path(os.environ['RUNNER_TEMP']).resolve();mounts=Path(os.environ['ROLE057_MOUNTS']).resolve()
    if mounts.parent!=runner or mounts.name!='role057-mounts' or role not in ('A01','A02','A14') or phase not in ('evidence','review','accept'):raise AssertionError('fixture boundary')
    process=('A01' if role=='A01' else 'A02_A14')+('_EVIDENCE_REVIEW' if phase=='evidence' else '_INDEPENDENT_REVIEW')
    roles=PROCESS_ROLES[process];label='057_'+role+'_'+phase+'_container'
    root=mounts/(role.lower()+'-'+phase+'-'+secrets.token_hex(8));root.mkdir(mode=0o700)
    secret=root/'secrets';inp=root/'input'
    for p in (secret,inp):command(['sudo','install','-d','-o','root','-g','65534','-m','0750',str(p)])
    plan={'process':process,'tenant':key.tenant,'subject':key.subject,'actor':actor,'database':pg.DB,
            'job':key.job_id,'generation':key.lease_generation,'scopeGrant':'fixture-review','scopeGeneration':1,
            'roleJobSHA256':parent,'sourceManifestSHA256':REVIEW_MANIFEST_SHA}
    secure_write(secret/PLAN,json.dumps(plan,separators=(',',':')).encode(),runner)
    secure_write(secret/CA,Path(os.environ['ROLE057_CA']).read_bytes(),runner)
    for r in roles:
        password=pg.ROLES[r]
        if len(password)<32:raise AssertionError('fixture password length')
        value=f'host=role057-pg16 port=5432 dbname={pg.DB} user={r} password={password} sslmode=verify-full sslrootcert=/run/secrets/{CA} connect_timeout=3'
        secure_write(secret/dsn_name(r),value.encode(),runner)
    expect(label+'_exact_secret_set',set(command(['sudo','ls','-A',str(secret)]).stdout.decode().splitlines()),inventory(process))
    spec={'role':role,'phase':phase,'producer':key.worker_actor,'parentSHA':parent,'proofSHA':proof_sha,'verdictSHA':verdict,'target':asdict(target) if target is not None else None}
    secure_write(inp/'fixture.json',json.dumps(spec,separators=(',',':')).encode(),runner)
    if h(raw)!=parent:raise AssertionError('review target bytes')
    secure_write(inp/'artifact.json',raw,runner)
    cid=command(['docker','create','--network','role057-internal','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
       '--pids-limit','64','--memory','256m','--user','65534:65534','--env','SMARTON_057_DISPOSABLE_ONLY=yes',
       '--mount',f'type=bind,source={secret},target=/run/secrets,readonly',
       '--mount',f'type=bind,source={inp},target=/fixture-input,readonly',
       '--entrypoint','/usr/bin/python3','role057-worker-fixture','-B','-m','fixture_reviewer_057']).stdout.decode().strip()
    if not re.fullmatch('[a-f0-9]{64}',cid):raise AssertionError('fixture container id')
    try:
        info=json.loads(command(['docker','inspect',cid]).stdout)[0];hc=info['HostConfig']
        expect(label+'_nonroot_internal_readonly',(info['Config']['User'],hc['NetworkMode'],hc['ReadonlyRootfs'],hc['CapDrop']),('65534:65534','role057-internal',True,['ALL']))
        expect(label+'_no_new_privileges',any(x.startswith('no-new-privileges') for x in hc['SecurityOpt']),True)
        expect(label+'_exact_no_writable_mounts',sorted((m['Destination'],m['RW'],m['Source']) for m in info['Mounts']),sorted([('/run/secrets',False,str(secret)),('/fixture-input',False,str(inp))]))
        started=command(['docker','start','-a',cid],check=False)
        state=json.loads(command(['docker','inspect',cid]).stdout)[0]['State']
        if state['ExitCode']!=0:
            print(json.dumps({'review_child_failed':label,'exitCode':state['ExitCode'],'diagnostic':started.stdout.decode(errors='replace').strip()[:256],'stderrBytes':len(started.stderr)}),flush=True)
            raise AssertionError(label+'_failed')
        data=json.loads(started.stdout.decode().strip())
        expect(label+'_actual_tls_roles',data['actualTlsRoles'],len(roles))
        expect(label+'_actual_source_proof',data['sourceProofSHA'],proof_sha)
        expect(label+'_no_external',data['externalProviderCalls'],0)
        if phase!='evidence':expect(label+'_exact_verdict',data['verdictSHA'],verdict)
        return data['result']
    finally:command(['docker','rm','-f',cid],check=False)
