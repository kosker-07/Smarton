"""Actual disposable three-container custody startup and pure independent review."""
from dataclasses import asdict
from hashlib import sha256
from base64 import b64encode,b64decode
import json,os,stat,subprocess,sys,tempfile,time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from openai_broker_host_peer_ci import run,root_file,process,inspect,log,await_socket
from internal.runtime.worker_authority import _reviewed
from internal.runtime.provider_openai_broker_positive_packet_review import fixture_bundle
from internal.runtime.provider_openai_managed_a01_response_review import review_managed_a01_response
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.skills.loader import ReviewedSkillLoader
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.role_execution import Authority,ExecutionKey,ApprovedEvidence,RoleExecutionCoordinator,REVIEWED_MANIFEST
from internal.skills.openai_transport import DispatchPermit,_payload

COMPOSE=ROOT/'deploy/smarton/compose.openai-receipt-host-review.yaml'
B=42042;W=42041;R=61241;CHECKS=[]

def check(name,ok):
    assert ok,name
    assert name not in CHECKS
    CHECKS.append(name)

def blob(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def h(raw):return sha256(raw).hexdigest()

def fixture():
    now=int(time.time());deadline=now+100
    manifest,content=_reviewed()
    contract=ReviewedSkillLoader(manifest,expected_sha256=REVIEWED_MANIFEST,content=content,audit=lambda _:True).load(
        'A01','marketing-competitor-profiling','w10-v1','29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2')
    tenant='fixture-tenant';actor='fixture-actor-A01';key=ExecutionKey(tenant,'fixture-subject','fixture-host-receipt',actor,1)
    refs=[];evidence={}
    for kind,provenance,role,required in contract.envelope.inputs:
        if not required:
            assert kind=='prior_competitor_profile' and provenance=='AGENT_ARTIFACT';continue
        assert provenance=='PUBLIC_EVIDENCE'
        data=kind.encode();digest=h(data);refs.append(ArtifactInput(kind,tenant,kind,digest,provenance,role,True))
        evidence[kind]=ApprovedEvidence(tenant,kind,digest,data,True,'openai','fixture-scope')
    assert {x.kind for x in refs}=={'dated_public_source_snapshot','lawful_ad_library_observations'}
    job=RoleJob(tenant,tuple(refs),(),actor)
    a=Authority(key=key,role='A01',skill=contract.skill,version=contract.version,skill_sha256=contract.digest,
       envelope_sha256=contract.envelope.digest,manifest_sha256=REVIEWED_MANIFEST,role_job=job,policy_version='role-artifact-v2',
       scope_grant_id='fixture-scope',scope_generation=1,reservation_id='fixture-reservation',reservation_generation=1,
       reservation_kind='operating',reservation_currency='USD',reserved_microusd=10000,model='gpt-approved-test',
       route='gpt-primary',provider='openai',idempotency_key='fixture-idempotency',deadline=deadline,lease_until=deadline,
       grant_expires_at=deadline,reservation_expires_at=deadline,max_input_tokens=1000,max_output_tokens=256,
       phase='AUTHORIZED_PILOT',provider_authorized=True,reservation_active=True,kill_switch_clear=True,inputs_reviewed=True,
       attempt_limit=1,scope_action='model_inference',reservation_purpose='model_inference')
    coord=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
      model_routes={'gpt-primary':frozenset({a.model})},current=lambda _:a,evidence=lambda k,x:evidence.get(x) if k==key else None,
      claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,
      enable_role_artifact_v2=True,provider='openai')
    coord._check(key,a);policy,req=coord._prepare(key,a)
    web='dated_public_source_snapshot';ads='lawful_ad_library_observations'
    reply={'result_schema_version':2,'status':'DRAFT','evidence_ids':[web,ads],
       'proposed_actions':[{'action':'draft_competitor_profile','artifact_hash':None}],'artifact_hashes':[],'confidence':0.75,'blockers':[],'next_task_proposals':[],
       'artifact':{'kind':'A01_competitor_profile','items':[
         {'classification':'public_content','title':{'tr':'Kamusal içerik','en':'Public content'},'interpretation':{'tr':'Kamuya açık eğitim içeriği gözlemi.','en':'Public educational content observation.'},'evidence_ids':[web]},
         {'classification':'observed_ad','title':{'tr':'Reklam gözlemi','en':'Ad observation'},'interpretation':{'tr':'Yalnızca görünen reklam bilgisi.','en':'Only publicly visible advertising information.'},'evidence_ids':[ads]}],
         'limitations':[{'tr':'Sentetik kayıt; gerçek reklam kararı değildir.','en':'Synthetic fixture; not an advertising decision.'}]}}
    raw=blob({'id':'resp_host_custody_synthetic','status':'completed','model':a.model,
       'output':[{'type':'message','role':'assistant','status':'completed','content':[{'type':'output_text','text':json.dumps(reply)}]}],
       'usage':{'input_tokens':10,'output_tokens':5}})
    values=['ref-'+('d'*32),h(b'fixture-config'),deadline,1000,1000000,1000000,10000]
    permit=DispatchPermit(req.request_sha256,h(_payload(req)),req.model,*values)
    response=review_managed_a01_response(req,policy,permit,raw)
    return a,req,values,raw,fixture_bundle(a,req,manifest,content),response

def await_uid(pid,uid):
    until=time.monotonic()+10
    while time.monotonic()<until:
        try:return process(pid,uid)
        except AssertionError:time.sleep(.05)
    raise AssertionError('runtime identity drop did not complete')

def scenario(root):
    env={**os.environ,'SMARTON_RECEIPT_SUPERVISOR_ROOT':str(root)}
    def compose(*args,timeout=90):return run('docker','compose','-p','smarton-three-custody','-f',str(COMPOSE),'--profile','receipt-host-review',*args,env=env,timeout=timeout)
    for name,uid,gid,permissions in (('broker-secrets',0,B,0o750),('broker-launch',0,B,0o750),('worker-launch',0,W,0o750),
        ('peer',B,B,0o755),('handoff',0,0,0o700),('reviewer-secrets',0,R,0o750),('reviewer-input',0,R,0o750)):
        p=root/name;p.mkdir();os.chown(p,uid,gid);p.chmod(permissions)
    ca=root/'fixture-ca.pem';key=root/'fixture-key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-keyout',str(key),'-out',str(ca),'-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    for folder in ('broker-secrets','reviewer-secrets'):root_file(root/folder,'smarton-db-ca.pem',ca.read_bytes(),0,0o444)
    dsns=[
      ('broker-secrets','smarton-customer-strategy-transport-broker-dsn','customer_strategy_transport_broker','fixture_'+('a'*48),B),
      ('broker-secrets','smarton-role-attempt-dsn','role_attempt_runtime','fixture_'+('b'*48),B),
      ('reviewer-secrets','smarton-production-usage-reviewer-dsn','production_usage_reviewer','fixture_'+('c'*48),R)]
    for folder,name,role,password,uid in dsns:
        raw=f'host=127.0.0.1 port=55432 dbname=smarton_w07_service user={role} password={password} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem connect_timeout=3'.encode()
        root_file(root/folder,name,raw,uid)
    root_file(root/'handoff','packet',b'',0,0o600)
    config=json.loads(compose('config','--format','json'))
    check('exact_three_review_services_no_public',set(config['services'])=={'broker','worker','reviewer'} and all(s['profiles']==['receipt-host-review'] and not s.get('ports') for s in config['services'].values()))
    compose('build','broker','worker','reviewer',timeout=300)
    a,req,values,raw,bundle,response=fixture()
    def check_container(name,info,expected_mounts,writable):
        c=info['HostConfig'];check(name+'_actual_container_isolation',c['NetworkMode']=='none' and c['ReadonlyRootfs'] is True and c['CapDrop']==['ALL'] and set(v.removeprefix('CAP_') for v in c['CapAdd'])=={'SETUID','SETGID'} and any('no-new-privileges' in v for v in c['SecurityOpt']) and c['RestartPolicy']['Name']=='no' and info['Config']['User']=='0:0' and not c.get('PortBindings') and c['Ulimits']==[{'Name':'core','Hard':0,'Soft':0}])
        check(name+'_actual_mount_boundary',set(v['Destination'] for v in info['Mounts'])==expected_mounts and all(v['RW']==(v['Destination'] in writable) for v in info['Mounts']))
    try:
        compose('up','-d','--no-build','broker');bid=compose('ps','-a','-q','broker');assert bid
        await_socket(root/'peer'/'peer.sock',bid)
        compose('up','-d','--no-build','--no-deps','worker');wid=compose('ps','-a','-q','worker');assert wid
        bi,wi=inspect(bid),inspect(wid)
        check_container('broker',bi,{'/run/secrets','/run/smarton-broker-launch','/run/smarton-broker-peer','/run/smarton-handoff'},{'/run/smarton-broker-peer','/run/smarton-handoff'})
        check_container('worker',wi,{'/run/smarton-broker-launch','/run/smarton-broker-peer'},set())
        bp,bt=await_uid(bi['State']['Pid'],B);wp,wt=await_uid(wi['State']['Pid'],W)
        broker_ns=os.readlink('/proc/'+str(bi['State']['Pid'])+'/ns/pid')
        check('actual_broker_worker_private_pid_namespace',bp==1 and wp>1 and broker_ns==os.readlink('/proc/'+str(wi['State']['Pid'])+'/ns/pid') and broker_ns!=os.readlink('/proc/self/ns/pid'))
        binding={'worker_uid':W,'worker_pid':wp,'worker_start_ticks':wt,'broker_uid':B,'broker_pid':bp,'broker_start_ticks':bt,
           'tenant':a.key.tenant,'subject':a.key.subject,'worker_actor':a.key.worker_actor,'job_id':a.key.job_id,'generation':a.key.lease_generation,
           'launch_sha256':'a'*64,'launch_epoch':1,'request_sha256':req.request_sha256,'payload_sha256':h(_payload(req)),
           'request_shape_sha256':exact_request_shape_sha256(req),'expires_at':min(int(time.time())+70,req.deadline-1)}
        bind=blob(binding);plan={'purpose':'managed-openai-broker-canonical-admission-review-v1','database':'smarton_w07_service','binding_sha256':h(bind),'plan_sha256':'e'*64}
        for name,data in (('binding.json',bind),('plan.json',blob(plan)),('bundle.json',blob(bundle)),('raw.json',raw),('permit.json',blob({'values':values}))):
            root_file(root/'broker-launch',name,data,B)
        root_file(root/'worker-launch','binding.json',bind,W)
        check('actual_worker_hold_exit',run('docker','wait',wid,timeout=50)=='78')
        until=time.monotonic()+15
        while time.monotonic()<until:
            bresult=log(bid)
            if bresult:break
            assert inspect(bid)['State']['Running']
            time.sleep(.05)
        wresult=log(wid)
        check('broker_alive_after_durable_handoff',inspect(bid)['State']['Running'] is True)
        check('actual_broker_exact_writeonly_handoff',bresult=={'role':'broker','hold':True,'sourcePins':40,'peerVerified':True,'privateMountsVerified':True,'writeOnlyHandoff':True,'responseSha':response.evidence.response_sha256,'normalizedSha':response.normalized_sha256,'databaseConnected':False,'providerCalls':0,'receiptCommitted':False})
        check('actual_worker_no_raw_secret_ip_or_ipc_payload',wresult=={'role':'worker','hold':True,'sourcePins':40,'peerVerified':True,'ipDenied':True,'rawAndSecretsDenied':True,'crossProcDenied':True,'noIpcPayload':True,'providerCalls':0})
        sink=root/'handoff'/'packet';st=sink.stat();check('root_only_durable_handoff_inode',st.st_uid==0 and st.st_gid==0 and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and 0<st.st_size<=384000)
        event=json.loads(sink.read_bytes());check('root_exact_handoff_raw_permit_digests',set(event)=={'kind','raw','permit','request_sha256','response_sha256','normalized_sha256'} and event['kind']=='managed-a01-response-review-v1' and b64decode(event['raw'],validate=True)==raw and event['permit']==values and (event['request_sha256'],event['response_sha256'],event['normalized_sha256'])==(req.request_sha256,h(raw),response.normalized_sha256))
        check('broker_worker_stdout_no_raw_or_credential',all(raw.decode() not in run('docker','logs',cid) and b64encode(raw).decode() not in run('docker','logs',cid) and values[0] not in run('docker','logs',cid) for cid in (bid,wid)))
        # The root-only supervisor sanitizes the permit before delivering only
        # the reviewer plan and exact raw bytes in immutable descriptors.
        for mode in ('positive','tampered'):
            inp=root/'reviewer-input'
            for p in inp.iterdir():p.unlink()
            root_file(inp,'plan.json',b'',0,0o400);root_file(inp,'response.json',raw if mode=='positive' else raw+b' ',0,0o400)
            compose('up','-d','--no-build','--no-deps','reviewer')
            rid=compose('ps','-a','-q','reviewer');assert rid;ri=inspect(rid)
            check_container(mode+'_reviewer',ri,{'/run/secrets','/run/smarton-review-input'},set())
            rp,rt=await_uid(ri['State']['Pid'],R);rns=os.readlink('/proc/'+str(ri['State']['Pid'])+'/ns/pid')
            check(mode+'_reviewer_distinct_actual_pid_namespace',rp==1 and rns!=broker_ns and rns!=os.readlink('/proc/self/ns/pid') and ri['HostConfig']['PidMode'] in ('','private') and inspect(bid)['State']['Running'])
            packet={'purpose':'disposable-managed-openai-a01-independent-receipt-v1','database':'smarton_w07_service',
                'reviewer_uid':R,'reviewer_pid':rp,'reviewer_start':rt,'expires_at':min(int(time.time())+40,req.deadline-1),
                'authority':asdict(a),'authority_sha':h(blob(asdict(a))),'request_sha':req.request_sha256,
                'payload_sha':h(_payload(req)),'response_sha':h(raw),'permit':dict(zip(('configuration_sha256','deadline','approved_input_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','owner_cap_microusd'),values[1:])),
                'evidence':[{'id':e.artifact_id,'sha256':e.sha256,'content_b64':b64encode(e.content).decode()} for e in req.evidence]}
            data=blob(packet);check(mode+'_sanitized_reviewer_plan',all(x not in data for x in (values[0].encode(),dsns[0][3].encode(),dsns[1][3].encode(),b'sk-synthetic-never-sent-a01')))
            fd=os.open(inp/'plan.json',os.O_WRONLY|os.O_NOFOLLOW)
            try:assert os.write(fd,data)==len(data);os.fsync(fd)
            finally:os.close(fd)
            root_file(inp,'ready',b'ready',R)
            check(mode+'_reviewer_hold_exit',run('docker','wait',rid,timeout=40)=='78')
            result=log(rid);expected={'role':'reviewer','hold':True,'sourcePins':40,'scopeVerified':mode=='positive','ipDenied':True,'privateMountVerified':True,'rawPathDenied':True,'brokerSecretsDenied':True,'databaseConnected':False,'receiptCommitted':False,'providerCalls':0}
            if mode=='positive':expected.update(responseSha=response.evidence.response_sha256,normalizedSha=response.normalized_sha256)
            check(mode+'_reviewer_actual_independent_scope',result==expected)
            output=run('docker','logs',rid);check(mode+'_reviewer_stdout_no_raw_or_credential',raw.decode() not in output and b64encode(raw).decode() not in output and values[0] not in output)
            compose('rm','-f','reviewer')
        root_file(root/'broker-launch','review-complete',b'done',B)
        check('actual_broker_hold_exit',run('docker','wait',bid,timeout=50)=='78')
    except Exception:
        for service in ('broker','worker','reviewer'):
            try:
                cid=compose('ps','-a','-q',service)
                if cid:print(json.dumps({'fixtureService':service,'result':log(cid)}),flush=True)
            except Exception:pass
        raise
    finally:compose('down','--remove-orphans')

if __name__=='__main__':
    assert os.getuid()==0 and os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('SMARTON_RECEIPT_HOST_DISPOSABLE_ONLY')=='yes'
    with tempfile.TemporaryDirectory(prefix='smarton-receipt-host-') as td:
        root=Path(td);root.chmod(0o755);scenario(root)
    print(json.dumps({'managed_openai_three_actor_host':True,'passed':len(CHECKS),'checks':CHECKS,'external_provider_calls':0,'database_connected':False,'receipt_committed':False,'execution_authorized':False},sort_keys=True),flush=True)
