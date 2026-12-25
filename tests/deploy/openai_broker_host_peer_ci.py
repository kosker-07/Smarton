"""Actual disposable Docker Compose host peer readiness, never a live service."""
import hashlib,json,os,stat,subprocess,tempfile,time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
COMPOSE=ROOT/'deploy/smarton/compose.openai-broker-host-review.yaml'
B=42042;W=42041
CHECKS=[]

def check(name,ok):
    assert ok,name
    assert name not in CHECKS
    CHECKS.append(name)

def run(*args,env=None,timeout=60):
    result=subprocess.run(list(args),cwd=ROOT,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if result.returncode:
        # Commands contain no protected values; no stdout/stderr from secret files.
        raise AssertionError(('host review command failed',args[:3],result.returncode,result.stderr[-2000:]))
    return result.stdout.strip()

def blob(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

def root_file(directory,name,raw,group,mode=0o440):
    temporary=directory/('.incoming-'+name)
    fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        assert os.write(fd,raw)==len(raw)
        os.fchown(fd,0,group);os.fchmod(fd,mode)
    finally:os.close(fd)
    os.rename(temporary,directory/name)

def process(pid,uid):
    status=Path('/proc',str(pid),'status').read_text()
    nspid=[int(x) for x in next(x for x in status.splitlines() if x.startswith('NSpid:')).split()[1:]]
    rows=dict(line.split(':',1) for line in status.splitlines() if ':' in line)
    assert all([int(x) for x in rows[k].split()]==[uid]*4 for k in ('Uid','Gid')) and rows['Groups'].strip()==''
    assert all(int(rows[k].strip(),16)==0 for k in ('CapPrm','CapEff','CapAmb')) and rows['NoNewPrivs'].strip()=='1'
    raw=Path('/proc',str(pid),'stat').read_bytes()
    return nspid[-1],int(raw[raw.rindex(b')')+2:].split()[19])

def inspect(cid):
    return json.loads(run('docker','inspect',cid))[0]

def log(cid):
    raw=run('docker','logs',cid)
    return json.loads(raw.splitlines()[-1]) if raw else {}

def await_socket(path,cid):
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        if path.exists() and stat.S_ISSOCK(path.stat().st_mode):return
        if not inspect(cid)['State']['Running']:raise AssertionError(('broker exited before socket',log(cid)))
        time.sleep(.1)
    raise AssertionError('broker socket timeout')

def scenario(root,mode,build):
    env={**os.environ,'SMARTON_BROKER_SUPERVISOR_ROOT':str(root)}
    project='smarton-peer-'+mode
    def compose(*args,timeout=90):return run('docker','compose','-p',project,'-f',str(COMPOSE),'--profile','host-peer-review',*args,env=env,timeout=timeout)
    for name,uid,gid,permissions in (('broker-secrets',0,B,0o750),('broker-launch',0,B,0o750),('worker-launch',0,W,0o750),('peer',B,B,0o755)):
        p=root/name;p.mkdir();os.chown(p,uid,gid);p.chmod(permissions)
    secrets=root/'broker-secrets'
    ca=root/'fixture-ca.pem';key=root/'fixture-key.pem'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-sha256','-nodes','-days','1','-keyout',str(key),'-out',str(ca),'-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    root_file(secrets,'smarton-db-ca.pem',ca.read_bytes(),0,0o444)
    for name,role,password in (('smarton-customer-strategy-transport-broker-dsn','customer_strategy_transport_broker','fixture_'+('a'*48)),('smarton-role-attempt-dsn','role_attempt_runtime','fixture_'+('b'*48))):
        raw=f'host=127.0.0.1 port=55432 dbname=smarton_w07_service user={role} password={password} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem connect_timeout=3'.encode()
        root_file(secrets,name,raw,B)
    # Config only; profiles remain review-only, no default active deployment.
    conf=json.loads(compose('config','--format','json'))
    check(mode+'_exact_two_review_services',set(conf['services'])=={'broker','worker'} and all(s['profiles']==['host-peer-review'] and not s.get('ports') for s in conf['services'].values()))
    if build:compose('build','broker','worker',timeout=300)
    try:
        compose('up','-d','--no-build','broker')
        bid=compose('ps','-a','-q','broker');assert bid
        await_socket(root/'peer'/'peer.sock',bid)
        compose('up','-d','--no-build','--no-deps','worker')
        wid=compose('ps','-a','-q','worker');assert wid
        bi,wi=inspect(bid),inspect(wid)
        for name,info,uid,targets in (('broker',bi,B,{'/run/secrets','/run/smarton-broker-launch','/run/smarton-broker-peer'}),('worker',wi,W,{'/run/smarton-broker-launch','/run/smarton-broker-peer'})):
            h=info['HostConfig']
            check(mode+'_'+name+'_actual_container_isolation',h['NetworkMode']=='none' and h['ReadonlyRootfs'] is True and h['CapDrop']==['ALL'] and set(v.removeprefix('CAP_') for v in h['CapAdd'])=={'SETUID','SETGID'} and any('no-new-privileges' in v for v in h['SecurityOpt']) and h['RestartPolicy']['Name']=='no' and info['Config']['User']=='0:0' and not h.get('PortBindings') and h['Ulimits']==[{'Name':'core','Hard':0,'Soft':0}] and set(v['Destination'] for v in info['Mounts'])==targets)
            check(mode+'_'+name+'_actual_mount_permissions',all(v['RW']==(name=='broker' and v['Destination']=='/run/smarton-broker-peer') for v in info['Mounts']))
        check(mode+'_actual_shared_private_pid_namespace',bi['HostConfig']['PidMode']!='host' and wi['HostConfig']['PidMode'].startswith('container:') and os.readlink('/proc/'+str(bi['State']['Pid'])+'/ns/pid')==os.readlink('/proc/'+str(wi['State']['Pid'])+'/ns/pid') and os.readlink('/proc/'+str(bi['State']['Pid'])+'/ns/pid')!=os.readlink('/proc/self/ns/pid'))
        bp,bt=process(bi['State']['Pid'],B);wp,wt=process(wi['State']['Pid'],W)
        check(mode+'_actual_runtime_dropped_ids_groups_caps',True)
        check(mode+'_different_actual_namespace_pids',bp==1 and wp>1 and wp!=bp and bt>0 and wt>0)
        binding={'worker_uid':W,'worker_pid':wp,'worker_start_ticks':wt,'broker_uid':B,'broker_pid':bp,'broker_start_ticks':bt,
           'tenant':'tenant-fixture','subject':'customer-fixture','worker_actor':'worker-fixture','job_id':'job-fixture','generation':1,
           'launch_sha256':'a'*64,'launch_epoch':1,'request_sha256':'b'*64,'payload_sha256':'c'*64,'request_shape_sha256':'d'*64,'expires_at':int(time.time())+90}
        broker_binding=dict(binding)
        if mode=='wrong-peer':broker_binding['worker_pid']=wp+1
        raw=blob(broker_binding);plan={'purpose':'managed-openai-broker-canonical-admission-review-v1','database':'smarton_w07_service','binding_sha256':hashlib.sha256(raw).hexdigest(),'plan_sha256':'e'*64}
        root_file(root/'broker-launch','binding.json',raw,B);root_file(root/'broker-launch','plan.json',blob(plan),B)
        root_file(root/'worker-launch','binding.json',blob(binding),W)
        check(mode+'_broker_hold_exit',run('docker','wait',bid,timeout=50)=='78')
        check(mode+'_worker_hold_exit',run('docker','wait',wid,timeout=50)=='78')
        bresult,wresult=log(bid),log(wid)
        check(mode+'_broker_actual_peer_and_pins',bresult=={'role':'broker','hold':True,'sourcePins':26,'privateMountsVerified':True,'peerVerified':mode=='valid','externalEgress':False,'databaseConnected':False,'providerCalls':0})
        check(mode+'_worker_actual_no_ip_no_secret_peer',wresult=={'role':'worker','hold':True,'sourcePins':26,'peerVerified':True,'ipDenied':True,'privateSecretsDenied':True,'brokerProcDenied':True,'noIpcPayload':True,'databaseConnected':False,'providerCalls':0})
        check(mode+'_worker_actual_cross_proc_secret_descriptor_denied',wresult['brokerProcDenied'] is True)
    except Exception:
        for service in ('broker','worker'):
            try:
                cid=compose('ps','-a','-q',service)
                if cid:print(json.dumps({'fixtureService':service,'result':log(cid)}),flush=True)
            except Exception:pass
        raise
    finally:
        compose('down','--remove-orphans')

if __name__=='__main__':
    assert os.getuid()==0 and os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('SMARTON_BROKER_HOST_DISPOSABLE_ONLY')=='yes'
    for index,mode in enumerate(('valid','wrong-peer')):
        with tempfile.TemporaryDirectory(prefix='smarton-broker-host-') as td:
            root=Path(td);root.chmod(0o755);scenario(root,mode,index==0)
    print(json.dumps({'managed_openai_host_peer':True,'passed':len(CHECKS),'checks':CHECKS,'external_provider_calls':0,'database_connected':False,'execution_authorized':False},sort_keys=True),flush=True)
