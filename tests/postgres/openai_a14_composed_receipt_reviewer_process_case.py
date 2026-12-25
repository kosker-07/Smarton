"""Root supervisor for disposable real nonroot reviewer process proof.

No broker password/key or worker private data enters the reviewer packet.
Synthetic denied-path canaries demonstrate actual distinct-UID access denial.
Clean exec removes inherited supervisor memory; only immutable plan/response
FDs and exact reviewer secret mount survive.
"""
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import base64,fcntl,json,os,shutil,stat,subprocess,sys,tempfile,time
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from internal.runtime.gm_metadata_peer_proposal import _start_ticks
from internal.runtime.provider_broker_process_proposal import _parse,_wire

REVIEWER=61241
BROKER=61242
WORKER=61243
ROOT=Path('/run/secrets')
DENIED=Path('/run/smarton-a14-reviewer-denied-fixture')
CA='smarton-db-ca.pem'
DSN='smarton-production-usage-reviewer-dsn'
PURPOSE='disposable-managed-openai-a14-independent-receipt-v1'


def exact_safety():
    assert os.geteuid()==0 and os.environ.get('GITHUB_ACTIONS')=='true'
    assert os.environ.get('SMARTON_A14_COMPOSED_REVIEWER_PROCESS_DISPOSABLE_ONLY')=='yes'
    assert not ROOT.exists() and not DENIED.exists()


def write(path,data,uid,gid,mode):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,'wb',closefd=False) as out:out.write(data);out.flush();os.fsync(out.fileno())
        os.fchown(fd,uid,gid);os.fchmod(fd,mode)
    finally:os.close(fd)


def close_except(keep):
    for name in os.listdir('/proc/self/fd'):
        fd=int(name)
        if fd not in keep:
            try:os.close(fd)
            except OSError:pass


def staged_python(directory):
    app=directory/'app';app.mkdir(mode=0o755)
    src=Path(__file__).resolve().parents[2]/'internal'
    shutil.copytree(src,app/'internal',symlinks=True,ignore=shutil.ignore_patterns('__pycache__'))
    assert sys.prefix!=sys.base_prefix
    runtime=directory/'runtime';shutil.copytree(sys.prefix,runtime,symlinks=True)
    for tree in (app,runtime):
        for path,dirs,files in os.walk(tree,followlinks=False):
            os.chmod(path,0o755)
            for name in files:
                file=Path(path)/name
                if not file.is_symlink():os.chmod(file,0o755 if file.stat().st_mode&0o111 else 0o644)
    entry='internal/runtime/provider_openai_a14_composed_receipt_reviewer_process.py'
    assert (src.parent/entry).read_bytes()==(app/entry).read_bytes()
    wrapper=app/'reviewer_start_fixture.py'
    wrapper.write_text("""import json,os,stat,sys
assert os.geteuid()==61241 and os.getegid()==61241 and os.getgroups()==[]
for path in sys.argv[1:]:
    try:fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    except PermissionError:continue
    else:os.close(fd);raise AssertionError('unexpected private path access')
with open('/run/secrets/smarton-production-usage-reviewer-dsn','rb') as f:assert len(f.read())>32
assert not os.access('/run/secrets',os.W_OK)
print(json.dumps({'private_paths_denied':True,'uid':os.geteuid()}),flush=True)
os.execv(sys.executable,[sys.executable,'-B','-m','internal.runtime.provider_openai_a14_composed_receipt_reviewer_process'])
""")
    os.chmod(wrapper,0o644)
    return app,runtime/'bin/python',wrapper


def use_static(root):
    assert root.parent==Path('/tmp') and root.name.startswith('smarton-a14-reviewer-static-')
    st=root.stat(follow_symlinks=False);assert st.st_uid==0 and (st.st_mode&0o777)==0o755 and not root.is_symlink()
    app=root/'app';runtime=root/'runtime';wrapper=app/'reviewer_start_fixture.py'
    for d in (app,runtime):
        a=d.stat(follow_symlinks=False);assert a.st_uid==0 and (a.st_mode&0o022)==0 and not d.is_symlink()
    entry='internal/runtime/provider_openai_a14_composed_receipt_reviewer_process.py'
    src=Path(__file__).resolve().parents[2]
    assert (src/entry).read_bytes()==(app/entry).read_bytes()
    a=wrapper.stat(follow_symlinks=False);assert a.st_uid==0 and (a.st_mode&0o022)==0 and not wrapper.is_symlink()
    return app,runtime/'bin/python',wrapper

def one(root,app,python,wrapper,packet,raw,kind):
    plan_path=root/('plan-'+kind);response_path=root/('response-'+kind)
    # Create the read-only inherited descriptor before fork; root writes plan
    # only after knowing the child's actual kernel PID/start ticks.
    pw=os.open(plan_path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    pr=os.open(plan_path,os.O_RDONLY|os.O_NOFOLLOW);os.fchmod(pw,0o400)
    target_raw=raw+b' ' if kind=='wrong_raw' else raw
    if kind=='missing_unknown':
        envelope=json.loads(raw)
        part=envelope['output'][0]['content'][0]
        reply=json.loads(part['text'])
        for x in reply['artifact']['limitations']:x['en']='Experiment details withheld.'
        part['text']=json.dumps(reply,sort_keys=True,separators=(',',':'))
        target_raw=json.dumps(envelope,sort_keys=True,separators=(',',':')).encode()
    write(response_path,target_raw,0,0,0o400);rr=os.open(response_path,os.O_RDONLY|os.O_NOFOLLOW)
    start_r,start_w=os.pipe();out_r,out_w=os.pipe()
    pid=os.fork()
    if pid==0:
        try:
            for fd in (pw,start_w,out_r):os.close(fd)
            os.setgroups([]);os.setgid(REVIEWER);os.setuid(REVIEWER)
            assert os.read(start_r,1)==b'x';os.close(start_r)
            targets=[fcntl.fcntl(x,fcntl.F_DUPFD_CLOEXEC,20) for x in (pr,rr,out_w)]
            os.dup2(targets[2],1);os.dup2(targets[2],2)
            os.dup2(targets[0],3,inheritable=True);os.dup2(targets[1],4,inheritable=True)
            null=os.open('/dev/null',os.O_RDONLY);os.dup2(null,0)
            close_except({0,1,2,3,4});os.chdir(app)
            paths=[str(DENIED/name) for name in ('broker-dsn','vault-key','worker-private-draft')]+[str(plan_path),str(response_path)]
            os.execve(str(python),[str(python),'-B',str(wrapper),*paths],
                {'PATH':'/usr/bin:/bin','SMARTON_MANAGED_RECEIPT_REVIEW':'disposable_a14_reviewer'})
        except BaseException:
            os._exit(1)
    for fd in (pr,rr,start_r,out_w):os.close(fd)
    p={**packet,'reviewer_uid':REVIEWER if kind!='wrong_uid' else BROKER,
       'reviewer_pid':pid,'reviewer_start':_start_ticks(pid)}
    if kind=='missing_unknown':p['response_sha']=sha256(target_raw).hexdigest()
    if kind=='wrong_request':p['request_sha']='0'*64
    if kind=='wrong_payload':p['payload_sha']='1'*64
    if kind=='wrong_policy':
        p['authority']={**p['authority'],'policy_version':'policy-1'}
    if kind=='wrong_campaign_receipt':
        p['evidence']=[dict(x) for x in p['evidence']]
        aggregate=next(x for x in p['authority']['role_job']['inputs'] if x['kind']=='campaign_receipts')
        doc=next(x for x in p['evidence'] if x['id']==aggregate['id'])
        value=json.loads(base64.b64decode(doc['content_b64'],validate=True));value['rows'][0]['sourceSHA256']='f'*64
        doc['content_b64']=base64.b64encode(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).decode()
    b=_wire(p);assert os.write(pw,b)==len(b);os.fsync(pw);os.close(pw)
    os.write(start_w,b'x');os.close(start_w)
    raw_out=b''
    try:
        while True:
            x=os.read(out_r,4096)
            if not x:break
            raw_out+=x;assert len(raw_out)<16384
    finally:os.close(out_r)
    code=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
    try:
        lines=[json.loads(x) for x in raw_out.splitlines()]
        assert len(lines)==2 and lines[0]=={'private_paths_denied':True,'uid':REVIEWER}
        return {'kind':kind,'code':code,'actual_pid':pid,'private_paths_denied':True,'result':lines[1]}
    except Exception:return {'kind':kind,'code':code,'fixture_output_invalid':True}


def execute(inp):
    exact_safety()
    assert type(inp) is dict and set(inp)=={'fixture','reviewer_password','ca','plan','raw_b64'}
    assert inp['fixture']=='disposable-smarton-managed-a14-independent-reviewer'
    assert type(inp['reviewer_password']) is str and inp['reviewer_password'].startswith('fixture_')
    assert isinstance(inp['ca'],str) and 'BEGIN CERTIFICATE' in inp['ca']
    packet=inp['plan'];assert packet['database']=='smarton_w07_service' and packet['purpose']==PURPOSE
    assert 'reviewer_uid' not in packet and 'reviewer_pid' not in packet and 'reviewer_start' not in packet
    raw=base64.b64decode(inp['raw_b64'],validate=True);assert sha256(raw).hexdigest()==packet['response_sha']
    # Only the scoped synthetic reviewer password and public pinned CA.
    from psycopg.conninfo import make_conninfo
    ds=make_conninfo(host='127.0.0.1',port='55432',dbname='smarton_w07_service',user='production_usage_reviewer',
       password=inp['reviewer_password'],sslmode='verify-full',sslrootcert='/run/secrets/'+CA,connect_timeout='5').encode()
    ROOT.mkdir(mode=0o755);DENIED.mkdir(mode=0o755)
    try:
        write(ROOT/DSN,ds,0,REVIEWER,0o440);write(ROOT/CA,inp['ca'].encode(),0,0,0o444)
        write(DENIED/'broker-dsn',b'synthetic-broker-private-canary',0,BROKER,0o440)
        write(DENIED/'vault-key',b'synthetic-vault-private-canary',0,BROKER,0o440)
        write(DENIED/'worker-private-draft',b'synthetic-worker-private-canary',0,WORKER,0o440)
        with tempfile.TemporaryDirectory(prefix='managed-reviewer-custody-') as td:
            root=Path(td);os.chmod(root,0o755)
            static=os.getenv('SMARTON_A14_REVIEWER_STATIC')
            app,python,wrapper=use_static(Path(static)) if static else staged_python(root)
            if os.getenv('SMARTON_A14_REVIEWER_POSITIVE_ONLY')=='yes':
                # A separate strict lane verifies all ten cases. In the
                # same-catalog GM positive lane retain exactly one clean-exec
                # independent reviewer with the same mounts/UID and guards.
                return [one(root,app,python,wrapper,packet,raw,'positive')]
            results=[one(root,app,python,wrapper,packet,raw,k) for k in ('wrong_uid','wrong_raw','wrong_request','wrong_payload','wrong_policy','wrong_campaign_receipt','missing_unknown')]
            write(ROOT/'unexpected-fixture',b'unexpected-for-custody-test',0,0,0o400)
            try:results.append(one(root,app,python,wrapper,packet,raw,'extra_mount'))
            finally:(ROOT/'unexpected-fixture').unlink()
            results.append(one(root,app,python,wrapper,packet,raw,'positive'))
            results.append(one(root,app,python,wrapper,packet,raw,'replay'))
            return results
    finally:
        for directory in (ROOT,DENIED):
            for file in directory.iterdir():file.unlink()
            directory.rmdir()


if __name__=='__main__':
    if len(sys.argv)==2 and sys.argv[1]=='--stage-static':
        exact_safety()
        root=Path(tempfile.mkdtemp(prefix='smarton-a14-reviewer-static-',dir='/tmp'));os.chmod(root,0o755)
        try:staged_python(root);print(str(root),flush=True)
        except BaseException:shutil.rmtree(root,ignore_errors=True);raise
        sys.exit(0)
    try:
        raw=sys.stdin.buffer.read(600001);assert 0<len(raw)<=600000
        print(json.dumps(execute(_parse(raw,600000)),sort_keys=True),flush=True)
    except BaseException as e:
        print(json.dumps({'fixture_failure':type(e).__name__}),flush=True);sys.exit(1)
