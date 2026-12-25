"""Disposable root supervisor; clean exec, separate role passwords, real UID peer.
No route or production credentials. Raw accepted fixture bytes copied only to
the independent owner directory; final result only canonical digests/counts.
"""
from pathlib import Path
from hashlib import sha256
import json,os,shutil,socket,stat,subprocess,sys,tempfile,time
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from internal.runtime.gm_metadata_peer_proposal import _start_ticks
from internal.runtime.gm_openai_claim_broker_review import claim_only
from internal.runtime.gm_openai_materialize_review import (
    authority_from_wire,enrollment_from_wire,run_source,run_custody,SOURCE,CUSTODY,DB,
)
from internal.runtime.gm_private_store_custody_proposal import CustodyEnrollment
from internal.runtime.worker_authority import PrivateDraftStore
from internal.skills.role_execution import ExecutionKey

SRC_UID=42001;CUST_UID=42002
def bounded_stdin():
    b=sys.stdin.buffer.read(32769);assert 0<len(b)<=32768
    x=json.loads(b);assert type(x) is dict;return x
def root_file(path,data):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    try:assert os.write(fd,data)==len(data);os.fchmod(fd,0o400)
    finally:os.close(fd)
    return os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
def read_root(fd,limit=32768):
    st=os.fstat(fd);assert stat.S_ISREG(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o400 and st.st_nlink==1 and 0<st.st_size<=limit
    b=os.pread(fd,limit+1,0);assert len(b)==st.st_size;return b
def valid_store(path):
    assert type(path) is str and path.startswith('/tmp/smarton-gm-custody-') and str(Path(path).parent)=='/tmp'
    st=os.stat(path,follow_symlinks=False);assert stat.S_ISDIR(st.st_mode) and st.st_uid==CUST_UID and stat.S_IMODE(st.st_mode)==0o700
    return st
def prepare(x):
    assert os.geteuid()==0
    owner=int(os.environ['SUDO_UID']);assert owner>0
    src=Path(x['source_path']);assert str(src.parent)=='/tmp'
    dfd=os.open(src,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    st=os.fstat(dfd);assert st.st_uid==owner and stat.S_IMODE(st.st_mode)==0o700
    files=x['files'];assert len(files)==4 and len({r[0] for r in files})==4
    assert set(os.listdir(dfd))=={r[0] for r in files}
    dest=tempfile.mkdtemp(prefix='smarton-gm-custody-',dir='/tmp')
    os.chown(dest,CUST_UID,CUST_UID)
    try:
        for name,digest in files:
            assert len(name)==69 and name.endswith('.json') and name[:-5].isalnum() and len(digest)==64
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dfd)
            try:
                a=os.fstat(fd);assert stat.S_ISREG(a.st_mode) and a.st_uid==owner and stat.S_IMODE(a.st_mode)==0o600 and a.st_nlink==1 and 0<a.st_size<=16384
                b=os.read(fd,16385);assert len(b)==a.st_size and sha256(b).hexdigest()==digest
                z=os.fstat(fd);assert (a.st_ino,a.st_size,a.st_ctime_ns,a.st_mtime_ns)==(z.st_ino,z.st_size,z.st_ctime_ns,z.st_mtime_ns)
            finally:os.close(fd)
            out=os.open(str(Path(dest)/name),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            try:
                assert os.write(out,b)==len(b);os.fchown(out,CUST_UID,CUST_UID);os.fchmod(out,0o600);os.fsync(out)
            finally:os.close(out)
        v=valid_store(dest)
        print(json.dumps({'path':dest,'device':v.st_dev,'inode':v.st_ino,'files':4,'actual_digest_verified':True}))
    except Exception:shutil.rmtree(dest);raise
    finally:os.close(dfd)

def child(side,config_fd,password_fd,binding_fd,start_fd,endpoint,ca_path):
    import psycopg
    assert os.geteuid()==(SRC_UID if side=='source' else CUST_UID)
    assert os.read(start_fd,1)==b'x';os.close(start_fd)
    try:
        scope=json.loads(read_root(config_fd));binding=json.loads(read_root(binding_fd));password=read_root(password_fd,4096).decode('ascii')
    finally:
        for fd in (config_fd,password_fd,binding_fd):os.close(fd)
    assert scope['database']==DB and scope['host']=='127.0.0.1' and scope['port']==55432
    assert sha256(Path(ca_path).read_bytes()).hexdigest()==scope['ca_sha256']
    e=enrollment_from_wire(scope['enrollment']);authority=authority_from_wire(scope['authority'])
    role=SOURCE if side=='source' else CUSTODY
    def factory():return psycopg.connect(host=scope['host'],port=scope['port'],dbname=DB,user=role,password=password,sslmode='verify-full',sslrootcert=ca_path,connect_timeout=5)
    conn=None
    try:
        if side=='custody':
            listener=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);listener.bind(endpoint);os.chmod(endpoint,0o666);listener.listen(1);listener.settimeout(90)
            conn,_=listener.accept();listener.close()
        else:
            end=time.monotonic()+15
            while time.monotonic()<end:
                candidate=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                try:candidate.connect(endpoint);conn=candidate;break
                except (FileNotFoundError,ConnectionRefusedError):candidate.close();time.sleep(.05)
            assert conn is not None
        conn.settimeout(120)
        if side=='source':
            out=run_source(e,authority,scope['scope_sha'],scope['expiry'],conn,binding,factory,scope['store_path'],scope['metadata'],scope.get('record_commitment') is True,scope.get('payload_binding'))
        else:
            c=dict(scope['custody']);c['broker']=e;record=CustodyEnrollment(**c)
            out=run_custody(e,record,scope['scope_sha'],scope['expiry'],conn,binding,factory,scope['store_path'],scope['metadata'])
        print(json.dumps({'side':side,'ok':True,**out}),flush=True)
    except Exception as exc:
        # Fixed exception class and SQLSTATE only, never driver text/bytes.
        print(json.dumps({'side':side,'ok':False,'error':type(exc).__name__,'state':getattr(exc,'sqlstate',None),'phase':getattr(exc,'phase',None)}),flush=True)
        raise SystemExit(1)
    finally:
        if conn is not None:conn.close()

def payload_prepare():
    assert os.geteuid()==0
    path=tempfile.mkdtemp(prefix='smarton-gm-payload-',dir='/tmp');os.chown(path,SRC_UID,SRC_UID)
    s=os.stat(path,follow_symlinks=False);print(json.dumps(dict(path=path,device=s.st_dev,inode=s.st_ino,uid=SRC_UID)))
def payload_validate(x):
    p=x['binding']['path'];assert p.startswith('/tmp/smarton-gm-payload-') and str(Path(p).parent)=='/tmp'
    s=os.stat(p,follow_symlinks=False);assert (s.st_dev,s.st_ino,s.st_uid,stat.S_IMODE(s.st_mode))==(x['binding']['device'],x['binding']['inode'],SRC_UID,0o700)
    return p
def payload_verify(x):
    assert os.geteuid()==0
    path=payload_validate(x)
    def probe(uid):
        r,w=os.pipe();pid=os.fork()
        if pid==0:
            os.close(r);os.setgroups([]);os.setgid(uid);os.setuid(uid)
            try:
                from internal.runtime.gm_openai_payload_vault_review import ProtectedPayloadVault
                if uid==SRC_UID:
                    b=x['binding'];v=ProtectedPayloadVault(path,b['device'],b['inode'],uid,x['scope']);result=v.verify(x['digest']);v.close()
                else:
                    try:fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                    except PermissionError:result='denied'
                    else:os.close(fd);result='unexpected'
                os.write(w,json.dumps(result).encode('ascii'));os._exit(0)
            except Exception:os._exit(1)
        os.close(w);out=os.read(r,1024);os.close(r);_,status=os.waitpid(pid,0);assert status==0
        return json.loads(out)
    print(json.dumps(dict(receipt=probe(SRC_UID),custody=probe(CUST_UID),worker=probe(42003))))
def claim_child(config_fd,pw_fd,ca_path):
    import psycopg
    assert os.geteuid()==SRC_UID
    try:
        x=json.loads(read_root(config_fd));password=read_root(pw_fd,4096).decode('ascii')
    finally:os.close(config_fd);os.close(pw_fd)
    assert sha256(Path(ca_path).read_bytes()).hexdigest()==x['ca_sha256']
    try:
        with psycopg.connect(host='127.0.0.1',port=55432,dbname=DB,user='gm_hold_writer',password=password,sslmode='verify-full',sslrootcert=ca_path,connect_timeout=5) as db:
            if x['claim'].get('operation')=='attempt':
                from internal.runtime.gm_openai_actual_attempt_broker_review import claim_attempt
                opts=dict(x['claim']);opts.pop('operation');out=claim_attempt(db,**opts)
            else:out=claim_only(db,**x['claim'])
        print(json.dumps(dict(ok=True,**out)),flush=True)
    except Exception as ex:
        # Fixed internal diagnostics only; no arbitrary exception text.
        allowed={'claim connection','claim login','claim TLS','claim authentication key','claim not approved','claim custody mismatch','claim not admitted','claim phase changed','payload custody binding','payload custody directory','payload custody digest','payload custody file','payload custody changed','payload custody changed during claim','attempt connection','attempt authentication key','attempt login','attempt TLS','attempt not current','attempt custody mismatch','attempt not approved'}
        phase=str(ex) if type(ex) is ValueError and str(ex) in allowed else None
        print(json.dumps(dict(ok=False,error=type(ex).__name__,state=getattr(ex,'sqlstate',None),phase=phase)),flush=True)
def prepare_gm_static(t):
    app=t/'app';app.mkdir(mode=0o755)
    shutil.copytree(Path(__file__).resolve().parents[2]/'internal',app/'internal',symlinks=True,ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copyfile(__file__,app/'launch.py')
    runtime=t/'runtime';assert sys.prefix!=sys.base_prefix;shutil.copytree(sys.prefix,runtime,symlinks=True)
    for tree in (app,runtime):
        for d,ds,fs in os.walk(tree,followlinks=False):
            os.chmod(d,0o755)
            for name in fs:
                p=Path(d)/name
                if not p.is_symlink():os.chmod(p,0o755 if p.stat().st_mode&0o111 else 0o644)
    return app,runtime

def use_gm_static(t):
    assert t.parent==Path('/tmp') and t.name.startswith('smarton-gm-static-')
    st=t.stat(follow_symlinks=False);assert st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o755 and not t.is_symlink()
    app=t/'app';runtime=t/'runtime'
    for d in (app,runtime):
        st=d.stat(follow_symlinks=False);assert st.st_uid==0 and (stat.S_IMODE(st.st_mode)&0o022)==0 and not d.is_symlink()
    assert (app/'launch.py').read_bytes()==Path(__file__).read_bytes()
    src=Path(__file__).resolve().parents[2]/'internal'
    for entry in ('runtime/gm_openai_materialize_review.py','runtime/gm_openai_claim_broker_review.py','runtime/gm_openai_actual_attempt_broker_review.py'):
        assert (app/'internal'/entry).read_bytes()==(src/entry).read_bytes()
    return app,runtime

def claim_payload(x):
    assert os.geteuid()==0
    path=payload_validate(dict(binding=x['claim']['binding']))
    ca=x['ca'].encode('ascii')
    with tempfile.TemporaryDirectory(prefix='gm-claim-peer-') as td:
        t=Path(td);os.chmod(t,0o755)
        static=x.get('static_dir');app,runtime=use_gm_static(Path(static)) if static else prepare_gm_static(t)
        ca_path=t/'ca.pem';ca_path.write_bytes(ca);os.chmod(ca_path,0o444)
        cf=root_file(t/'config',json.dumps(dict(claim=x['claim'],ca_sha256=sha256(ca).hexdigest()),separators=(',',':')).encode('ascii'))
        pw=root_file(t/'pw',x['password'].encode('ascii'))
        def drop():os.setgroups([]);os.setgid(SRC_UID);os.setuid(SRC_UID)
        target=Path(path)/(x['claim']['scope']+'.payload');tamper=x.get('fixture_bad_mode') is True
        try:
            if tamper:os.chmod(target,0o600)
            c=subprocess.run([str(runtime/'bin/python'),'-B',str(app/'launch.py'),'--claim-child',str(cf),str(pw),str(ca_path)],cwd=app,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(cf,pw),preexec_fn=drop,env={'PATH':'/usr/bin:/bin','PYTHONDONTWRITEBYTECODE':'1'},timeout=40)
            assert c.returncode==0 and not c.stderr and len(c.stdout)<4096
            print(c.stdout.decode('ascii').strip())
        finally:
            if tamper:os.chmod(target,0o400)
            os.close(cf);os.close(pw)
def run(x):
    assert os.geteuid()==0 and x['scope']['database']==DB and x['scope']['host']=='127.0.0.1' and x['scope']['port']==55432
    scope=x['scope'];v=valid_store(scope['store_path']);assert (v.st_dev,v.st_ino,v.st_uid)==(scope['custody']['store_device'],scope['custody']['store_inode'],scope['custody']['store_uid'])
    ca=x['ca'].encode('ascii');assert sha256(ca).hexdigest()==scope['ca_sha256']
    try:
        with tempfile.TemporaryDirectory(prefix='gm-openai-peer-') as td:
            t=Path(td);os.chmod(t,0o755)
            static=x.get('static_dir');app,runtime=use_gm_static(Path(static)) if static else prepare_gm_static(t)
            ca_path=t/'ca.pem';ca_path.write_bytes(ca);os.chmod(ca_path,0o444)
            ep=t/'endpoint';ep.mkdir(mode=0o711);os.chown(ep,CUST_UID,CUST_UID);endpoint=str(ep/'sock')
            scope_fd=root_file(t/'scope',json.dumps(scope,separators=(',',':')).encode('ascii'))
            bind_w=os.open(t/'binding',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);bind_r=os.open(t/'binding',os.O_RDONLY|os.O_NOFOLLOW)
            start_r,start_w=os.pipe();children={}
            try:
                for side,uid in (('custody',CUST_UID),('source',SRC_UID)):
                    pw=root_file(t/('password-'+side),x[side+'_password'].encode('ascii'))
                    try:
                        def drop():os.setgroups([]);os.setgid(uid);os.setuid(uid)
                        children[side]=subprocess.Popen([str(runtime/'bin/python'),'-B',str(app/'launch.py'),'--child',side,*map(str,(scope_fd,pw,bind_r,start_r)),endpoint,str(ca_path)],cwd=app,
                            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(scope_fd,pw,bind_r,start_r),preexec_fn=drop,env={'PATH':'/usr/bin:/bin','PYTHONDONTWRITEBYTECODE':'1'})
                    finally:os.close(pw)
                sp=children['source'].pid;cp=children['custody'].pid
                binding=dict(source_uid=SRC_UID,source_pid=sp,source_start=_start_ticks(sp),custody_uid=CUST_UID,custody_pid=cp,custody_start=_start_ticks(cp),expires=min(scope['expiry'],int(time.time())+180))
                raw=json.dumps(binding,separators=(',',':')).encode('ascii')
                assert os.write(bind_w,raw)==len(raw);os.fchmod(bind_w,0o400);os.close(bind_w);bind_w=-1
                assert os.write(start_w,b'xx')==2;os.close(start_w);start_w=-1
                results=[]
                for side in ('source','custody'):
                    out,err=children[side].communicate(timeout=180)
                    if err or len(out)>4096:results.append({'side':side,'diagnostic':'unexpected process output','exit':children[side].returncode})
                    else:results.append(json.loads(out))
                print(json.dumps({'actual_separate_UIDs':True,'clean_exec':True,'results':results,'exit_success':all(p.returncode==0 for p in children.values())}))
            finally:
                for p in children.values():
                    if p.poll() is None:p.kill();p.wait()
                for fd in (scope_fd,bind_r,start_r,bind_w,start_w):
                    if fd>=0:os.close(fd)
    finally:shutil.rmtree(scope['store_path'],ignore_errors=True)
if __name__=='__main__':
    if sys.argv[1]=='--stage-static':
        assert os.geteuid()==0 and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
        t=Path(tempfile.mkdtemp(prefix='smarton-gm-static-',dir='/tmp'));os.chmod(t,0o755)
        try:prepare_gm_static(t);print(str(t),flush=True)
        except BaseException:shutil.rmtree(t,ignore_errors=True);raise
    elif sys.argv[1]=='--child':
        child(sys.argv[2],*map(int,sys.argv[3:7]),*sys.argv[7:])
    elif sys.argv[1]=='--claim-child':claim_child(int(sys.argv[2]),int(sys.argv[3]),sys.argv[4])
    elif sys.argv[1]=='--claim-payload':claim_payload(bounded_stdin())
    elif sys.argv[1]=='--prepare':prepare(bounded_stdin())
    elif sys.argv[1]=='--prepare-payload':payload_prepare()
    elif sys.argv[1]=='--verify-payload':payload_verify(bounded_stdin())
    elif sys.argv[1]=='--cleanup-payload':
        x=bounded_stdin();shutil.rmtree(payload_validate(x))
    elif sys.argv[1]=='--run':run(bounded_stdin())
    elif sys.argv[1]=='--cleanup':
        x=bounded_stdin()
        if os.path.exists(x['path']):valid_store(x['path']);shutil.rmtree(x['path'])
    else:raise SystemExit(2)


