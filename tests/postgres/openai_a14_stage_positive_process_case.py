"""Disposable hosted PG16 only: supervised product broker CLI, real distinct UIDs.
Receives fictional DB login via stdin, never a command-line value or log.
No provider, consume, or raw access. Process exit 78 is required even on attestation.
"""
from dataclasses import asdict
from hashlib import sha256
import fcntl
import json
import os
from pathlib import Path
import socket
import shutil
import sys
import tempfile
import time
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parent if '--worker' in sys.argv else Path(__file__).resolve().parents[2]))
from internal.runtime.provider_broker_process_proposal import ProviderPeerBinding,_wire
from internal.runtime.gm_metadata_peer_proposal import _start_ticks
from internal.runtime.provider_openai_a14_stage_positive_review import ROOT,DSN,CA
from internal.runtime.provider_openai_a14_stage_positive_review import PURPOSE,CANONICAL_DSN,WIRE_FILE,BUNDLE_FILE
import ctypes,errno

WORKER=42071
BROKER=42072

def drop(uid):
    os.setgroups([])
    os.setgid(uid)
    os.setuid(uid)

def close_fds_except(keep):
    for name in os.listdir('/proc/self/fd'):
        fd=int(name)
        if fd not in keep:
            try: os.close(fd)
            except OSError: pass

def root_file(path,raw,mode,group=0):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    try:
        assert os.write(fd,raw)==len(raw)
        os.fchown(fd,0,group)
        os.fchmod(fd,mode)
    finally:os.close(fd)

def worker_entry(endpoint):
    assert os.getuid()==WORKER and os.geteuid()==WORKER and os.getgroups()==[]
    assert set(os.environ).issubset({'PATH','LC_CTYPE'})
    denied=[]
    for file in (ROOT/DSN,ROOT/CANONICAL_DSN,ROOT/WIRE_FILE,ROOT/BUNDLE_FILE):
        try:fd=os.open(file,os.O_RDONLY|os.O_NOFOLLOW);os.close(fd)
        except PermissionError:denied.append(True)
        else:denied.append(False)
    # Real Linux fixture: worker cannot open any IP socket, nor inherit one.
    from fixture_seccomp import no_ip_sockets
    ip_denied=no_ip_sockets()
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(15);peer.connect(endpoint)
        no_reply=peer.recv(1)==b''
    print(json.dumps({'private_dsns_denied':all(denied),'ip_denied':ip_denied,'no_ipc_payload':no_reply},sort_keys=True),flush=True)

def prepare_static(root):
    # Hosted runner's private home/venv parent is not traversable by
    # the independently provisioned UID. Stage only the exact checked
    # public application code and disposable pinned dependency venv;
    # do not widen permissions on runner home, checkout, or credentials.
    app=root/'app';app.mkdir(mode=0o755)
    original=Path(__file__).resolve().parents[2]/'internal'
    shutil.copytree(original,app/'internal',symlinks=True,ignore=shutil.ignore_patterns('__pycache__'))
    # Clean exec of fixture worker discards inherited root-process
    # memory containing both synthetic DB passwords.
    shutil.copyfile(Path(__file__),app/'worker_fixture.py')
    raw=Path(__file__).with_name('attempt_worker_rpc_process_case.py').read_text()
    code=raw[raw.index('def no_ip_sockets():'):raw.index('def worker_entry(')]
    (app/'fixture_seccomp.py').write_text('import ctypes,errno,socket\n'+code)
    os.chmod(app/'worker_fixture.py',0o644);os.chmod(app/'fixture_seccomp.py',0o644)
    assert sys.prefix!=sys.base_prefix
    runtime=root/'runtime';shutil.copytree(sys.prefix,runtime,symlinks=True)
    for tree in (app,runtime):
        for directory,dirs,files in os.walk(tree,followlinks=False):
            os.chmod(directory,0o755)
            for name in files:
                file=Path(directory)/name
                if not file.is_symlink():
                    mode=file.stat().st_mode
                    os.chmod(file,0o755 if mode&0o111 else 0o644)
    entry=Path('runtime/provider_openai_a14_stage_positive_review.py')
    assert (original/entry).read_bytes()==(app/'internal'/entry).read_bytes()
    python=runtime/'bin'/'python'
    assert python.exists()
    return app,python

def use_static(root):
    assert root.parent==Path('/tmp') and root.name.startswith('smarton-a14-broker-static-')
    st=root.stat(follow_symlinks=False);assert st.st_uid==0 and (st.st_mode&0o777)==0o755 and not root.is_symlink()
    app=root/'app';python=root/'runtime'/'bin'/'python'
    for d in (app,root/'runtime'):
        a=d.stat(follow_symlinks=False);assert a.st_uid==0 and (a.st_mode&0o022)==0 and not d.is_symlink()
    assert (app/'worker_fixture.py').read_bytes()==Path(__file__).read_bytes()
    original=Path(__file__).resolve().parents[2]/'internal'
    entry=Path('runtime/provider_openai_a14_stage_positive_review.py')
    assert (original/entry).read_bytes()==(app/'internal'/entry).read_bytes()
    return app,python

def execute(inp):
    assert os.getuid()==0 and inp['fixture']=='disposable-pg16-openai-a14-stage-positive-review'
    assert inp['host']=='127.0.0.1' and inp['database']=='smarton_w07_service'
    assert inp['port']==55432 and not ROOT.exists()
    assert inp['password'].startswith('fixture_') and len(inp['password'])==56
    assert type(inp['canonical_password']) is str and 32<=len(inp['canonical_password'])<=128
    os.mkdir(ROOT,0o755)
    try:
        root_file(ROOT/CA,inp['ca'].encode(),0o444)
        dsn=(f"host=127.0.0.1 port=55432 dbname={inp['database']} "
             f"user=customer_strategy_a14_stage_transport_broker password={inp['password']} "
             f"sslmode=verify-full sslrootcert=/run/secrets/{CA} connect_timeout=3")
        root_file(ROOT/DSN,dsn.encode(),0o440,BROKER)
        canonical_dsn=(f"host=127.0.0.1 port=55432 dbname={inp['database']} "
             f"user=role_attempt_runtime password={inp['canonical_password']} "
             f"sslmode=verify-full sslrootcert=/run/secrets/{CA} connect_timeout=3")
        root_file(ROOT/CANONICAL_DSN,canonical_dsn.encode(),0o440,BROKER)
        root_file(ROOT/WIRE_FILE,_wire(inp['wire']),0o440,BROKER)
        root_file(ROOT/BUNDLE_FILE,_wire(inp['bundle']),0o440,BROKER)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);os.chmod(root,0o755)
            static=inp.get('static_dir')
            app,python=use_static(Path(static)) if static else prepare_static(root)
            endpoint=root/'endpoint';endpoint.mkdir(mode=0o711);os.chown(endpoint,BROKER,BROKER)
            bpath=root/'binding';ppath=root/'plan'
            bw=os.open(bpath,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);br=os.open(bpath,os.O_RDONLY)
            pw=os.open(ppath,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);pr=os.open(ppath,os.O_RDONLY)
            rpath=root/'protected-response';rw=os.open(rpath,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);rr=os.open(rpath,os.O_RDONLY)
            start_r,start_w=os.pipe();ready_r,ready_w=os.pipe();out_r,out_w=os.pipe();work_r,work_w=os.pipe()
            def broker():
                redirected=False
                try:
                    for x in (bw,pw,start_w,ready_r,out_r,work_r,work_w,rr):os.close(x)
                    drop(BROKER);assert os.read(start_r,1)==b'x';os.close(start_r)
                    listen=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                    listen.bind(str(endpoint/'sock'));os.chmod(endpoint/'sock',0o666);listen.listen(1);listen.settimeout(10)
                    os.write(ready_w,b'x');os.close(ready_w)
                    peer,_=listen.accept();listen.close()
                    # Re-map exact inherited descriptor numbers and run actual
                    # executable module, preserving actual kernel PID/start time.
                    targets=[fcntl.fcntl(x,fcntl.F_DUPFD_CLOEXEC,20) for x in (br,peer.fileno(),pr,out_w,rw)]
                    os.dup2(targets[3],1);os.dup2(targets[3],2);redirected=True
                    # Close original socket before remapping to avoid destructor
                    # closing a descriptor subsequently assigned to another file.
                    peer.close()
                    for new,old in zip((3,4,5),targets[:3]):os.dup2(old,new,inheritable=True)
                    os.dup2(targets[4],6,inheritable=True)
                    close_fds_except({0,1,2,3,4,5,6})
                    os.chdir(app)
                    os.execve(str(python),[str(python),'-B','-m','internal.runtime.provider_openai_a14_stage_positive_review'],
                        {'SMARTON_PROVIDER_BROKER_ENABLE':'disposable_openai_a14_positive_stage_review','PATH':'/usr/bin:/bin'})
                except BaseException as exc:
                    try:os.write(1 if redirected else out_w,json.dumps({'broker_setup_failure':type(exc).__name__,'line':traceback.extract_tb(exc.__traceback__)[-1].lineno}).encode())
                    except OSError:pass
                    os._exit(1)
            def worker():
                try:
                    for x in (bw,pw,br,pr,start_w,ready_w,out_r,out_w,work_r,rw,rr):os.close(x)
                    drop(WORKER);assert os.read(start_r,1)==b'x';os.close(start_r)
                    assert os.read(ready_r,1)==b'x';os.close(ready_r)
                    os.dup2(work_w,1);os.dup2(work_w,2)
                    null=os.open('/dev/null',os.O_RDONLY);os.dup2(null,0);os.close(null)
                    close_fds_except({0,1,2});os.chdir(app)
                    os.execve(str(python),[str(python),'-B',str(app/'worker_fixture.py'),'--worker',str(endpoint/'sock')],{'PATH':'/usr/bin:/bin'})
                except BaseException as exc:
                    try:os.write(1,json.dumps({'worker_setup_failure':type(exc).__name__,'line':traceback.extract_tb(exc.__traceback__)[-1].lineno}).encode())
                    except OSError:pass
                    os._exit(1)
            bp=os.fork()
            if bp==0:broker()
            wp=os.fork()
            if wp==0:worker()
            for x in (br,pr,start_r,ready_r,ready_w,out_w,work_w,rw):os.close(x)
            b=ProviderPeerBinding(WORKER,wp,_start_ticks(wp),BROKER,bp,_start_ticks(bp),inp['tenant'],inp['subject'],
                inp['worker_actor'],inp['job'],inp['generation'],inp['launch_sha'],inp['epoch'],
                inp['request_sha'],inp['payload_sha'],inp['shape_sha'],inp['expires'])
            raw=_wire(asdict(b))
            assert os.write(bw,raw)==len(raw);os.fchmod(bw,0o400);os.close(bw)
            plan=_wire({'purpose':PURPOSE,'database':inp['database'],
                       'binding_sha256':sha256(raw).hexdigest(),'plan_sha256':inp['plan_sha'],'source_sha256':inp['source_sha']})
            assert os.write(pw,plan)==len(plan);os.fchmod(pw,0o400);os.close(pw)
            os.write(start_w,b'xx');os.close(start_w)
            def read(fd):
                data=b''
                while True:
                    buf=os.read(fd,4096)
                    if not buf:break
                    data+=buf
                    assert len(data)<16384
                os.close(fd);return data
            message=read(out_r)
            worker_result=json.loads(read(work_r))
            broker_code=os.waitstatus_to_exitcode(os.waitpid(bp,0)[1])
            worker_code=os.waitstatus_to_exitcode(os.waitpid(wp,0)[1])
            if worker_code!=0 or broker_code!=78:
                try:broker_failure=json.loads(message)
                except (json.JSONDecodeError,UnicodeDecodeError):broker_failure={'broker_output':'unexpected'}
                return dict(canonical_metadata_consumed=False,broker_exit=broker_code,worker_exit=worker_code,
                    worker_result=worker_result,broker_failure=broker_failure)
            outcome={b'OpenAI provider broker: HOLD (single loopback request, reply unknown)\n':'lost-reply',
                     b'OpenAI provider broker: HOLD (authority revoked before bytes, admission unknown)\n':'revoked-before-wire'}.get(message,'denied')
            protected=os.pread(rr,384001,0);os.close(rr)
            observed=message==b'OpenAI A14 stage broker: HOLD (observed-response)\n'
            if observed:
                assert 0<len(protected)<=384000
                packet=json.loads(protected)
            else:
                assert protected==b''
                packet=None
            result=dict(positive_observed=observed,protected_response=packet,broker_exit=broker_code,**worker_result)
            import re
            diag=re.search(rb'REVIEW_BLOCKED ([a-z_]+) ([A-Za-z0-9_]+)',message)
            if diag:result['redacted_diagnostic']=' '.join(x.decode() for x in diag.groups())
            return result
    finally:
        # Strictly the two locally created disposable fixture files.
        for name in (DSN,CANONICAL_DSN,CA,WIRE_FILE,BUNDLE_FILE):
            try:(ROOT/name).unlink()
            except FileNotFoundError:pass
        ROOT.rmdir()

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--worker':
        worker_entry(sys.argv[2]);sys.exit(0)
    if len(sys.argv)==2 and sys.argv[1]=='--stage-static':
        assert os.geteuid()==0 and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_A14_STAGE_BROKER_DISPOSABLE_ONLY')=='yes'
        root=Path(tempfile.mkdtemp(prefix='smarton-a14-broker-static-',dir='/tmp'));os.chmod(root,0o755)
        try:prepare_static(root);print(str(root),flush=True)
        except BaseException:shutil.rmtree(root,ignore_errors=True);raise
        sys.exit(0)
    try:
        # synthetic fixture only: caller supplies a bounded JSON object via pipe
        raw=sys.stdin.buffer.read(1500001)
        assert 0<len(raw)<=1500000
        print(json.dumps(execute(json.loads(raw))),flush=True)
    except BaseException as exc:
        print(json.dumps({'fixture_setup_failure':type(exc).__name__,'line':traceback.extract_tb(exc.__traceback__)[-1].lineno}),flush=True)
        sys.exit(1)
