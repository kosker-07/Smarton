"""Disposable exact managed-stage attempt-worker RPC process fixture. No provider calls.

The root supervisor owns two immutable fixture files; the worker is a CLEAN EXEC,
not a fork of the password-bearing supervisor, and receives no DSN value/FD.
Both actual processes run in different Linux UID/GID/PID identities.
"""
from dataclasses import asdict
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sys
import tempfile
import time
import traceback

sys.path.insert(0,str(Path(__file__).resolve().parent if '--worker' in sys.argv else Path(__file__).resolve().parents[2]))
from internal.runtime.gm_metadata_peer_proposal import _start_ticks
from internal.runtime.managed_openai_four_late_v9_a14_claim_worker_rpc import (
    PURPOSE, ROOT, DSN, CA, signatures, AttemptWorkerClient, load_plan,
    _packet, _send, _wire,
)
WORKER=42101
BROKER=42102

def drop(uid):
    os.setgroups([]);os.setgid(uid);os.setuid(uid)

def no_ip_sockets():
    # Actual Linux seccomp fixture: only AF_UNIX new sockets/socketpairs.
    # No inherited IP descriptors. This is a fixture, not deployed sandbox proof.
    lib=ctypes.CDLL('libseccomp.so.2',use_errno=True)
    class ArgCmp(ctypes.Structure):
        _fields_=[('arg',ctypes.c_uint),('op',ctypes.c_int),('datum_a',ctypes.c_uint64),('datum_b',ctypes.c_uint64)]
    lib.seccomp_init.argtypes=[ctypes.c_uint32];lib.seccomp_init.restype=ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p];lib.seccomp_syscall_resolve_name.restype=ctypes.c_int
    lib.seccomp_rule_add_array.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint,ctypes.POINTER(ArgCmp)]
    lib.seccomp_load.argtypes=[ctypes.c_void_p];lib.seccomp_release.argtypes=[ctypes.c_void_p]
    ctx=lib.seccomp_init(0x7fff0000)
    if not ctx:raise RuntimeError('seccomp init')
    try:
        cmp=ArgCmp(0,1,socket.AF_UNIX,0)
        for name in (b'socket',b'socketpair'):
            if lib.seccomp_rule_add_array(ctx,0x00050000|errno.EPERM,lib.seccomp_syscall_resolve_name(name),1,ctypes.byref(cmp))!=0:
                raise RuntimeError('seccomp rule')
        if lib.seccomp_load(ctx)!=0:raise RuntimeError('seccomp load')
    finally:lib.seccomp_release(ctx)
    for af in (socket.AF_INET,socket.AF_INET6):
        try:s=socket.socket(af,socket.SOCK_STREAM);s.close()
        except OSError as exc:
            if exc.errno!=errno.EPERM:return False
        else:return False
    return True

def worker_entry(endpoint,mode):
    assert os.getuid()==WORKER and os.geteuid()==WORKER and os.getgroups()==[]
    assert set(os.environ)=={'PATH','LC_CTYPE'} or set(os.environ)=={'PATH'}
    try:
        secret_fd=os.open(ROOT/DSN,os.O_RDONLY|os.O_NOFOLLOW);os.close(secret_fd)
    except PermissionError:secret_denied=True
    else:secret_denied=False
    ip_denied=no_ip_sockets()
    result={'secret_denied':secret_denied,'ip_denied':ip_denied,'current':False,'claim':False,'terminal':False}
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(15);conn.connect(endpoint)
        if mode in ('wrong_request','forbidden_operation','bad_sequence'):
            p=load_plan(3)
            packet=_packet(p,1,'current')
            if mode=='wrong_request':packet['request_sha256']='0'*64
            elif mode=='forbidden_operation':packet['operation']='presend'
            else:packet['sequence']=2
            _send(conn,packet)
            try:result['wire_denied']=conn.recv(1024)==b''
            except ConnectionResetError:result['wire_denied']=True
        else:
            try:
                client=AttemptWorkerClient(conn,3)
                result['current']=client.current()
                if result['current']:
                    result['claim']=client.claim()
                    if result['claim'] and mode not in ('claim_only','replay'):result['terminal']=client.finish_unknown()
            except Exception:
                # Wrong authenticated peer plan denies entry before writes.
                result['entry_denied']=True
    print(json.dumps(result,sort_keys=True),flush=True)

def close_fds_except(keep):
    for name in os.listdir('/proc/self/fd'):
        fd=int(name)
        if fd not in keep:
            try:os.close(fd)
            except OSError:pass

def root_file(path,raw,mode,group=0):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    try:
        assert os.write(fd,raw)==len(raw)
        os.fchown(fd,0,group);os.fchmod(fd,mode)
    finally:os.close(fd)

def read_pipe(fd):
    data=b''
    while True:
        buf=os.read(fd,4096)
        if not buf:break
        data+=buf;assert len(data)<16384
    os.close(fd);return data

def run_one(root,app,python,inp,mode):
    endpoint=root/('ep-'+mode);endpoint.mkdir(mode=0o711);os.chown(endpoint,BROKER,BROKER)
    plan=root/('plan-'+mode)
    pw=os.open(plan,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);pr=os.open(plan,os.O_RDONLY)
    start_r,start_w=os.pipe();ready_r,ready_w=os.pipe();out_r,out_w=os.pipe();work_r,work_w=os.pipe()
    def broker():
        redirected=False
        try:
            for x in (pw,start_w,ready_r,out_r,work_r,work_w):os.close(x)
            drop(BROKER);assert os.read(start_r,1)==b'x';os.close(start_r)
            listener=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
            listener.bind(str(endpoint/'sock'));os.chmod(endpoint/'sock',0o666);listener.listen(1);listener.settimeout(10)
            os.write(ready_w,b'x');os.close(ready_w)
            peer,_=listener.accept();listener.close()
            targets=[fcntl.fcntl(x,fcntl.F_DUPFD_CLOEXEC,20) for x in (pr,peer.fileno(),out_w)]
            os.dup2(targets[2],1);os.dup2(targets[2],2);redirected=True
            peer.close()
            for new,old in zip((3,4),targets[:2]):os.dup2(old,new,inheritable=True)
            null=os.open('/dev/null',os.O_RDONLY);os.dup2(null,0);os.close(null)
            close_fds_except({0,1,2,3,4});os.chdir(app)
            os.execve(str(python),[str(python),'-B','-m','internal.runtime.managed_openai_four_late_v9_a14_claim_worker_rpc'],
                      {'SMARTON_ATTEMPT_RPC_ENABLE':'disposable_managed_openai_four_late_v9_a14_claim_metadata','PATH':'/usr/bin:/bin'})
        except BaseException as exc:
            try:os.write(1 if redirected else out_w,json.dumps({'broker_error':type(exc).__name__,'line':traceback.extract_tb(exc.__traceback__)[-1].lineno}).encode())
            except OSError:pass
            os._exit(1)
    def worker():
        redirected=False
        try:
            for x in (pw,start_w,ready_w,out_r,out_w,work_r):os.close(x)
            drop(WORKER);assert os.read(start_r,1)==b'x';os.close(start_r)
            assert os.read(ready_r,1)==b'x';os.close(ready_r)
            targets=[fcntl.fcntl(x,fcntl.F_DUPFD_CLOEXEC,20) for x in (pr,work_w)]
            os.dup2(targets[1],1);os.dup2(targets[1],2);redirected=True
            os.dup2(targets[0],3,inheritable=True)
            # Discard inherited stdin (supervisor password pipe) and ALL
            # descriptors except public plan and stdout. The clean exec also
            # discards the forked memory containing the fixture password.
            null=os.open('/dev/null',os.O_RDONLY);os.dup2(null,0);os.close(null)
            close_fds_except({0,1,2,3});os.chdir(app)
            os.execve(str(python),[str(python),'-B',str(app/'worker_fixture.py'),'--worker',str(endpoint/'sock'),mode],
                      {'PATH':'/usr/bin:/bin'})
        except BaseException as exc:
            try:os.write(1 if redirected else work_w,json.dumps({'worker_error':type(exc).__name__,'line':traceback.extract_tb(exc.__traceback__)[-1].lineno}).encode())
            except OSError:pass
            os._exit(1)
    bp=os.fork()
    if bp==0:broker()
    wp=os.fork()
    if wp==0:worker()
    for x in (pr,start_r,ready_r,ready_w,out_w,work_w):os.close(x)
    key=dict(inp['key']);pins=dict(inp['pins'])
    if mode=='wrong_generation':key['lease_generation']=2 if key['lease_generation']==1 else 1
    if mode=='bad_pin':pins[signatures(inp['stage'])[0]]='0'*64
    payload=dict(purpose=PURPOSE,stage=('A02' if inp['stage']=='A01' else 'A01') if mode=='wrong_stage' else inp['stage'],key=key,worker_uid=WORKER+(1 if mode=='wrong_peer' else 0),worker_pid=wp,
                 worker_start=_start_ticks(wp),broker_uid=BROKER,broker_pid=bp,broker_start=_start_ticks(bp),
                 expires_at=min(inp['expires'],int(time.time())+110),database=inp['database'],
                 authority_sha256=inp['authority_sha'],request_sha256=inp['request_sha'],
                 role_job=inp['role_job'],pins=pins)
    raw=_wire(payload);assert os.write(pw,raw)==len(raw);os.fchmod(pw,0o400);os.close(pw)
    os.write(start_w,b'xx');os.close(start_w)
    bout=read_pipe(out_r);wout=read_pipe(work_r)
    bcode=os.waitstatus_to_exitcode(os.waitpid(bp,0)[1]);wcode=os.waitstatus_to_exitcode(os.waitpid(wp,0)[1])
    try:result=json.loads(wout)
    except (ValueError,UnicodeError):result={'worker_output':'unexpected'}
    if bcode!=78 or wcode!=0 or bout!=b'managed OpenAI attempt worker RPC: HOLD (provider and output unavailable)\n':
        try:diagnostic=json.loads(bout)
        except (ValueError,UnicodeError):diagnostic={'broker_output':'unexpected'}
        return dict(broker_exit=bcode,worker_exit=wcode,broker_hold=False,result=result,diagnostic=diagnostic)
    return dict(broker_exit=bcode,worker_exit=wcode,broker_hold=True,result=result)

def prepare_static(root):
    app=root/'app';app.mkdir(mode=0o755)
    original=Path(__file__).resolve().parents[2]/'internal'
    shutil.copytree(original,app/'internal',symlinks=True,ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copyfile(Path(__file__),app/'worker_fixture.py');os.chmod(app/'worker_fixture.py',0o644)
    assert sys.prefix!=sys.base_prefix
    runtime=root/'runtime';shutil.copytree(sys.prefix,runtime,symlinks=True)
    for tree in (app,runtime):
        for directory,dirs,files in os.walk(tree,followlinks=False):
            os.chmod(directory,0o755)
            for name in files:
                file=Path(directory)/name
                if not file.is_symlink():
                    mode=file.stat().st_mode;os.chmod(file,0o755 if mode&0o111 else 0o644)
    entry=Path('runtime/managed_openai_four_late_v9_a14_claim_worker_rpc.py')
    assert (original/entry).read_bytes()==(app/'internal'/entry).read_bytes()
    python=runtime/'bin'/'python';assert python.exists()
    return app,python

def use_static(root):
    st=root.stat(follow_symlinks=False);assert root.parent==Path('/tmp') and root.name.startswith('smarton-a14-claim-static-') and st.st_uid==0 and (st.st_mode&0o777)==0o755 and not root.is_symlink()
    app=root/'app';runtime=root/'runtime'
    for d in (app,runtime):
        st=d.stat(follow_symlinks=False);assert st.st_uid==0 and (st.st_mode&0o022)==0 and not d.is_symlink()
    original=Path(__file__).resolve().parents[2]/'internal'
    entry=Path('runtime/managed_openai_four_late_v9_a14_claim_worker_rpc.py')
    assert (original/entry).read_bytes()==(app/'internal'/entry).read_bytes() and Path(__file__).read_bytes()==(app/'worker_fixture.py').read_bytes()
    python=runtime/'bin'/'python';assert python.exists()
    return app,python

def execute(inp):
    assert os.getuid()==0 and inp['fixture']=='disposable-pg16-managed-openai-four-late-v9-a14-claim-worker-rpc'
    assert inp['host']=='127.0.0.1' and inp['database']=='smarton_w07_service' and inp['port']==55432 and not ROOT.exists()
    assert type(inp['password']) is str and re.fullmatch('[A-Za-z0-9_]{32,128}',inp['password'])
    assert inp['stage']=='A14' and inp['modes'] in [['revoked'],['wrong_stage','forbidden_operation','claim_only','replay']]
    os.mkdir(ROOT,0o755)
    try:
        root_file(ROOT/CA,inp['ca'].encode(),0o444)
        dsn=(f"host=127.0.0.1 port=55432 dbname={inp['database']} user=role_attempt_runtime password={inp['password']} "
             f"sslmode=verify-full sslrootcert=/run/secrets/{CA} connect_timeout=3")
        root_file(ROOT/DSN,dsn.encode(),0o440,BROKER)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);os.chmod(root,0o755)
            static=inp.get('static_dir')
            app,python=use_static(Path(static)) if static else prepare_static(root)
            return {mode:run_one(root,app,python,inp,mode) for mode in inp['modes']}
    finally:
        for name in (DSN,CA):
            try:(ROOT/name).unlink()
            except FileNotFoundError:pass
        ROOT.rmdir()

if __name__=='__main__':
    try:
        if len(sys.argv)==4 and sys.argv[1]=='--worker':
            worker_entry(sys.argv[2],sys.argv[3])
        elif sys.argv[1:]==['--stage-static']:
            assert os.getuid()==0 and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_GM_ACTUAL_SETUP_ONLY')=='yes'
            root=Path(tempfile.mkdtemp(prefix='smarton-a14-claim-static-',dir='/tmp'));os.chmod(root,0o755)
            try:prepare_static(root);print(str(root),flush=True)
            except BaseException:shutil.rmtree(root,ignore_errors=True);raise
        else:
            raw=sys.stdin.buffer.read(65537);assert 0<len(raw)<=65536 and len(sys.argv)==1
            print(json.dumps(execute(json.loads(raw))),flush=True)
    except BaseException as exc:
        print(json.dumps({'fixture_failure':type(exc).__name__,'line':traceback.extract_tb(exc.__traceback__)[-1].lineno}),flush=True)
        sys.exit(1)
