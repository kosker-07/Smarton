"""Disposable exact A14 attempt-worker RPC process fixture. No provider calls.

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
from internal.runtime.attempt_worker_rpc import (
    PURPOSE, ROOT, DSN, CA, SIGNATURES, AttemptWorkerClient, load_plan,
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
            result['wire_denied']=conn.recv(1024)==b''
        else:
            try:
                client=AttemptWorkerClient(conn,3)
                result['current']=client.current()
                if result['current']:
                    result['claim']=client.claim()
                    if result['claim']:result['terminal']=client.finish_unknown()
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
            os.execve(str(python),[str(python),'-B','-m','internal.runtime.attempt_worker_rpc'],
                      {'SMARTON_ATTEMPT_RPC_ENABLE':'authorized_a14_attempt_metadata','PATH':'/usr/bin:/bin'})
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
    if mode=='bad_pin':pins[SIGNATURES[0]]='0'*64
    payload=dict(purpose=PURPOSE,key=key,worker_uid=WORKER+(1 if mode=='wrong_peer' else 0),worker_pid=wp,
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
    if bcode!=78 or wcode!=0 or bout!=b'attempt worker RPC: HOLD (provider and output unavailable)\n':
        try:diagnostic=json.loads(bout)
        except (ValueError,UnicodeError):diagnostic={'broker_output':'unexpected'}
        return dict(broker_exit=bcode,worker_exit=wcode,broker_hold=False,result=result,diagnostic=diagnostic)
    return dict(broker_exit=bcode,worker_exit=wcode,broker_hold=True,result=result)

def execute(inp):
    assert os.getuid()==0 and inp['fixture']=='disposable-pg16-a14-attempt-worker-rpc'
    assert inp['host']=='127.0.0.1' and inp['database']=='smarton_w07_service' and inp['port']==55432 and not ROOT.exists()
    assert type(inp['password']) is str and re.fullmatch('[A-Za-z0-9_]{32,128}',inp['password'])
    assert inp['modes'] in [['revoked'],['wrong_request','forbidden_operation','bad_sequence','bad_pin','wrong_generation','wrong_peer','valid','replay']]
    os.mkdir(ROOT,0o755)
    try:
        root_file(ROOT/CA,inp['ca'].encode(),0o444)
        dsn=(f"host=127.0.0.1 port=55432 dbname={inp['database']} user=role_attempt_runtime password={inp['password']} "
             f"sslmode=verify-full sslrootcert=/run/secrets/{CA} connect_timeout=3")
        root_file(ROOT/DSN,dsn.encode(),0o440,BROKER)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);os.chmod(root,0o755)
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
            entry=Path('runtime/attempt_worker_rpc.py')
            assert (original/entry).read_bytes()==(app/'internal'/entry).read_bytes()
            python=runtime/'bin'/'python';assert python.exists()
            return {mode:run_one(root,app,python,inp,mode) for mode in inp['modes']}
    finally:
        for name in (DSN,CA):
            try:(ROOT/name).unlink()
            except FileNotFoundError:pass
        ROOT.rmdir()

def run_pg_case(factory,admin,t,s,key,a,req,owner,root_key,call,fixture_sql,check):
    # The fixture's exact SQL overlays were installed from the checked source;
    # only this disposable operator derives pins from that isolated catalog.
    # Product provisioners must instead independently pin the reviewed SQL.
    import subprocess
    import w07_service_harness as pg
    from psycopg import sql
    from internal.skills.role_attempts import _digest
    assert os.environ.get('SMARTON_055_DISPOSABLE_ONLY')=='yes' and pg.HOST=='127.0.0.1' and pg.ADMIN_USER=='smarton_ci'
    with admin() as c:
        pins={sig:c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure(%s)",(sig,)).fetchone()[0] for sig in SIGNATURES}
        old_config=dict(x.split('=',1) for x in (c.execute("SELECT rolconfig FROM pg_roles WHERE rolname='role_attempt_runtime'").fetchone()[0] or []))
        for setting in ('log_parameter_max_length','log_parameter_max_length_on_error'):
            c.execute('ALTER ROLE role_attempt_runtime SET '+setting+'=0')
        c.commit()
    def attempt_row():
        with admin() as c:
            return c.execute("SELECT state,request_sha256,output_sha256,raw_reply_sha256,input_tokens,output_tokens,cost_microusd,presend_at FROM snapshot_v1.role_attempt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(t,s,key.job_id)).fetchall()
    def invoke(modes):
        inp={'fixture':'disposable-pg16-a14-attempt-worker-rpc','host':pg.HOST,
            'port':int(pg.PORT),'database':pg.DB,'password':pg.ROLES['role_attempt_runtime'],
            'ca':Path(os.environ['ROLE052_TEST_CA']).read_text(),'key':asdict(key),'role_job':asdict(a.role_job),
            'authority_sha':_digest(a),'request_sha':req.request_sha256,'pins':pins,
            'expires':min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at),'modes':modes}
        r=subprocess.run(['sudo','-n',sys.executable,str(Path(__file__))],input=json.dumps(inp).encode(),capture_output=True,timeout=180)
        assert not r.stderr and inp['password'].encode() not in r.stdout
        result=json.loads(r.stdout)
        assert r.returncode==0 and set(result)==set(modes),result
        for mode in modes:
            v=result[mode];assert v['broker_exit']==78 and v['worker_exit']==0 and v['broker_hold'],(mode,v)
            check('worker_rpc_'+mode+'_actual_separate_uid_no_key_no_ip',(v['result']['secret_denied'],v['result']['ip_denied']),(True,True))
        return {mode:result[mode]['result'] for mode in modes}
    try:
        check('worker_rpc_before_no_attempt',attempt_row(),[])
        check('worker_rpc_actual_manifest_revoke',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(s,root_key)),True)
        revoked=invoke(['revoked'])['revoked']
        check('worker_rpc_actual_revocation_blocks_current_and_claim',(revoked['current'],revoked['claim'],revoked['terminal']), (False,False,False))
        check('worker_rpc_revocation_no_attempt',attempt_row(),[])
        # Exact synthetic fixture restoration, never production.
        fixture_sql("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,s,root_key))
        modes=['wrong_request','forbidden_operation','bad_sequence','bad_pin','wrong_generation','wrong_peer','valid','replay']
        rows=invoke(modes)
        for name in ('wrong_request','forbidden_operation','bad_sequence'):
            check('worker_rpc_'+name+'_wire_denied',rows[name]['wire_denied'],True)
        for name in ('bad_pin','wrong_generation','wrong_peer'):
            check('worker_rpc_'+name+'_canonical_denied',(rows[name]['current'],rows[name]['claim'],rows[name]['terminal']),(False,False,False))
        check('worker_rpc_actual_current_claim_terminal',(rows['valid']['current'],rows['valid']['claim'],rows['valid']['terminal']),(True,True,True))
        check('worker_rpc_terminal_replay_denied',(rows['replay']['claim'],rows['replay']['terminal']),(False,False))
        check('worker_rpc_one_terminal_no_presend_output_or_usage',attempt_row(),[('UNKNOWN_EXTERNAL',req.request_sha256,None,None,None,None,None,None)])
        with admin() as c:
            check('worker_rpc_held_unknown_and_no_dispatch',c.execute("SELECT (SELECT state FROM snapshot_v1.outbox WHERE tenant_id=%s AND request_key=%s),(SELECT count(*) FROM snapshot_v1.production_dispatch WHERE job_id=%s),(SELECT count(*) FROM snapshot_v1.deepseek_presend WHERE job_id=%s)",(t,a.reservation_id,key.job_id,key.job_id)).fetchone(),('UNKNOWN_EXTERNAL',0,0))
    finally:
        with admin() as c:
            for setting in ('log_parameter_max_length','log_parameter_max_length_on_error'):
                if setting in old_config:c.execute(sql.SQL('ALTER ROLE role_attempt_runtime SET {} TO {}').format(sql.Identifier(setting),sql.Literal(old_config[setting])))
                else:c.execute(sql.SQL('ALTER ROLE role_attempt_runtime RESET {}').format(sql.Identifier(setting)))
            c.commit()

if __name__=='__main__':
    try:
        if len(sys.argv)==4 and sys.argv[1]=='--worker':
            worker_entry(sys.argv[2],sys.argv[3])
        else:
            raw=sys.stdin.buffer.read(65537);assert 0<len(raw)<=65536 and len(sys.argv)==1
            print(json.dumps(execute(json.loads(raw))),flush=True)
    except BaseException as exc:
        print(json.dumps({'fixture_failure':type(exc).__name__,'line':traceback.extract_tb(exc.__traceback__)[-1].lineno}),flush=True)
        sys.exit(1)
