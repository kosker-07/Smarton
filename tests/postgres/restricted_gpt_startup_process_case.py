"""Hosted disposable PG16 restricted-GPT admission: actual root-FD executable.

Only synthetic fixture DSN and public disposable CA via bounded stdin to local
supervisor. Worker-equivalent UID has no access to broker files. No real key.
"""
import fcntl
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import traceback

BROKER=42161
WORKER=42162

def write_root(path,data,mode):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    try:
        assert os.write(fd,data)==len(data)
        os.fchown(fd,0,0);os.fchmod(fd,mode)
    finally:os.close(fd)

def drop(uid):
    os.setgroups([]);os.setgid(uid);os.setuid(uid)

def close_except(keep):
    for name in os.listdir('/proc/self/fd'):
        fd=int(name)
        if fd not in keep:
            try:os.close(fd)
            except OSError:pass

def one(root,python,app,plan,dsn,ca,name,overrides=None,env=None):
    files=[]
    for suffix,data,mode in [('plan',json.dumps(plan,sort_keys=True,separators=(',',':')).encode(),0o400),
                             ('dsn',dsn.encode(),0o400),('ca',ca.encode(),0o444)]:
        path=root/(name+'-'+suffix);write_root(path,data,mode);files.append(path)
    # Real independent worker UID cannot open credential material. It never
    # inherits the broker-only descriptors, so this checks actual OS custody.
    worker_r,worker_w=os.pipe()
    pid=os.fork()
    if pid==0:
        try:
            os.close(worker_r);drop(WORKER)
            try:files[1].read_bytes()
            except PermissionError:os.write(worker_w,b'closed');os._exit(0)
            os._exit(1)
        except BaseException:os._exit(2)
    os.close(worker_w);blocked=os.read(worker_r,32)==b'closed';os.close(worker_r)
    assert os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])==0 and blocked
    fds=[os.open(p,os.O_RDONLY) for p in files]
    out_r,out_w=os.pipe()
    pid=os.fork()
    if pid==0:
        try:
            os.close(out_r)
            staged=[fcntl.fcntl(fd,fcntl.F_DUPFD_CLOEXEC,20) for fd in (*fds,out_w)]
            os.dup2(staged[3],1);os.dup2(staged[3],2)
            for target,source in zip((3,4,5),staged[:3]):os.dup2(source,target,inheritable=True)
            close_except({0,1,2,3,4,5})
            if not overrides or not overrides.get('root'):drop(BROKER)
            os.chdir(app)
            e={'SMARTON_RESTRICTED_GPT_PREFLIGHT':'authorized_metadata_only','PATH':'/usr/bin:/bin'}
            if env:e.update(env)
            os.execve(str(python),[str(python),'-B','-m','internal.runtime.restricted_gpt_draft_startup'],e)
        except BaseException:
            os.write(1,b'fixture broker exec failed');os._exit(1)
    for fd in fds:os.close(fd)
    os.close(out_w)
    raw=b''
    while True:
        part=os.read(out_r,1024)
        if not part:break
        raw+=part;assert len(raw)<4096
    os.close(out_r);code=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
    for p in files:p.unlink()
    # Product emits only a fixed HOLD code, never a plan value.
    assert code==78 and raw.startswith(b'restricted GPT: HOLD_') and raw.count(b'\n')==1
    return raw.decode().strip().removeprefix('restricted GPT: ')

def execute(inp):
    assert os.getuid()==0 and inp['fixture']=='disposable-pg16-restricted-gpt-startup'
    assert inp['host']=='127.0.0.1' and inp['database']=='smarton_w07_service' and inp['port']==55432
    assert inp['password'].startswith('fixture_')
    plan=inp['plan']
    assert (plan['broker_uid'],plan['broker_gid'],plan['database'],plan['host'],plan['port'])==(BROKER,BROKER,inp['database'],inp['host'],inp['port'])
    dsn=(f"host=127.0.0.1 port=55432 dbname={inp['database']} user=role_attempt_runtime password={inp['password']} "
         "sslmode=verify-full sslrootcert=/proc/self/fd/5 connect_timeout=3")
    ca=inp['ca']
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);root.chmod(0o755);app=root/'app';app.mkdir(mode=0o755)
        original=Path(__file__).resolve().parents[2]/'internal'
        shutil.copytree(original,app/'internal',symlinks=True,ignore=shutil.ignore_patterns('__pycache__'))
        assert sys.prefix!=sys.base_prefix
        runtime=root/'runtime';shutil.copytree(sys.prefix,runtime,symlinks=True)
        for tree in (app,runtime):
            for directory,dirs,files in os.walk(tree,followlinks=False):
                os.chmod(directory,0o755)
                for name in files:
                    p=Path(directory)/name
                    if not p.is_symlink():p.chmod(0o755 if p.stat().st_mode&0o111 else 0o644)
        assert (original/'runtime/restricted_gpt_draft_startup.py').read_bytes()==(app/'internal/runtime/restricted_gpt_draft_startup.py').read_bytes()
        python=runtime/'bin/python'
        cases={
            'exact_current':(plan,None,None),
            'wrong_payload':({**plan,'payload_sha256':'1'*64},None,None),
            'wrong_receipt':({**plan,'source_receipt_sha256':'2'*64},None,None),
            'wrong_request':({**plan,'request_key':'3'*48},None,None),
            'over_cap':({**plan,'cap_microusd':100_000_001},None,None),
            'wrong_process':({**plan,'broker_uid':BROKER+1},None,None),
            'ambient_credential':(plan,None,{'OPENAI_API_KEY':'fixture-only-not-a-real-key'}),
            'root_denied':(plan,{'root':True},None),
        }
        return {k:one(root,python,app,p,dsn,ca,k,overrides,env) for k,(p,overrides,env) in cases.items()}

if __name__=='__main__':
    try:
        data=sys.stdin.buffer.read(16385);assert 0<len(data)<=16384
        print(json.dumps(execute(json.loads(data))),flush=True)
    except BaseException as exc:
        print(json.dumps({'fixture_failure':type(exc).__name__,'line':traceback.extract_tb(exc.__traceback__)[-1].lineno}),flush=True)
        sys.exit(1)
