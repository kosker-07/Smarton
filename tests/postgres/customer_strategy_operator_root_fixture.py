"""Synthetic hosted only: exact root FD launches for the two independent DB roles."""
import fcntl,json,os,shutil,sys,tempfile
from pathlib import Path
from hashlib import sha256
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
ROLE_UID={'start':42171,'round':42172}

def launch(app,python,root,p,password,ca,cert,key,variant):
    mode=p['mode'];uid=ROLE_UID[mode];role={'start':'customer_strategy_starter','round':'customer_strategy_dispatcher'}[mode]
    dsn=f'host=smarton-customer-db.railway.internal port=5432 dbname=smarton user={role} password={password} sslmode=verify-full sslrootcert=/proc/self/fd/5 sslcert=/proc/self/fd/6 sslkey=/proc/self/fd/7 connect_timeout=3'
    p={**p,'uid':uid,'gid':uid,'db_ca_sha256':sha256(ca).hexdigest(),'client_cert_sha256':sha256(x509.load_pem_x509_certificate(cert).public_bytes(Encoding.DER)).hexdigest()}
    if variant=='wrong_uid':p['uid']=uid+5
    files=[]
    for name,value,perm,group in (('plan',json.dumps(p,separators=(',',':')).encode(),0o400,0),('dsn',dsn.encode(),0o400,0),('ca',ca,0o444,0),('cert',cert,0o444,0),('key',key,0o440,uid)):
        path=root/name;fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        try:
            assert os.write(fd,value)==len(value);os.fchown(fd,0,group);os.fchmod(fd,perm)
        finally:os.close(fd)
        files.append(path)
    # Distinct worker cannot open the database password or client key.
    pid=os.fork()
    if pid==0:
        try:
            os.setgroups([]);os.setgid(42173);os.setuid(42173)
            for f in (files[1],files[4]):
                try:f.read_bytes()
                except PermissionError:continue
                os._exit(1)
            os._exit(0)
        except Exception:os._exit(2)
    assert os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])==0
    fds=[os.open(x,os.O_RDONLY) for x in files];r,w=os.pipe();pid=os.fork()
    if pid==0:
        try:
            os.close(r);staged=[fcntl.fcntl(f,fcntl.F_DUPFD_CLOEXEC,20) for f in (*fds,w)]
            os.dup2(staged[-1],1);os.dup2(staged[-1],2)
            for target,source in zip(range(3,8),staged[:-1]):os.dup2(source,target,inheritable=True)
            for name in os.listdir('/proc/self/fd'):
                fd=int(name)
                if fd not in range(0,8):
                    try:os.close(fd)
                    except OSError:pass
            if variant!='root':os.setgroups([]);os.setgid(uid);os.setuid(uid)
            os.chdir(app);env={'PATH':'/usr/bin:/bin','SMARTON_CUSTOMER_STRATEGY_OPERATOR_ENABLE':'approved_once'}
            if variant=='ambient':env['OPENAI_API_KEY']='fixture-only'
            os.execve(str(python),[str(python),'-B','-m','internal.runtime.customer_strategy_operator_process'],env)
        except BaseException:os.write(1,b'fixture child failed\n');os._exit(1)
    for f in fds:os.close(f)
    os.close(w);result=b''
    while True:
        x=os.read(r,1024)
        if not x:break
        result+=x;assert len(result)<4096
    os.close(r);code=os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
    for f in files:f.unlink()
    assert result.startswith(b'customer strategy operator: ') and result.count(b'\n')==1
    outcome=result.decode().strip().removeprefix('customer strategy operator: ')
    assert code==(78 if outcome in ('HOLD','UNCLEAR','UNKNOWN') else 0)
    return outcome

def main():
    assert os.getuid()==0
    raw=sys.stdin.buffer.read(32769);assert 0<len(raw)<=32768
    o=json.loads(raw);assert o['fixture']=='disposable-strategy-operator-mtls-v1' and o['password'].startswith('fixture_')
    p=o['plan'];assert p['mode'] in ROLE_UID and o['variant'] in ('normal','wrong_uid','root','ambient')
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);root.chmod(0o755);app=root/'app';app.mkdir();source=Path(__file__).resolve().parents[2]/'internal'
        shutil.copytree(source,app/'internal',symlinks=True,ignore=shutil.ignore_patterns('__pycache__'))
        assert sys.prefix!=sys.base_prefix
        runtime=root/'runtime';shutil.copytree(sys.prefix,runtime,symlinks=True)
        for tree in (app,runtime):
            for directory,dirs,files in os.walk(tree,followlinks=False):
                os.chmod(directory,0o755)
                for n in files:
                    f=Path(directory)/n
                    if not f.is_symlink():f.chmod(0o755 if f.stat().st_mode&0o111 else 0o644)
        assert (source/'runtime/customer_strategy_operator_process.py').read_bytes()==(app/'internal/runtime/customer_strategy_operator_process.py').read_bytes()
        outcome=launch(app,runtime/'bin/python',root,p,o['password'],o['ca'].encode(),o['cert'].encode(),o['key'].encode(),o['variant'])
    print(json.dumps({'outcome':outcome,'actual_root_fd_process':True}))
if __name__=='__main__':
    try:main()
    except BaseException as exc:
        import traceback
        print(json.dumps({'fixture_failure':type(exc).__name__,'line':traceback.extract_tb(exc.__traceback__)[-1].lineno}));raise SystemExit(1)
