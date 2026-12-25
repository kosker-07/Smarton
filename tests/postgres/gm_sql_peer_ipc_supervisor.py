"""Disposable root supervisor: real separate UID peers and separate DB roles.
No raw data; root-owned inherited descriptor, each child opens only own DSN.
Invoked only by fixture probe, no production listener or provisioning.
"""
import json,os,socket,stat,sys,tempfile,time
from contextlib import contextmanager
from pathlib import Path
import psycopg
from internal.runtime.gm_metadata_peer_proposal import MetadataPeer,_wire,_start_ticks
from internal.runtime.gm_sql_metadata_peer_proposal import ScopeMetadata,SQLMetadataPeerLock,static_peer_fields
from internal.runtime.gm_raw_sql_peer_proposal import RawScopeMetadata,raw_peer_fields
from internal.runtime.gm_raw_metadata_launch import run_once as raw_launch

def read_root(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o400 or not 0<st.st_size<=limit:
            raise ValueError("fixture root secret shape")
        return os.read(fd,limit+1)
    finally:os.close(fd)

def run(config_path,source_path,custody_path,ca_path=None):
    assert os.geteuid()==0
    original=json.loads(read_root(config_path,4096))
    raw=original.get("kind")=="gm-raw-live-metadata-v1"
    assert original["database"]=="smarton_w07_service"
    if raw:
        assert original.keys()=={"kind","scope","database","host","port","ca_sha256"} and ca_path is not None
    else:
        assert original.keys()=={"scope","database"} and ca_path is None
    scope=(RawScopeMetadata if raw else ScopeMetadata)(**original["scope"])
    if raw:
        assert (scope.source_uid,scope.custody_uid)==(42001,42002)
    else:
        assert type(scope.require_form2) is bool
    fields=raw_peer_fields if raw else static_peer_fields
    with tempfile.TemporaryDirectory() as tmp:
        os.chmod(tmp,0o755)
        directory=tmp+"/endpoint";os.mkdir(directory,0o711);os.chown(directory,42002,42002)
        path=directory+"/sock"
        f=tmp+"/binding";write=os.open(f,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);read=os.open(f,os.O_RDONLY)
        start_r,start_w=os.pipe();ready_r,ready_w=os.pipe();result_r,result_w=os.pipe()
        def child(side,uid,secret):
            try:
                os.close(write)
                # Raw product entry opens only the role's own inherited
                # descriptors as root, then reads its DSN after setuid and
                # successful actual kernel-peer auth. Legacy path unchanged.
                if raw:
                    scope_fd=os.open(config_path,os.O_RDONLY|os.O_NOFOLLOW)
                    dsn_fd=os.open(secret,os.O_RDONLY|os.O_NOFOLLOW)
                    ca_fd=os.open(ca_path,os.O_RDONLY|os.O_NOFOLLOW)
                else:
                    dsn=read_root(secret,4096).decode("ascii")
                os.setgroups([]);os.setgid(uid);os.setuid(uid)
                os.read(start_r,1)
                if side=="custody":
                    listener=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                    listener.bind(path);os.chmod(path,0o666);listener.listen(1);listener.settimeout(20)
                    os.write(ready_w,b"y");conn,_=listener.accept();listener.close()
                else:
                    os.read(ready_r,1);conn=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET);conn.settimeout(20);conn.connect(path)
                if raw:
                    diag={"actual_raw_product_launch_entry":True}
                    result=raw_launch(side=side,binding_fd=read,scope_fd=scope_fd,dsn_fd=dsn_fd,ca_fd=ca_fd,connected=conn,enabled=True,status_sink=diag.update)
                    report={"side":side,"ok":result is not None,"both_false":result is not None and result.source_access_authorized is False and result.storage_read_authorized is False,"diagnostic_only":diag}
                    os.write(result_w,(_wire(report)+b"\n"))
                    for fd in (scope_fd,dsn_fd,ca_fd):os.close(fd)
                    os._exit(0)
                role="gm_plan_projector" if side=="source" else "customer_strategy_gm_custody_reader"
                with psycopg.connect(dsn,autocommit=False) as pre:
                    actual=pre.execute("SELECT current_database(),current_user,session_user,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone()
                    if actual!=(original["database"],role,role,True):raise RuntimeError("fixture SQL TLS identity")
                lock=SQLMetadataPeerLock(side=side,scope=scope,expected_database=original["database"],
                    connections=lambda:psycopg.connect(dsn,autocommit=False),enabled=True,custody_wait_seconds=25)
                diag={"sql_role_tls":True,"lock_called":False,"lock_entered":False,"current_calls":0,"current_ok":0,"lock_exit":False}
                @contextmanager
                def instrument(binding):
                    diag["lock_called"]=True;start=time.monotonic()
                    try:
                        with lock(binding) as current:
                            diag["lock_entered"]=True;diag["enter_ms"]=int((time.monotonic()-start)*1000)
                            def checked():
                                t=time.monotonic();v=current();diag["current_calls"]+=1;diag["current_ok"]+=int(v is not None)
                                diag["current_last_ms"]=int((time.monotonic()-t)*1000);return v
                            yield checked
                        diag["lock_exit"]=True
                    except Exception as exc:
                        diag["lock_error"]=type(exc).__name__
                        raise
                peer=MetadataPeer(read,side=side,lock=instrument,enabled=True)
                diag["kernel_peer_initial"]=peer._binding is not None and peer._peer(conn,peer._binding)
                result=peer.exchange(conn)
                report={"side":side,"ok":result is not None,"both_false":result is not None and result.source_access_authorized is False and result.storage_read_authorized is False,"diagnostic_only":diag}
                os.write(result_w,(_wire(report)+b"\n"))
            except BaseException as exc:
                os.write(result_w,(_wire({"side":side,"error":type(exc).__name__})+b"\n"));os._exit(1)
            os._exit(0)
        cp=os.fork()
        if cp==0:child("custody",42002,custody_path)
        sp=os.fork()
        if sp==0:child("source",42001,source_path)
        try:
            expiry=min(int(time.time())+90,scope.enrollment_expires_at)
            binding=dict(source_uid=42001,source_pid=sp,source_start_ticks=_start_ticks(sp),
                custody_uid=42002,custody_pid=cp,custody_start_ticks=_start_ticks(cp),**fields(scope,expiry))
            os.write(write,_wire(binding));os.close(write);os.chmod(f,0o400)
            os.write(start_w,b"yy");os.close(result_w)
            results=[]
            with os.fdopen(result_r) as inp:
                for _ in range(2):results.append(json.loads(inp.readline()))
            status=[os.waitpid(pid,0)[1] for pid in (sp,cp)]
            print(json.dumps({"actual_separate_uid_sql_metadata_peer":True,"results":results,"exit_success":status==[0,0],"raw":False}))
        finally:
            for fd in (read,start_r,start_w,ready_r,ready_w):os.close(fd)
if __name__=="__main__":
    if len(sys.argv) not in (4,5):raise SystemExit(2)
    run(*sys.argv[1:])
