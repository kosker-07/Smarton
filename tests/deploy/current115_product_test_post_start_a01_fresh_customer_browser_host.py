"""Dormant root-owned lifecycle for the fixed synthetic customer browser.

The final observer, not this launcher, reads the one-shot stdout event and
independently verifies callback/PG. No real credentials or external hosts.
Actual combined host profile and custody still require independent review.
"""
from contextlib import contextmanager
from dataclasses import asdict,dataclass
from pathlib import Path
import fcntl,os,pwd,re,select,signal,stat,subprocess,sys,threading,time
from internal.runtime.current115_product_test_native_identity import canonical,digest,NativePrecursorApproval,SyntheticUser
from tests.deploy.current115_product_test_post_start_a01 import PhaseOne,need,hexn
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy import current115_product_test_post_start_a01_fresh_customer_browser as browser
from tests.deploy import current115_product_test_post_start_a01_final_customer_observer as witness
from tests.deploy import current115_product_test_post_start_a01_final_observer as final
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy import current115_product_test_post_start_a01_fresh_auth_host as auth_host

def gate():
    profile.gate()

def _identity(s):
    return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def plan_bytes(*,binding,phase1,identity,projection,scope_sha,customer,issuer_pin,customer_pin,now):
    """Pure fixed plan serialization, not independent operational authority."""
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and type(identity) is NativePrecursorApproval and type(projection) is auth_host.AuthOnlyProjection)
    need(phase1.binding_sha==binding.digest and phase1.execution_authorized is projection.execution_authorized is False)
    i=identity.record();b=binding.record();need((projection.binding_sha,projection.phase1_commitment,projection.fresh_identity_sha)==(binding.digest,phase1.commitment,identity.digest))
    need(type(customer) is SyntheticUser and customer.external_sub==i["customer_external_sub"] and (i["tenant"],i["actors"])==(b["tenant"],b["actors"]) and identity.digest!=b["identity_approval_sha"] and projection.native_policy_sha!=b["native_key_policy_sha"])
    need(type(now) is int and now<projection.expires_at<=min(now+120,i["expires_at"],phase1.deadline_us//1000000))
    v=dict(purpose=browser.PURPOSE,scope_sha=scope_sha,issuer_policy_sha=projection.native_policy_sha,issuer_ip=i["issuer_ui_ip"],customer_ip=i["app_ui_ip"],ui_cidr=i["ui_cidr"],issuer_pin=issuer_pin,customer_pin=customer_pin,customer=asdict(customer),expires_at=projection.expires_at)
    raw=canonical(v);browser.parse_plan(raw,expected_sha=digest(raw),now=now);return raw

def locator_bytes(*,binding_sha,phase1_commitment,native_token,scope_sha,policy_sha,plan_sha,pid,startticks,uid,gid,plan_dev,plan_ino,dir_dev,dir_ino):
    need(all(hexn(x,64) for x in (binding_sha,phase1_commitment,scope_sha,policy_sha,plan_sha)))
    need(type(native_token) is str and re.fullmatch(r"[a-f0-9]{12}",native_token) is not None)
    need(all(type(x) is int and x>0 for x in (pid,startticks,uid,gid,plan_dev,plan_ino,dir_dev,dir_ino)) and uid!=65534 and gid!=65534)
    v=dict(purpose=witness.PURPOSE,binding_sha=binding_sha,phase1_commitment=phase1_commitment,native_token=native_token,scope_sha=scope_sha,policy_sha=policy_sha,browser_pid=pid,browser_startticks=startticks,browser_uid=uid,browser_gid=gid,plan_sha=plan_sha,plan_dev=plan_dev,plan_ino=plan_ino,browser_dir_dev=dir_dev,browser_dir_ino=dir_ino)
    need(set(v)==witness.FIELDS);return canonical(v)

def _write_exclusive(dirfd,name,raw,*,gid,mode):
    gate();need(name in ("fresh-customer-plan.json",witness.LOCATOR) and type(raw) is bytes and 0<len(raw)<=8192)
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode,dir_fd=dirfd)
    try:
        os.fchown(fd,0,gid);os.fchmod(fd,mode);need(os.write(fd,raw)==len(raw));os.fsync(fd)
        a=os.fstat(fd);need((a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink,a.st_size)==(0,gid,mode,1,len(raw)) and _identity(a)==_identity(os.stat(name,dir_fd=dirfd,follow_symlinks=False)))
    finally:os.close(fd)
    os.fsync(dirfd);return a

def _owned_ticks(proc):
    # Cleanup after expiry must not depend on the expired authorization gate.
    # This verifies ONLY the exact already-created child of this parent.
    need(type(proc) is subprocess.Popen and proc.poll() is None)
    value=profile.common._proc_stat((Path("/proc")/str(proc.pid)/"stat").read_bytes(),proc.pid)
    need(value[0]==os.getpid() and type(value[1]) is int and value[1]>0 and os.getpgid(proc.pid)==proc.pid)
    return value[1]

def _start_ticks(proc):
    gate();return _owned_ticks(proc)

def _fixed_env(uid,gid):
    gate()
    from tests.deploy.current115_product_test_phase2_native_identity_only_run import _reviewed_browsers_path
    pw=pwd.getpwuid(uid);need(pw.pw_uid==uid and pw.pw_gid==gid and uid not in (0,65534) and gid not in (0,65534))
    browsers=_reviewed_browsers_path(os.environ["RUNNER_TEMP"],os.environ["PLAYWRIGHT_BROWSERS_PATH"],pw.pw_dir,uid)
    root=profile.ROOT
    return {"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":pw.pw_dir,"PYTHONPATH":str(root)+":"+str(root/"tests/deploy")+":"+str(root/"tests/postgres"),"PYTHONDONTWRITEBYTECODE":"1","PYTHONNOUSERSITE":"1","PLAYWRIGHT_BROWSERS_PATH":str(browsers),"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes"}

@dataclass(frozen=True,slots=True,repr=False)
class CustomerBrowserProcess:
    pid:int
    startticks:int
    event_read_fd:int
    expires_at:int
    locator_sha:str
    execution_authorized:bool=False

def _terminate_owned(proc,startticks):
    if proc.poll() is None:
        try:
            need(_owned_ticks(proc)==startticks)
            os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError:
            if proc.poll() is None:raise
        proc.wait(timeout=3)

def _ack_origin(fd,child):
    gate();need(type(fd) is int and fd>=3 and type(child) is subprocess.Popen and child.poll() is None)
    parent,_=profile._proc(os.getpid(),"parent")
    observed,fds=profile._proc(child.pid,"child");need(observed[0]==os.getpid() and len(fds)==6)
    a=os.fstat(fd);path=Path("/proc")/str(child.pid)/"fd"/str(fds[5]);b=path.stat()
    flags=fcntl.fcntl(fd,fcntl.F_GETFL);other=profile._remote_flags(path)
    need(stat.S_ISFIFO(a.st_mode) and stat.S_ISFIFO(b.st_mode) and (a.st_uid,a.st_gid,b.st_uid,b.st_gid)==(0,0,0,0) and (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino))
    need(flags&os.O_ACCMODE==os.O_RDONLY and other&os.O_ACCMODE==os.O_WRONLY and flags&os.O_NONBLOCK and other&os.O_NONBLOCK and os.readlink(path)=="pipe:["+str(a.st_ino)+"]")
    need(profile._proc(child.pid,"child")== (observed,fds) and profile._proc(os.getpid(),"parent")[0]==parent and child.poll() is None)
    return (parent,observed,fds,a.st_dev,a.st_ino)

def _wait_prelogin_ack(*,fd,child,binding_sha,phase1_commitment,scope_sha,until):
    """Read exactly one independently captured root-child WHEN frame."""
    gate();expected=witness.prelogin_ack_frame(binding_sha,phase1_commitment,scope_sha)
    initial=_ack_origin(fd,child);left=min(30000,max(0,int((until-time.time())*1000)))
    need(left>0);poll=select.poll();poll.register(fd,select.POLLIN)
    need(poll.poll(left)==[(fd,select.POLLIN)])
    need(os.read(fd,len(expected)+1)==expected and not poll.poll(0) and _ack_origin(fd,child)==initial and time.time()<until)
    # Parent retains the independently bound read end until final child reap.
    return None

def _customer_event_origin(*,read_fd,write_fd,child,writer_pid=None):
    """Exact precreated event pipe, inherited by final child before ACK."""
    gate();need(type(read_fd) is int and read_fd>=3 and type(child) is subprocess.Popen and child.poll() is None)
    observed,fds=profile._proc(child.pid,"child");need(observed[0]==os.getpid() and len(fds)==6)
    a=os.fstat(read_fd);target=Path("/proc")/str(child.pid)/"fd"/str(fds[4]);b=target.stat()
    flags=fcntl.fcntl(read_fd,fcntl.F_GETFL);other=profile._remote_flags(target)
    need(stat.S_ISFIFO(a.st_mode) and stat.S_ISFIFO(b.st_mode) and (a.st_uid,a.st_gid,b.st_uid,b.st_gid)==(0,0,0,0) and (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino))
    need(flags&os.O_ACCMODE==os.O_RDONLY and other&os.O_ACCMODE==os.O_RDONLY and flags&os.O_NONBLOCK and other&os.O_NONBLOCK and os.readlink(target)=="pipe:["+str(a.st_ino)+"]")
    pipe=(a.st_dev,a.st_ino)
    if writer_pid is None:
        need(type(write_fd) is int and write_fd>=3 and read_fd!=write_fd)
        w=os.fstat(write_fd);need(stat.S_ISFIFO(w.st_mode) and (w.st_dev,w.st_ino)==pipe and fcntl.fcntl(write_fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_WRONLY)
        need(final._pipe_writer_inventory(pipe)==((os.getpid(),write_fd),))
    else:
        need(write_fd is None and type(writer_pid) is int and writer_pid>1 and final._pipe_writer_inventory(pipe)==((writer_pid,1),))
    need(profile._proc(child.pid,"child")== (observed,fds) and child.poll() is None)
    return observed,fds,pipe

@contextmanager
def launch_customer_only(*,work_fd,native_token,binding,phase1,identity,projection,scope_sha,customer,issuer_pin,customer_pin,uid,gid,final_child,prelogin_read_fd,customer_event_read_fd,customer_event_write_fd):
    """Future exact same-live root parent. No browser/event read by launcher."""
    gate();need(os.geteuid()==os.getegid()==0)
    work=profile.common._scope_fd(work_fd);need(type(native_token) is str and re.fullmatch(r"[a-f0-9]{12}",native_token) is not None)
    initial_event=_customer_event_origin(read_fd=customer_event_read_fd,write_fd=customer_event_write_fd,child=final_child)
    _wait_prelogin_ack(fd=prelogin_read_fd,child=final_child,binding_sha=binding.digest,phase1_commitment=phase1.commitment,scope_sha=scope_sha,until=projection.expires_at)
    need(_customer_event_origin(read_fd=customer_event_read_fd,write_fd=customer_event_write_fd,child=final_child)==initial_event)
    raw=plan_bytes(binding=binding,phase1=phase1,identity=identity,projection=projection,scope_sha=scope_sha,customer=customer,issuer_pin=issuer_pin,customer_pin=customer_pin,now=int(time.time()))
    pin=digest(raw);directory=Path("/tmp")/("smarton-product-native-"+native_token+"-customer-browser")
    need(not os.path.lexists(directory));os.mkdir(directory,0o750);os.chown(directory,0,gid);os.chmod(directory,0o750)
    df=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC);before=os.fstat(df)
    proc=None;ticks=None;rd=customer_event_read_fd;wr=customer_event_write_fd;timer=None;locator=None;ps=None;ls=None
    try:
        need((before.st_uid,before.st_gid,stat.S_IMODE(before.st_mode))==(0,gid,0o750) and _identity(before)==_identity(directory.lstat()) and not os.listdir(df))
        ps=_write_exclusive(df,"fresh-customer-plan.json",raw,gid=gid,mode=0o440);del raw
        ds=os.fstat(df);need((ds.st_dev,ds.st_ino)==(before.st_dev,before.st_ino) and _identity(ds)==_identity(directory.lstat()))
        need(_customer_event_origin(read_fd=rd,write_fd=wr,child=final_child)==initial_event)
        plan=directory/"fresh-customer-plan.json";script=profile.ROOT/"tests/deploy/current115_product_test_post_start_a01_fresh_customer_browser.py"
        env=_fixed_env(uid,gid);need(time.time()<projection.expires_at)
        try:proc=subprocess.Popen((sys.executable,"-B",str(script),str(plan),pin),stdin=subprocess.PIPE,stdout=wr,stderr=subprocess.DEVNULL,env=env,close_fds=True,pass_fds=(),user=uid,group=gid,extra_groups=(),start_new_session=True)
        finally:os.close(wr);wr=None
        ticks=_start_ticks(proc)
        need(_customer_event_origin(read_fd=rd,write_fd=None,child=final_child,writer_pid=proc.pid)==initial_event)
        # Parent enforces absolute scope deadline rather than relying only on
        # per-I/O browser/Python timeouts. The final observer owns the stdout read.
        timer=threading.Timer(max(0,projection.expires_at-time.time()),_terminate_owned,args=(proc,ticks));timer.daemon=True;timer.start()
        locator=locator_bytes(binding_sha=binding.digest,phase1_commitment=phase1.commitment,native_token=native_token,scope_sha=scope_sha,policy_sha=projection.native_policy_sha,plan_sha=pin,pid=proc.pid,startticks=ticks,uid=uid,gid=gid,plan_dev=ps.st_dev,plan_ino=ps.st_ino,dir_dev=ds.st_dev,dir_ino=ds.st_ino)
        need(profile.common._scope_fd(work_fd)==work and _identity(plan.lstat())==_identity(ps) and _identity(directory.lstat())==_identity(ds))
        ls=_write_exclusive(work_fd,witness.LOCATOR,locator,gid=0,mode=0o400)
        need(profile.common._scope_fd(work_fd)==work and _start_ticks(proc)==ticks and time.time()<projection.expires_at)
        yield CustomerBrowserProcess(proc.pid,ticks,rd,projection.expires_at,digest(locator))
        need(time.time()<projection.expires_at and proc.poll() is None)
        proc.stdin.write(b"RETIRE_ONLY\n");proc.stdin.flush()
        proc.wait(timeout=max(.01,min(3,projection.expires_at-time.time())));need(proc.returncode==0)
    finally:
        try:
            if timer is not None:timer.cancel();timer.join(timeout=4)
            if proc is not None and proc.poll() is None:
                # If origin collection failed immediately after Popen, we
                # still own the exact Popen child; do not leave it running.
                if ticks is None:proc.kill();proc.wait(timeout=3)
                else:_terminate_owned(proc,ticks)
        finally:
            try:
                if proc is not None and proc.stdin is not None:proc.stdin.close()
            finally:
                # Root parent retains its read end until final child reap.
                if wr is not None:os.close(wr)
                os.close(df)
        # Separate reviewed fixture cleanup owns the protected locator/plan
        # and any Chromium residue; do not claim removal or touch drifted paths.
