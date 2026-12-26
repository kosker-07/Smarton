"""Dormant fixed independent final entry. No deployment or actual launch."""
import fcntl,os,re,stat,subprocess,sys
from pathlib import Path
from tests.deploy import current115_product_test_post_start_a01_final_observer_profile as profile
from tests.deploy.current115_product_test_owner_current_signer import need,digest

def _launch_fixed_browser_for(kind,*,native_token,plan_sha,uid,gid,event_read_fd,event_write_fd):
    """Dormant exact browser child spawn; no arbitrary argv or inherited FDs."""
    profile.gate()
    need(os.geteuid()==os.getegid()==0 and type(native_token) is str and re.fullmatch(r"[a-f0-9]{12}",native_token) is not None)
    need(type(plan_sha) is str and re.fullmatch(r"[a-f0-9]{64}",plan_sha) is not None and all(type(x) is int and x>0 and x!=65534 for x in (uid,gid)))
    need(type(event_read_fd) is int and type(event_write_fd) is int and min(event_read_fd,event_write_fd)>=3 and event_read_fd!=event_write_fd)
    rd=os.fstat(event_read_fd);wr=os.fstat(event_write_fd)
    need(stat.S_ISFIFO(rd.st_mode) and stat.S_ISFIFO(wr.st_mode) and (rd.st_dev,rd.st_ino)==(wr.st_dev,wr.st_ino))
    need(fcntl.fcntl(event_read_fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY and fcntl.fcntl(event_write_fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_WRONLY)
    need(kind in ("reviewer","customer"))
    suffix,plan_name,script_name={"reviewer":("-browser","reviewer-plan.json","current115_product_test_reviewer_initial_browser_child.py"),"customer":("-customer-browser","fresh-customer-plan.json","current115_product_test_post_start_a01_fresh_customer_browser.py")}[kind]
    root=Path("/tmp")/("smarton-product-native-"+native_token+suffix);plan=root/plan_name
    d=root.lstat();a=plan.lstat();need(root.resolve()==root and plan.resolve()==plan and stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,gid,0o750))
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,gid,0o440,1) and 0<a.st_size<=4096)
    ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    fd=os.open(plan,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        need(ident(os.fstat(fd))==ident(a));raw=os.pread(fd,4097,0)
        need(len(raw)==a.st_size and digest(raw)==plan_sha and ident(os.fstat(fd))==ident(a)==ident(plan.lstat()))
    finally:os.close(fd)
    script=profile.ROOT/"tests/deploy"/script_name
    try:
        # Child gets only stdin/stdout/stderr; parent immediately relinquishes
        # its event writer even on Popen failure. Independent observer scans
        # actual kernel lineage and rejects any other writer or wrong PPID.
        return subprocess.Popen((sys.executable,"-B",str(script),str(plan),plan_sha),stdin=subprocess.PIPE,stdout=event_write_fd,stderr=subprocess.DEVNULL,close_fds=True,pass_fds=(),user=uid,group=gid,extra_groups=())
    finally:os.close(event_write_fd)

def _launch_fixed_browser(*,native_token,plan_sha,uid,gid,event_read_fd,event_write_fd):
    return _launch_fixed_browser_for("reviewer",native_token=native_token,plan_sha=plan_sha,uid=uid,gid=gid,event_read_fd=event_read_fd,event_write_fd=event_write_fd)

def _launch_fixed_customer_browser(*,native_token,plan_sha,uid,gid,event_read_fd,event_write_fd):
    return _launch_fixed_browser_for("customer",native_token=native_token,plan_sha=plan_sha,uid=uid,gid=gid,event_read_fd=event_read_fd,event_write_fd=event_write_fd)

def main():
    # Root external source compiler and independent historical/live process
    # integration still absent; never start a partial final observer.
    profile.gate()
    raw=bytes([0]).join(os.fsencode(x) for x in (sys.executable,"-B",*sys.argv))+bytes([0])
    need(profile.exact_args(raw,"parent")==profile._proc(os.getpid(),"parent")[1])
    need(False)

if __name__=="__main__":
    try:main()
    except Exception:raise SystemExit(78)
