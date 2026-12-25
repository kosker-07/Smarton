"""Fixed descriptor-only root shim for disposable three-actor host review."""
import fcntl,os,stat,sys

def fd(path,mode,flags,empty=False):
    r=os.open(path,flags|os.O_NOFOLLOW|os.O_NONBLOCK)
    s=os.fstat(r)
    assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==mode
    if empty:assert s.st_size==0
    return r

def main():
    if os.getuid()!=0 or os.geteuid()!=0 or len(sys.argv)!=2 or sys.argv[1] not in ('broker','worker','reviewer'):return 78
    role=sys.argv[1];uid={'broker':42042,'worker':42041,'reviewer':61241}[role];keep={0,1,2}
    raw=[]
    if role=='broker':
        raw=[(6,fd('/run/smarton-handoff/packet',0o600,os.O_WRONLY,True))]
    elif role=='reviewer':
        raw=[(3,fd('/run/smarton-review-input/plan.json',0o400,os.O_RDONLY,True)),
             (4,fd('/run/smarton-review-input/response.json',0o400,os.O_RDONLY))]
    targets=[(number,fcntl.fcntl(source,fcntl.F_DUPFD_CLOEXEC,20)) for number,source in raw]
    for _,source in raw:os.close(source)
    for number,source in targets:
        os.dup2(source,number,inheritable=True);os.close(source);keep.add(number)
    # No root credential access; only fixed protected descriptor handoff.
    os.setgroups([]);os.setresgid(uid,uid,uid);os.setresuid(uid,uid,uid)
    if os.getresgid()!=(uid,uid,uid) or os.getresuid()!=(uid,uid,uid) or os.getgroups()!=[]:return 78
    for n in os.listdir('/proc/self/fd'):
        if int(n) not in keep:
            try:os.close(int(n))
            except OSError:pass
    executable='/usr/local/bin/python3'
    os.execve(executable,[executable,'-I','-B','/review/deploy/smarton/openai_receipt_host_review.py',role],{'PATH':'/usr/local/bin:/usr/bin:/bin'})
    return 78

if __name__=='__main__':sys.exit(main())
