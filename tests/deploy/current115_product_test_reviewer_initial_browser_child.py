"""Nonroot fresh reviewer initial browser child, one private event, fail closed.

Keeps actual authenticated browser context until root retires it. No action
or step-up is available in this initial-only child; separate scoped driver
requires independent review. Never emit raw cookies, token, user or OTP.
"""
import json,os,select,stat,sys,time
from pathlib import Path
from internal.runtime.current115_product_test_native_identity import SyntheticUser,canonical,digest,need
from tests.deploy.current115_product_test_reviewer_native_browser import ReviewerBrowserPlan,reviewer_browser
from tests.deploy.current115_product_test_reviewer_native import gate
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_REVIEWER_INITIAL_BROWSER_V1"
FIELDS=frozenset(("purpose","issuer_ip","reviewer_ip","ui_cidr","issuer_pin","reviewer_pin","reviewer","expires_at"))
EVENT=b"PRODUCT_TEST_REVIEWER_INITIAL_READY "
def read_plan(path,expected_sha):
    gate();need(os.geteuid() not in (0,65534) and os.getgid()==os.getegid())
    p=Path(path);s=p.parent.lstat();a=p.lstat()
    need(p.is_absolute() and p.parent.resolve()==p.parent and p.name=="reviewer-plan.json" and stat.S_ISDIR(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode))==(0,os.getegid(),0o750))
    need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=4096)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        b=os.fstat(fd);raw=os.pread(fd,4097,0);c=os.fstat(fd)
        ident=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_mtime_ns,x.st_ctime_ns)
        need(ident(a)==ident(b)==ident(c) and len(raw)==a.st_size and digest(raw)==expected_sha)
    finally:os.close(fd)
    def pairs(items):
        d={}
        for k,v in items:need(k not in d);d[k]=v
        return d
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==FIELDS and raw==canonical(v) and v["purpose"]==PURPOSE)
    user=v["reviewer"];need(type(user) is dict and set(user)=={"external_sub","username","password","otp"})
    plan=ReviewerBrowserPlan(v["issuer_ip"],v["reviewer_ip"],v["ui_cidr"],v["issuer_pin"],v["reviewer_pin"],SyntheticUser(**user),v["expires_at"])
    need(time.time()<plan.expires_at);return plan
def event(plan):
    def check(name,ok):need(name=="actual_distinct_reviewer_initial_native_mfa_only" and ok is True)
    with reviewer_browser(plan,check) as actual:
        raw=EVENT+actual.session_sha.encode("ascii")+b"\n";need(len(raw)==len(EVENT)+65)
        sys.stdout.buffer.write(raw);sys.stdout.buffer.flush()
        # Hold the same live browser only. No arbitrary command/action.
        remaining=plan.expires_at-time.time();need(remaining>0 and bool(select.select([sys.stdin.buffer],[],[],remaining)[0]))
        need(sys.stdin.buffer.readline(32)==b"RETIRE_ONLY\n")
        sys.stdout.buffer.write(b"PRODUCT_TEST_REVIEWER_INITIAL_RETIRED\n");sys.stdout.buffer.flush()
if __name__=="__main__":
    try:need(len(sys.argv)==3);event(read_plan(sys.argv[1],sys.argv[2]))
    except Exception:raise SystemExit(78)
