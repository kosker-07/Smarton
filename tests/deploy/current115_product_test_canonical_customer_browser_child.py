"""Unprivileged actual future canonical customer browser child; closed pins."""
from pathlib import Path
import json,os,stat,sys
from internal.runtime.current115_product_test_native_identity import SyntheticUser,need,canonical,digest
from internal.runtime.current115_product_test_canonical_binding import gate
from current115_product_test_canonical_customer_browser import CustomerPlan,run_customer,BROWSER_STAGES,HTTP_ROUTES,HTTP_STATES
from current115_product_test_business_scratch import failure_category
from current115_native_reviewer_browser_child import failure_network_category
STAGE="child_guard"
HTTP={}
def stage(v):
    global STAGE
    need(v in BROWSER_STAGES);STAGE=v
def record_http(key,status,value):
    if key in HTTP_ROUTES and type(status) is int and 100<=status<=599 and value in HTTP_STATES:HTTP[key]=[status,value]
PHASES=("CUSTOMER_NATIVE_PG_SESSION_NO_REQUEST","CUSTOMER_CANONICAL_REQUEST_COMMITTED_QUEUED")
def plan_read(path,sha):
    need(os.geteuid()!=0 and path.is_absolute() and path.resolve()==path)
    p=path.parent.lstat();need(stat.S_ISDIR(p.st_mode) and (p.st_uid,p.st_gid,stat.S_IMODE(p.st_mode))==(0,os.getegid(),0o750))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=8192)
        raw=os.pread(fd,8193,0);z=os.fstat(fd);need(len(raw)==a.st_size and digest(raw)==sha and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns))
    finally:os.close(fd)
    v=json.loads(raw);need(raw==canonical(v) and set(v)=={"purpose","issuer_ip","customer_ui_ip","ui_cidr","issuer_pin","customer_pin","customer","expires_at"} and v.pop("purpose")=="SMARTON_CURRENT115_PRODUCT_TEST_CANONICAL_CUSTOMER_BROWSER_V1")
    v["customer"]=SyntheticUser(**v["customer"]);return CustomerPlan(**v)
def main():
    stage("child_guard");gate();need(len(sys.argv)==3);stage("plan_read");plan=plan_read(Path(sys.argv[1]),sys.argv[2]);seen=[];checks=[]
    def checkpoint(phase):
        need(len(seen)<len(PHASES) and phase==PHASES[len(seen)])
        print("PRODUCT_TEST_CANONICAL_CUSTOMER_EVENT "+phase,flush=True)
        need(sys.stdin.readline()=="ACK "+phase+"\n");seen.append(phase)
    def check(name,ok):need(ok is True and name not in checks);checks.append(name)
    result=run_customer(plan,checkpoint=checkpoint,check=check,diagnostic_stage=stage,diagnostic_http=record_http)
    need(seen==list(PHASES) and len(checks)==2 and result["actualCustomerRequestUI"] is True and result["productReceipt"] is result["executionAuthorized"] is False)
    print("PRODUCT_TEST_CANONICAL_CUSTOMER_BROWSER_TERMINAL",flush=True)
if __name__=="__main__":
    try:main()
    except Exception as e:
        cat,err=failure_category(e)
        if type(e).__module__.startswith("playwright"):cat="playwright_timeout" if type(e).__name__=="TimeoutError" else "playwright_error"
        print("PRODUCT_TEST_CANONICAL_CUSTOMER_BROWSER_DIAGNOSTIC "+json.dumps({"stage":STAGE,"category":cat,"errno":err,"network":failure_network_category(e),"http":HTTP},sort_keys=True),flush=True)
        print("PRODUCT_TEST_CANONICAL_CUSTOMER_BROWSER_HOLD",flush=True);raise SystemExit(78)
