"""Future unprivileged synthetic precursor browser child: fixed events only."""
from dataclasses import asdict
from pathlib import Path
import json,os,stat,sys
from internal.runtime.current115_product_test_native_identity import SyntheticUser,activation_guard,need,canonical,digest
from current115_product_test_native_browser import BrowserPlan,run_native_precursors
PHASES=("customer_INITIAL_NATIVE_AUTHENTICATED_NO_NEW_PRECURSOR","customer_EXPLICIT_PRECURSOR_STORED","reviewer_INITIAL_NATIVE_AUTHENTICATED_NO_NEW_PRECURSOR","reviewer_EXPLICIT_PRECURSOR_STORED")
def read_plan(path,want):
    need(os.geteuid()!=0 and path.is_absolute() and path.resolve()==path)
    d=path.parent.lstat();need(stat.S_ISDIR(d.st_mode) and (d.st_uid,d.st_gid,stat.S_IMODE(d.st_mode))==(0,os.getegid(),0o750))
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=8192)
        raw=os.pread(fd,8193,0);b=os.fstat(fd)
        ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
        need(len(raw)==a.st_size and ident(a)==ident(b) and digest(raw)==want)
    finally:os.close(fd)
    v=json.loads(raw);need(raw==canonical(v) and set(v)=={"purpose","issuer_ip","app_ip","ui_cidr","issuer_pin","ui_pin","customer","reviewer","expires_at"} and v.pop("purpose")=="SMARTON_CURRENT115_PRODUCT_NATIVE_PRECURSOR_BROWSER_V1")
    v["customer"]=SyntheticUser(**v["customer"]);v["reviewer"]=SyntheticUser(**v["reviewer"]);return BrowserPlan(**v)
def main():
    activation_guard();need(len(sys.argv)==3);plan=read_plan(Path(sys.argv[1]),sys.argv[2]);seen=[];names=[]
    def checkpoint(phase):
        need(len(seen)<len(PHASES) and phase==PHASES[len(seen)])
        print("PRODUCT_TEST_PRECURSOR_EVENT "+phase,flush=True)
        need(sys.stdin.readline()=="ACK "+phase+"\n");seen.append(phase)
    def check(name,ok):need(ok is True and name not in names);names.append(name)
    result=run_native_precursors(plan,checkpoint=checkpoint,check=check)
    need(seen==list(PHASES) and len(names)==4 and result["nativeCustomerAndReviewerUI"] is True and result["productConsentReceipt"] is result["executionAuthorized"] is False)
    print("PRODUCT_TEST_PRECURSOR_BROWSER_TERMINAL",flush=True)
if __name__=="__main__":
    try:main()
    except Exception:print("PRODUCT_TEST_PRECURSOR_BROWSER_HOLD",flush=True);raise SystemExit(78)
