"""Trusted local-exec current PG session digest witness; no raw browser token.
Only same still-live product-test business scratch and exact protected binding.
Read-only local anti-retry row is linkage evidence, not authorization; verify
actual current canonical PG session via existing session_resolver.
"""
import sys
sys.path.insert(0,"/app")
from pathlib import Path
import json,os,re,sqlite3,stat,time
from internal.runtime.current115_product_test_canonical_binding import gate,parse_native,parse_binding,need,digest
from internal.runtime.current115_product_test_native_identity import parse_approval
from internal.runtime.current115_product_test_business_roles import role_factories
from internal.auth.session import PostgresSessionAuthority
from internal.contracts.service import Context
ROOT=Path("/run/smarton-product-test-canonical-customer")
STATE=Path("/run/smarton-product-test-canonical-state/request.sqlite")
def protected_binding(native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha):
    gate();need(os.geteuid()!=0)
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        a=os.fstat(d);need(stat.S_ISDIR(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode))==(0,os.getegid(),0o750))
        records=[]
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            f=line.split(" ");need(len(f)>=10 and "-" in f and f.index("-")>=6 and len(f)==f.index("-")+4)
            if f[4]==str(ROOT):records.append(f[5].split(","))
        need(len(records)==1 and records[0].count("ro")==1 and "rw" not in records[0])
        def rd(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
            try:
                a=os.fstat(fd);need(stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,stat.S_IMODE(a.st_mode),a.st_nlink)==(0,os.getegid(),0o440,1) and 0<a.st_size<=limit)
                raw=os.pread(fd,limit+1,0);b=os.fstat(fd);need(len(raw)==a.st_size and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns));return raw
            finally:os.close(fd)
        now=int(time.time());native=parse_native(rd("native-approval.txt",4096),expected_sha=native_sha,now=now);identity=parse_approval(rd("identity-approval.json",16384),expected_sha=identity_sha,now=now)
        return parse_binding(rd("binding.json",16384),expected_sha=binding_sha,native=native,identity=identity,expected_native_policy_sha=native_policy_sha,expected_reviewer_policy_sha=reviewer_policy_sha,expected_scratch_sha=scratch_sha,now=now)
    finally:os.close(d)
def read_current_request_session(path,binding,phase,authority):
    # Fixed local row; no browser-supplied digest. Existing authoritative PG
    # resolver must reverify exact tenant/subject/MFA while scratch remains live.
    v=binding.record();need(phase in ("OPEN","QUEUED") and int(time.time())<v["expires_at"])
    s=path.lstat();need(stat.S_ISREG(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_nlink)==(os.geteuid(),os.getegid(),0o600,1))
    c=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=2)
    try:
        c.execute("PRAGMA query_only=ON");need({r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}=={"request_gate"})
        row=c.execute("SELECT session_sha,request_key_sha,expires_at,phase FROM request_gate WHERE singleton=1").fetchone()
    finally:c.close()
    need(row is not None and type(row[0]) is str and re.fullmatch(r"[a-f0-9]{64}",row[0]) is not None and row[1]==v["native_request_sha"] and int(time.time())<row[2]<=v["expires_at"] and row[3]==phase)
    session_digest=bytes.fromhex(row[0])
    context=authority.verify_digest(session_digest)
    need(type(context) is Context and (context.tenant,context.subject,context.mfa)==(v["tenant"],v["actors"]["customer_subject"],True))
    # Only trusted root exec captures this opaque digest in private pipe.
    return session_digest
def witness(native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha,material_sha,phase):
    gate();binding=protected_binding(native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha)
    factory=role_factories(binding,expected_material_sha=material_sha)
    authority=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database="smarton")
    return read_current_request_session(STATE,binding,phase,authority)
if __name__=="__main__":
    try:
        import sys
        need(len(sys.argv)==9);v=witness(*sys.argv[1:]);print(v.hex(),flush=True)
    except Exception:raise SystemExit(78)
