"""Exact same-live customer app session Context witness for continuation.
Executed ONLY in actual owned private customer app as nonroot, under same
protected existing session_resolver role. No root customer credential,
browser-supplied digest, new login, raw cookie or direct DB access.
"""
import sys
sys.path.insert(0,"/app")
import json,os,re,sqlite3,stat,time
from internal.runtime.current115_product_test_canonical_binding import gate,need,ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import canonical,Hold
from internal.runtime.current115_product_test_business_roles import role_factories
from internal.auth.session import PostgresSessionAuthority
from internal.contracts.service import Context
from tests.deploy.current115_product_test_canonical_session_witness import protected_binding,STATE
FIELDS=frozenset(("binding_sha","native_request_sha","session_digest","tenant","subject","mfa","can_submit"))
WITNESS_PREFIX=b"PRODUCT_TEST_CONTINUED_CUSTOMER_WITNESS_DIAGNOSTIC "
WITNESS_STAGES=frozenset(("entry","gate","protected_binding","role_factories","session_authority","queued_linkage","linkage_binding_expiry","linkage_file","linkage_open","linkage_schema","linkage_row","linkage_session_shape","linkage_request_hash","linkage_row_expiry","linkage_phase","linkage_resolver","linkage_context","context_resolve","context_exact","encode"))
WITNESS_ERRORS=frozenset(("guard_hold","value_error","type_error","os_error","other"))
CONTEXT_FLAGS=frozenset(("type_context","tenant_match","subject_match","mfa_true","can_submit_true","before_expiry"))
_stage="entry";_context=None
def _trace(stage):
    global _stage
    if stage in WITNESS_STAGES:_stage=stage
def _observe_context(context,b):
    global _context
    # Observe only the existing individual predicates; actual strict
    # comparison below still makes the authorization decision.
    valid=type(context) is Context
    _context={"type_context":valid,"tenant_match":valid and context.tenant==b["tenant"],"subject_match":valid and context.subject==b["actors"]["customer_subject"],"mfa_true":valid and context.mfa is True,"can_submit_true":valid and context.can_submit is True,"before_expiry":int(time.time())<b["expires_at"]}
def witness_failure(exc):
    cat="guard_hold" if isinstance(exc,Hold) else "os_error" if isinstance(exc,OSError) else "value_error" if isinstance(exc,ValueError) else "type_error" if isinstance(exc,TypeError) else "other"
    return WITNESS_PREFIX+canonical({"stage":_stage,"category":cat,"context":_context})
def parse_witness_diagnostic(raw):
    if type(raw) is not bytes or len(raw)>8192:return None
    lines=[x for x in raw.splitlines() if x.startswith(WITNESS_PREFIX)]
    if len(lines)!=1 or len(lines[0])>512:return None
    try:
        v=json.loads(lines[0][len(WITNESS_PREFIX):])
        need(type(v) is dict and set(v)=={"stage","category","context"} and v["stage"] in WITNESS_STAGES and v["category"] in WITNESS_ERRORS)
        c=v["context"];need(c is None or (type(c) is dict and set(c)==CONTEXT_FLAGS and all(type(b) is bool for b in c.values())))
        need(lines[0]+b"\n"==WITNESS_PREFIX+canonical(v));return v
    except Exception:return None
def read_current_request_session(path,binding,phase,authority):
    # Exact old canonical linkage predicates, ordered and unchanged. The
    # separate continued-only copy merely classifies the first refusal;
    # immutable QUEUED row is not the current strategy status.
    _trace("linkage_binding_expiry")
    v=binding.record();need(phase in ("OPEN","QUEUED") and int(time.time())<v["expires_at"])
    _trace("linkage_file")
    s=path.lstat();need(stat.S_ISREG(s.st_mode) and (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_nlink)==(os.geteuid(),os.getegid(),0o600,1))
    _trace("linkage_open")
    c=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=2)
    try:
        _trace("linkage_schema")
        c.execute("PRAGMA query_only=ON");need({r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}=={"request_gate"})
        _trace("linkage_row")
        row=c.execute("SELECT session_sha,request_key_sha,expires_at,phase FROM request_gate WHERE singleton=1").fetchone()
    finally:c.close()
    _trace("linkage_row");need(row is not None)
    _trace("linkage_session_shape");need(type(row[0]) is str and re.fullmatch(r"[a-f0-9]{64}",row[0]) is not None)
    _trace("linkage_request_hash");need(row[1]==v["native_request_sha"])
    _trace("linkage_row_expiry");need(int(time.time())<row[2]<=v["expires_at"])
    _trace("linkage_phase");need(row[3]==phase)
    session_digest=bytes.fromhex(row[0])
    _trace("linkage_resolver")
    context=authority.verify_digest(session_digest)
    _trace("linkage_context")
    need(type(context) is Context and (context.tenant,context.subject,context.mfa)==(v["tenant"],v["actors"]["customer_subject"],True))
    return session_digest
def read_context(path,binding,authority):
    # Prior exact linkage/PG witness remains unchanged. Require the SAME
    # canonical PG session to reverify its full submit policy now.
    global _context
    _context=None;_trace("queued_linkage")
    session=read_current_request_session(path,binding,"QUEUED",authority);b=binding.record()
    _trace("context_resolve")
    context=authority.verify_digest(session)
    _trace("context_exact");_observe_context(context,b)
    need(type(context) is Context and context==Context(b["tenant"],b["actors"]["customer_subject"],True,True) and int(time.time())<b["expires_at"])
    return session,context
def encode_witness(binding,session,context):
    b=binding.record();need(type(binding) is ProductTestCanonicalBinding and type(session) is bytes and len(session)==32 and context==Context(b["tenant"],b["actors"]["customer_subject"],True,True))
    return canonical(dict(binding_sha=binding.digest,native_request_sha=b["native_request_sha"],session_digest=session.hex(),tenant=context.tenant,subject=context.subject,mfa=True,can_submit=True))
def parse_witness(raw,*,binding,expected_digest,now):
    """Only for trusted host parsing actual owned app process output; a caller
    shaped document is not identity. Verify image/mount/live PG linkage first.
    """
    need(type(binding) is ProductTestCanonicalBinding and type(raw) is bytes and 0<len(raw)<=2048 and type(expected_digest) is bytes and len(expected_digest)==32 and type(now) is int)
    def pairs(items):
        d={}
        for k,v in items:need(k not in d);d[k]=v
        return d
    rec=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);b=binding.record()
    need(type(rec) is dict and set(rec)==FIELDS and raw==canonical(rec) and (rec["binding_sha"],rec["native_request_sha"],rec["session_digest"],rec["tenant"],rec["subject"])==(binding.digest,b["native_request_sha"],expected_digest.hex(),b["tenant"],b["actors"]["customer_subject"]) and rec["mfa"] is rec["can_submit"] is True and now<b["expires_at"])
    return expected_digest,Context(rec["tenant"],rec["subject"],True,True)
def witness(native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha,material_sha):
    global _context
    _context=None;_trace("gate");gate()
    _trace("protected_binding");binding=protected_binding(native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha)
    _trace("role_factories");factory=role_factories(binding,expected_material_sha=material_sha)
    _trace("session_authority");authority=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database="smarton")
    d,context=read_context(STATE,binding,authority);_trace("encode");return encode_witness(binding,d,context)
if __name__=="__main__":
    try:
        need(len(sys.argv)==8);sys.stdout.buffer.write(witness(*sys.argv[1:]));sys.stdout.buffer.flush()
    except Exception as exc:
        sys.stderr.buffer.write(witness_failure(exc));sys.stderr.buffer.flush();raise SystemExit(78)
