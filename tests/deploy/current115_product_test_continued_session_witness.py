"""Exact same-live customer app session Context witness for continuation.
Executed ONLY in actual owned private customer app as nonroot, under same
protected existing session_resolver role. No root customer credential,
browser-supplied digest, new login, raw cookie or direct DB access.
"""
import sys
sys.path.insert(0,"/app")
import json,re,time
from internal.runtime.current115_product_test_canonical_binding import gate,need,ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import canonical
from internal.runtime.current115_product_test_business_roles import role_factories
from internal.auth.session import PostgresSessionAuthority
from internal.contracts.service import Context
from tests.deploy.current115_product_test_canonical_session_witness import protected_binding,read_current_request_session,STATE
FIELDS=frozenset(("binding_sha","native_request_sha","session_digest","tenant","subject","mfa","can_submit"))
def read_context(path,binding,authority):
    # Prior exact linkage/PG witness remains unchanged. Require the SAME
    # canonical PG session to reverify its full submit policy now.
    session=read_current_request_session(path,binding,"QUEUED",authority);b=binding.record()
    context=authority.verify_digest(session)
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
    gate();binding=protected_binding(native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha)
    factory=role_factories(binding,expected_material_sha=material_sha)
    authority=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database="smarton")
    d,context=read_context(STATE,binding,authority);return encode_witness(binding,d,context)
if __name__=="__main__":
    try:
        need(len(sys.argv)==8);sys.stdout.buffer.write(witness(*sys.argv[1:]));sys.stdout.buffer.flush()
    except Exception:raise SystemExit(78)
