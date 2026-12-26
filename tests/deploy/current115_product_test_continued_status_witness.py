"""Source-only same-live post-START status witness, not execution authority.

Run only inside the exact owned nonroot continued customer app, after a
successful current capsule. Its existing local QUEUED marker is immutable
request/session linkage, not the current database strategy state. Query only
the existing requester status RPC; never submit a second request. No new
credentials, cookie, provider or DB privilege. Host must independently verify
the same live app and original digest before parsing. No active host hook.
"""
import sys
sys.path.insert(0,"/app")
from hashlib import sha256
import json,time
from internal.runtime.current115_product_test_canonical_binding import gate,need,ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import canonical
from internal.runtime.current115_product_test_business_roles import role_factories
from internal.runtime.customer_strategy_request import CustomerStrategyRequest,_STATES
from internal.auth.session import PostgresSessionAuthority
from internal.contracts.service import Context,Response
from tests.deploy.current115_product_test_canonical_session_witness import protected_binding,read_current_request_session,STATE

FIELDS=frozenset(("binding_sha","native_request_sha","session_commitment","state"))

def read_status(path,binding,authority,requester):
    need(type(binding) is ProductTestCanonicalBinding)
    b=binding.record()
    # Same marker and canonical resolver used by the existing continuation.
    # It must still identify the actual current customer; no input session
    # identifier may be supplied by a browser or CLI.
    d=read_current_request_session(path,binding,"QUEUED",authority)
    expected=Context(b["tenant"],b["actors"]["customer_subject"],True,True)
    need(type(d) is bytes and len(d)==32 and authority.verify_digest(d)==expected)
    response=requester.status(d)
    need(type(response) is Response and response.status==200 and type(response.body) is dict
         and set(response.body)=={"state"} and type(response.body["state"]) is str
         and response.body["state"] in _STATES)
    # Recheck current session after the RPC, never infer state on failure.
    need(authority.verify_digest(d)==expected and int(time.time())<b["expires_at"])
    return canonical(dict(binding_sha=binding.digest,native_request_sha=b["native_request_sha"],
                          session_commitment=sha256(d).hexdigest(),state=response.body["state"]))

def parse_status(raw,*,binding,expected_digest,now):
    """Only for the trusted host after exact owned-image and live-scope proof.
    A valid observation does not imply START or ACCEPTED. The caller requires
    WORKING for its current A01 PRESEND scenario; other states remain truthful.
    """
    need(type(binding) is ProductTestCanonicalBinding and type(raw) is bytes and 0<len(raw)<=1024
         and type(expected_digest) is bytes and len(expected_digest)==32 and type(now) is int)
    v=json.loads(raw.decode("ascii"));b=binding.record()
    need(type(v) is dict and set(v)==FIELDS and raw==canonical(v)
         and (v["binding_sha"],v["native_request_sha"],v["session_commitment"])==
         (binding.digest,b["native_request_sha"],sha256(expected_digest).hexdigest())
         and type(v["state"]) is str and v["state"] in _STATES and now<b["expires_at"])
    return v["state"]

def witness(native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha,material_sha):
    gate()
    binding=protected_binding(native_sha,binding_sha,identity_sha,native_policy_sha,reviewer_policy_sha,scratch_sha)
    factory=role_factories(binding,expected_material_sha=material_sha)
    authority=PostgresSessionAuthority(factory("session_resolver"),factory("session_issuer"),factory("session_revoker"),expected_database="smarton")
    requester=CustomerStrategyRequest(factory("customer_strategy_requester"),expected_database="smarton")
    return read_status(STATE,binding,authority,requester)

if __name__=="__main__":
    try:
        need(len(sys.argv)==8)
        sys.stdout.buffer.write(witness(*sys.argv[1:]));sys.stdout.buffer.flush()
    except Exception:
        raise SystemExit(78)
