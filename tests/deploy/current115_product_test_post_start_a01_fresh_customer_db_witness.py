"""Dormant independently observed post-START fresh customer PG witness.

No app role/table grant, token export, START or provider. The fixed query uses
the existing root READ ONLY observer on the exact original disposable scratch.
The future independently reviewed host must establish the fresh native app,
same live old PhaseOne, retirement, actual browser MFA/nonce and callback
metadata (including challenge digests), and exact new fixture locator.
Until then the operational gate is unconditionally closed.
"""
from dataclasses import dataclass
import json,time
from tests.deploy.current115_product_test_business_scratch import read_only,literal,verify_runtime_live,sha_scratch
from tests.deploy.current115_product_test_post_start_a01 import (
    PhaseOne,PHASE1_SQL,query_args,_verify_phase1_public_record,need,hexn,pairs,
)
from tests.deploy.current115_product_test_post_start_a01_continuation import fresh_customer_session_commitment
from tests.deploy.current115_product_test_post_start_a01_fresh_customer_app import FreshCustomerCallbackMetadata,FreshCustomerWitness
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from internal.auth.oidc_challenge import _digest as challenge_digest

# 005_customer_session_up.sql d4d0c42df21ac4fc5a61fa213f134c79907184c4
# 008_oidc_challenge_up.sql 78cc1511ba5539d04e8c66b487778c2ae4b41919
# 011_recovery_quarantine_up.sql 897d2ec33acb1be1d760e85c9f249ceb3d29bf60
# Single statement snapshot: existing exact phase1 query, actual canonical
# session/challenge timestamps, active-one membership and archived queue
# eligibility, recovery state. Hash of token_digest only: original digest
# never leaves the app/DB. No session resolver role/table access widened.
SESSION_SQL="""WITH phase1(rows) AS ("""+PHASE1_SQL+"""),
fresh(t,s,session_sha,state_sha,nonce_sha,pkce_sha,browser_sha,provider_sha) AS
 (VALUES (%s::text,%s::text,%s::text,%s::text,%s::text,%s::text,%s::text,%s::text))
SELECT jsonb_build_object(
'phase1',(SELECT rows FROM phase1),
'db_now_us',floor(extract(epoch FROM statement_timestamp())*1000000)::bigint,
'root',jsonb_build_array(current_user::text,session_user::text,current_database(),inet_client_addr() IS NULL,current_setting('transaction_read_only')='on'),
'session',(SELECT jsonb_build_array(encode(sha256(c.token_digest),'hex'),c.tenant_id::text,c.subject::text,
 floor(extract(epoch FROM c.issued_at)*1000000)::bigint,floor(extract(epoch FROM c.expires_at)*1000000)::bigint,c.mfa,c.revoked_at IS NULL,
 m.active AND m.member_role='viewer',
 EXISTS(SELECT FROM snapshot_v1.queue_grant g WHERE (g.tenant_id,g.subject)=(c.tenant_id,c.subject) AND g.active AND g.expires_at>statement_timestamp()))
 FROM snapshot_v1.customer_session c JOIN snapshot_v1.membership m ON (m.tenant_id,m.subject)=(c.tenant_id,c.subject),fresh f
 WHERE (c.tenant_id,c.subject)=(f.t,f.s) AND encode(sha256(c.token_digest),'hex')=f.session_sha),
'active_count',(SELECT count(*) FROM snapshot_v1.customer_session c,fresh f
 WHERE (c.tenant_id,c.subject)=(f.t,f.s) AND c.mfa AND c.revoked_at IS NULL AND c.issued_at<=statement_timestamp() AND c.expires_at>statement_timestamp()),
'challenge',(SELECT jsonb_build_array(encode(q.state_digest,'hex'),encode(q.nonce_digest,'hex'),encode(q.pkce_digest,'hex'),
 encode(q.browser_digest,'hex'),encode(q.provider_digest,'hex'),floor(extract(epoch FROM q.issued_at)*1000000)::bigint,
 floor(extract(epoch FROM q.expires_at)*1000000)::bigint,floor(extract(epoch FROM q.claimed_at)*1000000)::bigint,
 floor(extract(epoch FROM q.redeemed_at)*1000000)::bigint,q.claim_digest IS NOT NULL,q.invalidated_at IS NULL)
 FROM snapshot_v1.oidc_challenge q,fresh f WHERE (encode(q.state_digest,'hex'),encode(q.nonce_digest,'hex'),
 encode(q.pkce_digest,'hex'),encode(q.browser_digest,'hex'),encode(q.provider_digest,'hex'))=(f.state_sha,f.nonce_sha,f.pkce_sha,f.browser_sha,f.provider_sha)),
'recovery',(SELECT jsonb_build_array(state,quarantined_at IS NULL,revoked_sessions,invalidated_challenges)
 FROM snapshot_v1.recovery_control WHERE singleton),
'closed',jsonb_build_array((SELECT count(*) FROM snapshot_v1.manifest_broker_binding),(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable),
 (SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)))"""

REVIEWED_FRESH_CUSTOMER_DB_OBSERVER_PINS=()
def gate():
    # Independent native/app custody and fixed live fixture locator not
    # reviewed. Do not use the old/preliminary observer as authority.
    need(False)

def _validate_callback(binding,phase1,callback,expected_callback):
    """Pure exact metadata match, not authority or actual observation."""
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and phase1.binding_sha==binding.digest and phase1.execution_authorized is False)
    need(type(callback) is FreshCustomerCallbackMetadata and type(expected_callback) is FreshCustomerCallbackMetadata and callback==expected_callback and callback.execution_authorized is False)
    need((callback.binding_sha,callback.phase1_commitment)==(binding.digest,phase1.commitment))
    hashes=(callback.identity_approval_sha,callback.issuer_policy_sha,callback.identity_sha,callback.nonce_sha,callback.session_digest_sha)
    need(all(hexn(x,64) for x in hashes) and len(set(hashes))==len(hashes))
    need(type(callback.challenge_digests) is tuple and len(callback.challenge_digests)==5 and all(hexn(x,64) for x in callback.challenge_digests) and len(set(callback.challenge_digests))==5)
    need(callback.challenge_digests[4]==challenge_digest("provider","product-test-customer-"+callback.issuer_policy_sha[:32]).hex())
    need(type(callback.scope_until) is int and 0<callback.scope_until*1_000_000<=phase1.deadline_us)
    b=binding.record();need(callback.identity_approval_sha!=b["identity_approval_sha"] and callback.issuer_policy_sha!=b["native_key_policy_sha"])
    return b

def customer_session_query(*,binding,phase1,callback,expected_callback):
    """Fixed SQL render through the existing strictly restricted literal helper."""
    b=_validate_callback(binding,phase1,callback,expected_callback)
    t,s,k,actors=query_args(binding)
    need((t,s,k)==(b["tenant"],b["actors"]["customer_subject"],b["request_key"]))
    args=(literal(t),literal(s),literal(k),"ARRAY["+",".join(literal(a) for a in actors)+"]",
          literal(t),literal(s),literal(callback.session_digest_sha),*(literal(x) for x in callback.challenge_digests))
    parts=SESSION_SQL.split("%s");need(len(parts)==len(args)+1==13)
    return "".join(p+v for p,v in zip(parts,args))+parts[-1]

@dataclass(frozen=True,slots=True,repr=False)
class ObservedFreshCustomerSession:
    witness:FreshCustomerWitness
    actual_db_issued_us:int
    actual_db_expires_us:int
    actual_db_observed_us:int
    execution_authorized:bool=False

def verify_session_observation(rows,*,binding,phase1,callback,expected_callback,fresh_not_before_us,observed_now_us):
    """Pure invariant comparison of independently read rows; no actual authority.

    fresh_not_before_us is the independently observed old retirement/new
    customer scope lower bound, never inferred from app TTL or DB row.
    expected_callback must be reconstructed by actual separate native
    browser/callback/app observation before this function is used.
    """
    b=_validate_callback(binding,phase1,callback,expected_callback)
    need(type(rows) is dict and set(rows)=={"phase1","db_now_us","root","session","active_count","challenge","recovery","closed"})
    need(type(rows["root"]) is list and len(rows["root"])==5 and rows["root"][:3]==["smarton_admin","smarton_admin","smarton"] and all(x is True for x in rows["root"][3:]))
    need(type(rows["recovery"]) is list and len(rows["recovery"])==4 and rows["recovery"][0]=="OPEN" and rows["recovery"][1] is True and type(rows["recovery"][2]) is type(rows["recovery"][3]) is int and rows["recovery"][2:]==[0,0])
    need(type(rows["closed"]) is list and all(type(x) is int for x in rows["closed"]) and rows["closed"]==[0,0,0,0])
    now=rows["db_now_us"];need(type(now) is type(observed_now_us) is type(fresh_not_before_us) is int and 0<now<=observed_now_us+5_000_000 and observed_now_us<=now+5_000_000)
    current=_verify_phase1_public_record(rows["phase1"],b=b,binding_sha=binding.digest,now=now//1_000_000,
        expected_deadline_us=phase1.deadline_us,expected_commitment=phase1.commitment)
    need(current==phase1 and rows["phase1"]["run"][3]<fresh_not_before_us<=now<phase1.deadline_us)
    r=rows["session"];need(type(r) is list and len(r)==9 and r[:3]==[callback.session_digest_sha,b["tenant"],b["actors"]["customer_subject"]] and all(x is True for x in r[5:]))
    issued,expires=r[3:5];need(type(issued) is type(expires) is int and fresh_not_before_us<=issued<=now<expires<=issued+900_000_000)
    need(type(rows["active_count"]) is int and rows["active_count"]==1)
    q=rows["challenge"];need(type(q) is list and len(q)==11 and tuple(q[:5])==callback.challenge_digests and all(x is True for x in q[9:]))
    qi,qe,qc,qr=q[5:9];need(all(type(x) is int for x in (qi,qe,qc,qr)) and fresh_not_before_us<=qi<=qc<=qr<=issued and qr<qe<=qi+600_000_000)
    # Actual DB expiry is separately retained unaltered. For a usable final
    # commitment round DOWN to seconds and cap to independently verified
    # native scope/original deadline; never equate requested TTL with DB expiry.
    usable_until=min(expires//1_000_000,callback.scope_until,phase1.deadline_us//1_000_000)
    need(max(now,observed_now_us)<usable_until*1_000_000)
    commitment=fresh_customer_session_commitment(binding=binding,phase1=phase1,issuer_policy_sha=callback.issuer_policy_sha,
        customer_identity_sha=callback.identity_sha,nonce_sha=callback.nonce_sha,session_digest_sha=callback.session_digest_sha,expires_at=usable_until)
    witness=FreshCustomerWitness(commitment,callback.identity_sha,callback.nonce_sha,callback.session_digest_sha,usable_until)
    return ObservedFreshCustomerSession(witness,issued,expires,now)

def observe_fresh_customer_session(*,binding,phase1,callback,expected_callback,scratch,token,customer_container,fresh_not_before_us):
    """Future fixed root supervisor path. No reads until independent host gate."""
    gate()
    _validate_callback(binding,phase1,callback,expected_callback)
    need(type(scratch) is dict and sha_scratch(scratch)==binding.record()["scratch_identity_commitment_sha"])
    need(verify_runtime_live(scratch,token,customer_container=customer_container) is True)
    runtime="smarton-product-business-"+token+"-runtime"
    raw=read_only(runtime,customer_session_query(binding=binding,phase1=phase1,callback=callback,expected_callback=expected_callback))
    need(type(raw) is str and 0<len(raw)<=16384)
    parsed=json.loads(raw,object_pairs_hook=pairs)
    result=verify_session_observation(parsed,binding=binding,phase1=phase1,callback=callback,expected_callback=expected_callback,
        fresh_not_before_us=fresh_not_before_us,observed_now_us=time.time_ns()//1000)
    need(verify_runtime_live(scratch,token,customer_container=customer_container) is True)
    return result
