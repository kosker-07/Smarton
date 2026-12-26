"""Dormant post-START verifier for ONE fresh synthetic disposable test.

No role/credential issuance, mutation, claim, START, or provider. An independent
future host must establish the exact live scratch, original phase1 witness,
retirement, fresh native identities and protected unused decision custody.
The fixed read-only query and parser cannot establish that provenance alone;
the gate is empty and no positive execution entrypoint is supplied.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from internal.runtime.current115_product_test_canonical_binding import ProductTestCanonicalBinding
from tests.deploy.current115_product_test_live_owner_current_continuation import canonical,need,pairs,hexn
from tests.deploy.current115_product_test_owner_current_bridge import A01_ROLES,LIMIT

PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_STARTED_A01_DISPOSABLE_V1"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_STARTED_A01_SIGNATURE_V1\0"
PHASE2_ROLES=frozenset(A01_ROLES|{LIMIT})
REVIEWED_PHASE2_PINS=()
STAGES=("A01","A02","A13","A14","GM")
# Parameterized fixed metadata projection. Root-owned private scratch READ ONLY
# transaction only, never part of an app/user role or caller-supplied SQL.
PHASE1_SQL="""WITH scope(t,s,k) AS (VALUES (%s::text,%s::text,%s::text))
SELECT jsonb_build_object(
'run',(SELECT jsonb_build_array(r.operator::text,r.policy_version,r.minutes,
 (extract(epoch FROM r.started_at)*1000000)::bigint,(extract(epoch FROM r.deadline)*1000000)::bigint)
 FROM snapshot_v1.customer_strategy_run r,scope x WHERE (r.tenant_id,r.subject,r.request_key)=(x.t,x.s,x.k)),
'jobs',(SELECT jsonb_agg(jsonb_build_array(m.stage,m.job_key::text,q.state::text,q.generation,q.revision,q.producer,q.draft_sha256,q.lease_owner,q.lease_until IS NULL,
 (extract(epoch FROM q.deadline)*1000000)::bigint,q.predecessor) ORDER BY m.stage)
 FROM snapshot_v1.customer_strategy_run_job m JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(m.tenant_id,m.subject,m.job_key),scope x
 WHERE (m.tenant_id,m.subject,m.request_key)=(x.t,x.s,x.k)),
'request_until',(SELECT (extract(epoch FROM w.valid_until)*1000000)::bigint FROM snapshot_v1.customer_strategy_request w,scope x WHERE (w.tenant_id,w.subject,w.request_key)=(x.t,x.s,x.k)),
'grant',(SELECT jsonb_build_array(g.active,(extract(epoch FROM g.expires_at)*1000000)::bigint) FROM snapshot_v1.queue_grant g,scope x WHERE (g.tenant_id,g.subject)=(x.t,x.s)),
'policy',(SELECT jsonb_build_array(p.version,p.max_minutes,p.set_by::text,(extract(epoch FROM p.valid_until)*1000000)::bigint) FROM snapshot_v1.customer_strategy_run_policy p,scope x WHERE p.tenant_id=x.t ORDER BY p.version DESC LIMIT 1),
'limit',(SELECT jsonb_build_array(l.version,l.max_open,l.max_day,l.set_by::text,(extract(epoch FROM l.valid_until)*1000000)::bigint) FROM snapshot_v1.customer_strategy_limit l,scope x WHERE l.tenant_id=x.t ORDER BY l.version DESC LIMIT 1),
'principals',(SELECT jsonb_agg(jsonb_build_array(p.duty,p.actor::text,p.active) ORDER BY p.duty) FROM snapshot_v1.customer_strategy_principal p,scope x WHERE p.tenant_id=x.t),
'actors',(SELECT jsonb_agg(jsonb_build_array(m.subject::text,m.member_role::text,m.active) ORDER BY m.subject) FROM snapshot_v1.membership m,scope x WHERE m.tenant_id=x.t AND m.subject=ANY(%s::text[])),
'counts',jsonb_build_array((SELECT count(*) FROM snapshot_v1.customer_strategy_request),
 (SELECT count(*) FROM snapshot_v1.customer_strategy_run),(SELECT count(*) FROM snapshot_v1.customer_strategy_run_job),
 (SELECT count(*) FROM snapshot_v1.queue_job),(SELECT count(*) FROM snapshot_v1.customer_strategy_end),
 (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_revoked),
 (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a01_prepared),(SELECT count(*) FROM snapshot_v1.role_attempt_grant),
 (SELECT count(*) FROM snapshot_v1.role_attempt),(SELECT count(*) FROM snapshot_v1.reservation),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt)))"""

def h(raw):return sha256(raw).hexdigest()
def _actor_rows_record(a):
    return sorted([[a["owner_actor"],"customer_strategy_owner",True],
                   [a["operator_actor"],"customer_strategy_operator",True],
                   [a["worker_actor"],"artifact_producer_A01",True],
                   [a["configuration_reviewer_actor"],"artifact_reviewer_A15",True],
                   [a["launch_reviewer_actor"],"customer_strategy_launch_approver",True]])
def actor_rows(binding):
    return _actor_rows_record(binding.record()["actors"])
def query_args(binding):
    need(type(binding) is ProductTestCanonicalBinding)
    b=binding.record()
    return (b["tenant"],b["actors"]["customer_subject"],b["request_key"],[x[0] for x in actor_rows(binding)])
def job_key(key,stage):
    return key if stage=="GM" else h(("customer-strategy-stage-1|"+key+"|"+stage).encode())[:48]
@dataclass(frozen=True,slots=True,repr=False)
class PhaseOne:
    commitment:str
    binding_sha:str
    a01_job:str
    deadline_us:int
    execution_authorized:bool=False

def verify_phase1(rows,*,binding,now,expected_deadline_us,expected_commitment=None):
    """Pure invariant check of independently obtained read-only PG observation.
    Expected deadline and optional commitment come from actual phase1 witness,
    never from the new decision. No positive authorization returned.
    """
    need(type(binding) is ProductTestCanonicalBinding and type(now) is int and type(expected_deadline_us) is int)
    return _verify_phase1_public_record(rows,b=binding.record(),binding_sha=binding.digest,now=now,expected_deadline_us=expected_deadline_us,expected_commitment=expected_commitment)

def _verify_phase1_public_record(rows,*,b,binding_sha,now,expected_deadline_us,expected_commitment=None):
    # Pure invariants only, not authority. Fixed child locator must first
    # independently authenticate the exact historical public binding record.
    need(type(now) is int and type(expected_deadline_us) is int)
    a=b["actors"];k=b["request_key"]
    need(type(rows) is dict and set(rows)=={"run","jobs","request_until","grant","policy","limit","principals","actors","counts"})
    r=rows["run"];need(type(r) is list and len(r)==5 and r[0]==a["operator_actor"] and all(type(v) is int for v in r[1:]))
    version,minutes,started,deadline=r[1:];need(version>0 and 6<=minutes<=240 and started<now*1000000<deadline==expected_deadline_us and deadline<=started+minutes*60000000)
    p,l,g=rows["policy"],rows["limit"],rows["grant"]
    need(type(p) is list and len(p)==4 and type(p[0]) is type(p[1]) is type(p[3]) is int and p[:1]==[version] and p[1]>=minutes and p[2]==a["owner_actor"] and p[3]>=deadline)
    need(type(l) is list and len(l)==5 and all(type(l[i]) is int for i in (0,1,2,4)) and l[:4]==[1,1,1,a["owner_actor"]] and l[4]>=deadline)
    need(type(g) is list and len(g)==2 and g[0] is True and type(g[1]) is int and g[1]>=deadline and l[4]==g[1])
    need(type(rows["request_until"]) is int and rows["request_until"]>=deadline)
    need(rows["principals"]==[["POLICY",a["owner_actor"],True],["START",a["operator_actor"],True]] and rows["actors"]==_actor_rows_record(a))
    need(type(rows["counts"]) is list and all(type(x) is int for x in rows["counts"]) and rows["counts"]==[1,1,5,5,0,0,0,0,0,0,0,0,0])
    expected=[]
    for stage in STAGES:
        predecessor={"A02":"A01","A14":"A13"}.get(stage)
        expected.append([stage,job_key(k,stage),"PLANNED",0,0,None,None,None,True,deadline,job_key(k,predecessor) if predecessor else None])
    need(type(rows["jobs"]) is list and rows["jobs"]==expected and all(type(x[3]) is type(x[4]) is int and x[8] is True for x in rows["jobs"]))
    commitment=h(canonical(rows));need(expected_commitment is None or commitment==expected_commitment)
    return PhaseOne(commitment,binding_sha,job_key(k,"A01"),deadline)

FIELDS=frozenset(("purpose","binding_sha","scratch_sha","phase1_commitment","original_deadline_us","a01_job","generation",
 "owner_actor","reviewer_actor","operator_actor","independent_authorizer_actor","phase1_permit_sha","retirement_sha",
 "fresh_identity_sha","fresh_customer_session_sha","source_policy_sha","public_sha","expires_at","owner_cap_micro","roles",
 "provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized","request_resubmission","start_authorized"))
@dataclass(frozen=True,slots=True,repr=False)
class PhaseTwoReviewedMetadata:
    decision_sha:str
    execution_authorized:bool=False
    expires_at:int|None=None
    fresh_identity_sha:str|None=None
    fresh_customer_session_sha:str|None=None

def verify_phase2(*,raw,signature,public,expected_public_sha,expected_decision_sha,binding,phase1,
                   phase1_permit_sha,retirement_sha,fresh_identity_sha,fresh_customer_session_sha,
                   fresh_identity_until,fresh_customer_session_until,source_policy_sha,expected_authorizer,
                   now,phase1_retired,decision_unused):
    """Only a signed metadata match; owner/reviewer actual authentication and
    decision non-replay must be independently established by a future host.
    Fresh reviewer and fresh customer are independently observed *separate*
    evidence commitments, with independently read expiry ceilings; never a
    preliminary identity-only success or the retired customer session. No raw
    tokens, signing/issuance/consumption here. Root synthetic decision is not
    production owner authentication; a native reviewer login is not consent.
    """
    need(type(binding) is ProductTestCanonicalBinding and type(phase1) is PhaseOne and phase1.binding_sha==binding.digest and phase1.execution_authorized is False)
    need(phase1_retired is True and decision_unused is True)
    need(type(raw) is bytes and 0<len(raw)<=8192 and h(raw)==expected_decision_sha and type(public) is bytes and len(public)==32 and h(public)==expected_public_sha and type(signature) is bytes and len(signature)==64)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs);need(type(v) is dict and set(v)==FIELDS and raw==canonical(v))
    b=binding.record();a=b["actors"]
    need(v["purpose"]==PURPOSE and v["binding_sha"]==binding.digest and v["scratch_sha"]==b["scratch_identity_commitment_sha"] and v["phase1_commitment"]==phase1.commitment)
    need(type(v["original_deadline_us"]) is int and v["original_deadline_us"]==phase1.deadline_us and v["a01_job"]==phase1.a01_job and type(v["generation"]) is int and v["generation"]==0)
    need((v["owner_actor"],v["reviewer_actor"],v["operator_actor"])==(a["owner_actor"],a["metadata_reviewer_actor"],a["operator_actor"]))
    need(type(expected_authorizer) is str and bool(expected_authorizer) and expected_authorizer not in a.values() and v["independent_authorizer_actor"]==expected_authorizer)
    for field,want in (("phase1_permit_sha",phase1_permit_sha),("retirement_sha",retirement_sha),("fresh_identity_sha",fresh_identity_sha),("fresh_customer_session_sha",fresh_customer_session_sha),("source_policy_sha",source_policy_sha),("public_sha",expected_public_sha)):
        need(hexn(want,64) and v[field]==want)
    need(expected_decision_sha!=phase1_permit_sha and len({phase1_permit_sha,retirement_sha,fresh_identity_sha,fresh_customer_session_sha,source_policy_sha})==5)
    need(type(now) is int and type(v["expires_at"]) is int and now<v["expires_at"]<=now+120 and v["expires_at"]*1000000<=phase1.deadline_us)
    need(type(fresh_identity_until) is type(fresh_customer_session_until) is int and v["expires_at"]<=min(fresh_identity_until,fresh_customer_session_until))
    need(type(v["owner_cap_micro"]) is int and v["owner_cap_micro"]==50000 and v["roles"]==sorted(PHASE2_ROLES))
    need(all(v[k] is False for k in ("provider_authorized","receipt_authorized","enrollment_authorized","transport_authorized","request_resubmission","start_authorized")))
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("post-START A01 scope HOLD") from None
    return PhaseTwoReviewedMetadata(expected_decision_sha,expires_at=v["expires_at"],fresh_identity_sha=v["fresh_identity_sha"],fresh_customer_session_sha=v["fresh_customer_session_sha"])

def operational_gate():
    # No integrated host or protected independent fresh identity/decision
    # custody has been reviewed. Never turn metadata into actual authority.
    need(False)
