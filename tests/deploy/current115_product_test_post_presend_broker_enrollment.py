"""Dormant exact synthetic post-PRESEND broker enrollment contract.

The installed legacy fixture inserts binding/send-enable as snapshot_owner.
This module deliberately contains no SQL writes, grant, role/key material,
provider or wire. A reviewed least-privilege canonical enrollment transaction
and independent same-live observation do not yet exist. Typed metadata and
signatures here are comparison-only, NOT actual authority.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from tests.deploy.current115_product_test_live_owner_current_continuation import canonical,need,pairs,hexn

PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_POST_PRESEND_BROKER_ENROLLMENT_METADATA_V1"
DOMAIN=b"SMARTON_CURRENT115_PRODUCT_TEST_POST_PRESEND_BROKER_ENROLLMENT_SIGNATURE_V1\0"
BROKER_ROLE="customer_strategy_transport_broker"
PROVIDER="openai"
MODEL="gpt-approved-test"
STAGE="A01"
FLAGS=("real_provider_authorized","provider_call_authorized","receipt_authorized","wire_authorized",
       "spend_authorized","role_activation_authorized","request_resubmission","start_authorized","execution_authorized")
SHA_FIELDS=("binding_sha","scratch_sha","phase1_sha","final_decision_sha","presend_sha",
            "launch_sha","request_sha","payload_sha","request_shape_sha","plan_sha",
            "source_policy_sha","budget_witness_sha","provider_policy_sha","public_sha")
FIELDS=frozenset(("purpose","fixture_only","metadata_only","tenant","subject","job","generation",
 "stage","provider","model","broker_login","broker_actor","worker_actor","launch_reviewer","independent_authorizer",
 "original_deadline_us","lease_until","expires_at","owner_cap_micro","reservation_amount_minor","request_cap_micro","epoch",
 *SHA_FIELDS,*FLAGS))

@dataclass(frozen=True,slots=True,repr=False)
class CurrentPresendObservation:
    """Future actual observer projection. Caller-created instance proves nothing."""
    binding_sha:str
    scratch_sha:str
    phase1_sha:str
    final_decision_sha:str
    presend_sha:str
    launch_sha:str
    request_sha:str
    payload_sha:str
    request_shape_sha:str
    plan_sha:str
    source_policy_sha:str
    budget_witness_sha:str
    provider_policy_sha:str
    tenant:str
    subject:str
    job:str
    worker_actor:str
    launch_reviewer:str
    historical_actors:tuple
    original_deadline_us:int
    lease_until:int
    final_scope_until:int
    budget_until:int
    provider_policy_until:int
    owner_cap_micro:int
    reservation_amount_minor:int
    request_cap_micro:int
    current_state:str
    generation:int
    held_state:str
    revoked:bool
    prior_enrollment_rows:int
    prior_send_rows:int
    prior_request_rows:int
    prior_dispatch_rows:int
    prior_usage_rows:int
    execution_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class HistoricalActorObservation:
    """Separate observed history projection, never caller authority."""
    owner_actor:str
    operator_actor:str
    worker_actor:str
    launch_reviewer:str
    additional_actors:tuple=()

@dataclass(frozen=True,slots=True,repr=False)
class ReviewedEnrollmentMetadata:
    decision_sha:str
    expires_at:int
    execution_authorized:bool=False

def _h(raw):return sha256(raw).hexdigest()

def validate_enrollment_metadata(*,raw,signature,public,expected_decision_sha,expected_public_sha,
                                 retired_public_shas,expected_authorizer,expected_broker_actor,
                                 current,expected_history,now):
    """Compare signed new scope against separately obtained expected current.

    No database reads, key custody, grant, enrollment consumption or send.
    An independent fixed host must establish all supplied observations and
    non-replay under the same actual locked canonical transaction.
    """
    need(type(current) is CurrentPresendObservation and current.execution_authorized is False)
    need(type(now) is int and 0<now)
    need(type(raw) is bytes and 0<len(raw)<=8192 and _h(raw)==expected_decision_sha)
    need(type(public) is bytes and len(public)==32 and _h(public)==expected_public_sha)
    need(type(signature) is bytes and len(signature)==64)
    need(type(retired_public_shas) is tuple and len(retired_public_shas)>=2
         and all(hexn(x,64) for x in retired_public_shas) and len(set(retired_public_shas))==len(retired_public_shas)
         and expected_public_sha not in retired_public_shas)
    v=json.loads(raw.decode("ascii"),object_pairs_hook=pairs)
    need(type(v) is dict and set(v)==FIELDS and raw==canonical(v))
    need(v["purpose"]==PURPOSE and v["fixture_only"] is True and v["metadata_only"] is True
         and all(v[k] is False for k in FLAGS))
    need((v["stage"],v["provider"],v["model"],v["broker_login"])==(STAGE,PROVIDER,MODEL,BROKER_ROLE))
    for field in SHA_FIELDS:
        want=expected_public_sha if field=="public_sha" else getattr(current,field)
        need(hexn(want,64) and v[field]==want)
    need(expected_decision_sha!=current.final_decision_sha)
    for field in ("tenant","subject","job","worker_actor","launch_reviewer"):
        want=getattr(current,field);need(type(want) is str and bool(want) and v[field]==want)
    need(type(expected_history) is HistoricalActorObservation and type(expected_history.additional_actors) is tuple)
    historical=(expected_history.owner_actor,expected_history.operator_actor,expected_history.worker_actor,
                expected_history.launch_reviewer,*expected_history.additional_actors)
    need(all(type(x) is str and bool(x) for x in historical) and len(set(historical))==len(historical))
    need(expected_history.worker_actor==current.worker_actor and expected_history.launch_reviewer==current.launch_reviewer
         and current.worker_actor!=current.launch_reviewer)
    need(type(current.historical_actors) is tuple and all(type(x) is str and bool(x) for x in current.historical_actors)
         and len(set(current.historical_actors))==len(current.historical_actors)
         and set(current.historical_actors)==set(historical))
    need(type(expected_authorizer) is type(expected_broker_actor) is str and bool(expected_authorizer) and bool(expected_broker_actor))
    need(expected_authorizer!=expected_broker_actor and
         not {expected_authorizer,expected_broker_actor}&(set(current.historical_actors)|{current.worker_actor,current.launch_reviewer,current.subject}))
    need((v["independent_authorizer"],v["broker_actor"])==(expected_authorizer,expected_broker_actor))
    need(current.current_state=="PRESEND" and current.held_state=="HELD" and current.revoked is False)
    need(type(current.generation) is int and current.generation==1 and type(v["generation"]) is int and v["generation"]==1)
    # Fresh disposable proof only: no prior admission or retry epoch inferred.
    counters=(current.prior_enrollment_rows,current.prior_send_rows,current.prior_request_rows,current.prior_dispatch_rows,current.prior_usage_rows)
    need(all(type(x) is int and x==0 for x in counters) and type(v["epoch"]) is int and v["epoch"]==1)
    for field in ("original_deadline_us","lease_until","owner_cap_micro","reservation_amount_minor","request_cap_micro"):
        want=getattr(current,field);need(type(want) is int and want>0 and type(v[field]) is int and v[field]==want)
    need(current.owner_cap_micro==50000 and current.request_cap_micro<=current.owner_cap_micro
         and current.reservation_amount_minor==1)
    # Reservation is the exact synthetic minor-unit row; do not compare it
    # to micro-cap units. Actual budget witness must verify settlement,
    # currency/unit conversion, total cap and held amount independently.
    need(all(type(x) is int for x in (current.final_scope_until,current.budget_until,current.provider_policy_until,v["expires_at"])))
    need(now<v["expires_at"]<=min(now+120,current.lease_until,current.original_deadline_us//1000000,
                                current.final_scope_until,current.budget_until,current.provider_policy_until))
    try:Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    except Exception:raise ValueError("post-PRESEND broker enrollment HOLD") from None
    return ReviewedEnrollmentMetadata(expected_decision_sha,v["expires_at"])

def enroll_one_post_presend(*,work_fd,intent_fd,intent_pin_fd):
    """Fixed future entry, no generic SQL or caller-supplied scope.

    HOLD: missing canonical reviewed enrollment RPC/transaction. It must
    independently prove actual PRESEND + exact launch/lease/hold/current
    policy under the same lock, authenticate the independent new role,
    consume protected unused signed decision once, create only the fixed
    binding and send-admission rows atomically, and deny revoke/replay.
    No owner insertion, generic grant, transport or receipt here.
    """
    need(False)
