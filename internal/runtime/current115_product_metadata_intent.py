"""Separate normal-product metadata profile contract; pure HOLD, not authority.

The trusted server must reconstruct both observations from independently
authorized current canonical rows and verified server identity. No customer
DTO may populate these values. This parser never performs authentication,
records owner/reviewer consent, allocates an epoch, or authorizes execution.
The old disposable intent and its overlay remain unchanged.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from internal.auth.session import VerifiedIdentity
from internal.runtime.current115_a01_metadata_review_intent import (
    FIELDS as FIXTURE_FIELDS, DIGESTS as FIXTURE_DIGESTS, LABELS, TIMES as FIXTURE_TIMES,
)

PURPOSE="SMARTON_CURRENT115_PRODUCT_A01_METADATA_INTENT_V1"
PROFILE="current115-product-a01-metadata-v1"
# No native/scratch/fixture approval can be relabelled as product authority.
REMOVED=frozenset({"native_request_sha","native_approval_sha","native_approval_purpose",
    "native_approval_until","scratch_identity_commitment_sha","profile_scope",
    "profile_plan_sha","profile_journal_sha","profile_cluster_identifier"})
ADDED=frozenset({"customer_request_sha","product_environment_sha","product_identity_policy_sha",
    "run_policy_version","limit_version"})
FIELDS=(FIXTURE_FIELDS-REMOVED)|ADDED
DIGESTS=(FIXTURE_DIGESTS-REMOVED)|frozenset({"customer_request_sha","product_environment_sha","product_identity_policy_sha"})
TIMES=FIXTURE_TIMES-REMOVED

def need(ok):
    if ok is not True:raise ValueError("product metadata context unavailable")
def hexn(v,n):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+"}",v) is not None

@dataclass(frozen=True,slots=True,repr=False)
class ProductMetadataIntent:
    canonical_record:bytes
    commitment_sha256:str
    status:str="HOLD_PRODUCT_AUTHORITY_NOT_REVIEWED"
    execution_authorized:bool=False
    metadata_only:bool=True
    broker_epoch:None=None

def inspect_product_context(observed,*,authenticated_customer,verified_environment_sha,
                            verified_identity_policy_sha,now):
    """Pure contract only. VerifiedIdentity is not authentication by itself.

    Approved environment/identity commitments are trusted policy inputs,
    not request parameters. Production evidence reader/profile absent.
    """
    need(type(observed) is dict and set(observed)==FIELDS and type(now) is int and now>0)
    v=dict(observed)
    need(type(authenticated_customer) is VerifiedIdentity and authenticated_customer.mfa is True)
    need((authenticated_customer.tenant,authenticated_customer.subject)==(v["tenant_id"],v["subject"]))
    need(v["stage"]=="A01" and v["review_profile"]==PROFILE and v["fixture_only"] is False)
    need(all(hexn(v[k],64) for k in DIGESTS))
    need(hexn(verified_environment_sha,64) and hexn(verified_identity_policy_sha,64))
    need(v["product_environment_sha"]==verified_environment_sha and v["product_identity_policy_sha"]==verified_identity_policy_sha)
    need(all(type(v[k]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v[k]) is not None for k in LABELS))
    need(hexn(v["request_key"],48) and hexn(v["job_id"],48) and hexn(v["attempt_id"],32))
    need(v["customer_request_sha"]==sha256(v["request_key"].encode("ascii")).hexdigest())
    need(v["job_id"]==sha256(("customer-strategy-stage-1|"+v["request_key"]+"|A01").encode("ascii")).hexdigest()[:48])
    need(type(v["generation"]) is int and v["generation"]==1 and type(v["reservation_generation"]) is int and v["reservation_generation"]==1)
    need(all(type(v[k]) is int and 1<=v[k]<=2147483647 for k in ("run_policy_version","limit_version")))
    need(type(v["credential_generation"]) is int and 1<=v["credential_generation"]<=999999999999)
    need(type(v["held_amount_minor"]) is int and 1<=v["held_amount_minor"]<=100000000 and type(v["reserved_microusd"]) is int and v["reserved_microusd"]==v["held_amount_minor"]*10000)
    need(v["hold_commitment_version"]=="smarton-a01-metadata-hold-v2" and v["reference_commitment_version"]=="smarton-a01-metadata-ref-v2")
    need(v["attempt_state"]=="PRESEND" and v["launch_observed"] is True and v["budget_state"]=="HELD")
    need(v["broker_binding_present"] is False and v["actual_broker_epoch"] is None)
    actors=("subject","worker_actor","owner_actor","operator_actor","launch_reviewer_actor","configuration_reviewer_actor","proposed_metadata_reviewer_actor","proposed_broker_actor")
    need(len({v[k] for k in actors})==len(actors))
    need(all(type(v[k]) is int and 1<=v[k]<=999999999999 for k in TIMES))
    need(now<v["requested_review_until"]<=min(v[k] for k in TIMES))
    raw=json.dumps({"purpose":PURPOSE,"intent":v},sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return ProductMetadataIntent(raw,sha256(raw).hexdigest())

def compare_product_context(original,current,*,authenticated_customer,verified_environment_sha,
                            verified_identity_policy_sha,now,authenticated_reviewer,review_receipt_consumed):
    """Pure stale/replay rejection; cannot consume, approve or persist a receipt.

    Receipt state MUST eventually be independently read and consumed atomically
    by reviewed canonical transaction. False here is not evidence or permission.
    """
    need(type(original) is ProductMetadataIntent and original.execution_authorized is False)
    need(review_receipt_consumed is False)
    rebuilt=inspect_product_context(current,authenticated_customer=authenticated_customer,
        verified_environment_sha=verified_environment_sha,verified_identity_policy_sha=verified_identity_policy_sha,now=now)
    need(rebuilt==original)
    need(type(authenticated_reviewer) is VerifiedIdentity and authenticated_reviewer.mfa is True)
    need((authenticated_reviewer.tenant,authenticated_reviewer.subject)==(current["tenant_id"],current["proposed_metadata_reviewer_actor"]))
    return rebuilt
