"""Pure A01 metadata-review intent (not enrollment, approval, or authorization).

Existing canonical owner/launch/hold/PRESEND primitives are inputs to a future
review. This module accepts no broker epoch, transport action, raw credential,
token, payload bytes, or generic extras. It cannot create or return a binding.
A caller-created intent is not evidence; source witnesses must be independently
reconstructed from current locked database records by a future reviewed path.
"""
from dataclasses import dataclass
from hashlib import sha256
import json,re

PURPOSE="SMARTON_CURRENT115_A01_METADATA_REVIEW_INTENT_V1"
REVIEW_PROFILE="current115-a01-owner-only-review"
STAGE="A01"
FIELDS=frozenset((
    "tenant_id","subject","request_key","job_id","stage","worker_actor",
    "generation","attempt_id","attempt_state","manifest_sha","launch_sha","plan_sha",
    "source_sha","request_sha","payload_sha","configuration_sha","owner_actor",
    "operator_actor","launch_reviewer_actor","configuration_reviewer_actor","proposed_metadata_reviewer_actor",
    "proposed_broker_actor","reservation_id","reservation_generation",
    "hold_commitment_sha","credential_ref_commitment_sha","credential_generation","held_amount_minor","reserved_microusd","hold_commitment_version","reference_commitment_version",
    "owner_review_until","launch_review_until","lease_until","hold_until","requested_review_until",
    "profile_scope","profile_plan_sha","profile_journal_sha","profile_cluster_identifier",
    "native_request_sha","native_approval_sha","native_approval_purpose","native_approval_until",
    "scratch_identity_commitment_sha","review_profile","broker_binding_present","actual_broker_epoch",
    "launch_observed","budget_state","fixture_only",
))
DIGESTS=frozenset(("manifest_sha","launch_sha","plan_sha","source_sha","request_sha",
    "payload_sha","configuration_sha","hold_commitment_sha","credential_ref_commitment_sha",
    "profile_plan_sha","profile_journal_sha","native_request_sha","native_approval_sha","scratch_identity_commitment_sha"))
LABELS=frozenset(("tenant_id","subject","worker_actor","owner_actor","operator_actor",
    "launch_reviewer_actor","configuration_reviewer_actor","proposed_metadata_reviewer_actor","proposed_broker_actor","reservation_id"))
TIMES=frozenset(("owner_review_until","launch_review_until","lease_until","hold_until","requested_review_until","native_approval_until"))
NATIVE_PURPOSE="SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1"
SCOPE="SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1"
PLAN="e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58"

def _need(value):
    if value is not True:raise ValueError("A01 metadata review intent unavailable")
def _hex(value,length):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{"+str(length)+"}",value) is not None

@dataclass(frozen=True,slots=True,repr=False)
class MetadataReviewIntent:
    commitment_sha256:str
    canonical_record:bytes
    status:str="HOLD_METADATA_ENROLLMENT_NOT_IMPLEMENTED"
    broker_epoch:None=None
    binding_created:bool=False
    execution_authorized:bool=False

def prepare_review_intent(record,*,now):
    """Compute a bounded review intent only; never an approval or broker epoch.

    Strictly rejects caller-supplied canonical broker state. Absence of an
    actual binding/epoch is required for this first-slot review intent; because
    no enrollment API exists, the result remains HOLD unconditionally.
    """
    _need(type(record) is dict and set(record)==FIELDS and type(now) is int and now>0)
    v=dict(record)
    _need(v["stage"]==STAGE and v["review_profile"]==REVIEW_PROFILE and v["profile_scope"]==SCOPE and v["profile_plan_sha"]==PLAN and v["native_approval_purpose"]==NATIVE_PURPOSE)
    _need(all(_hex(v[k],64) for k in DIGESTS))
    _need(all(type(v[k]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v[k]) is not None for k in LABELS))
    _need(_hex(v["request_key"],48) and _hex(v["job_id"],48) and _hex(v["attempt_id"],32))
    _need(sha256(v["request_key"].encode("ascii")).hexdigest()==v["native_request_sha"])
    # Exact existing stage-key mapping, not a caller-selected unrelated job.
    stage_key=sha256(("customer-strategy-stage-1|"+v["request_key"]+"|A01").encode("ascii")).hexdigest()[:48]
    _need(v["job_id"]==stage_key)
    _need(type(v["generation"]) is int and v["generation"]==1 and type(v["reservation_generation"]) is int and v["reservation_generation"]==1)
    _need(type(v["credential_generation"]) is int and 1<=v["credential_generation"]<=999999999999)
    _need(type(v["held_amount_minor"]) is int and 1<=v["held_amount_minor"]<=100000000 and type(v["reserved_microusd"]) is int and v["reserved_microusd"]==v["held_amount_minor"]*10000)
    _need(v["hold_commitment_version"]=="smarton-a01-metadata-hold-v2" and v["reference_commitment_version"]=="smarton-a01-metadata-ref-v2")
    _need(v["attempt_state"]=="PRESEND" and v["launch_observed"] is True and v["budget_state"]=="HELD")
    _need(v["broker_binding_present"] is False and v["actual_broker_epoch"] is None and v["fixture_only"] is True)
    _need(type(v["profile_cluster_identifier"]) is str and re.fullmatch(r"[0-9]{19,20}",v["profile_cluster_identifier"]) is not None)
    actors=("subject","worker_actor","owner_actor","operator_actor","launch_reviewer_actor","configuration_reviewer_actor",
            "proposed_metadata_reviewer_actor","proposed_broker_actor")
    _need(len({v[k] for k in actors})==len(actors))
    _need(all(type(v[k]) is int and 1<=v[k]<=999999999999 for k in TIMES))
    _need(now<v["requested_review_until"]<=min(v["owner_review_until"],v["launch_review_until"],v["lease_until"],v["hold_until"],v["native_approval_until"]))
    raw=json.dumps({"purpose":PURPOSE,"intent":v},sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return MetadataReviewIntent(sha256(raw).hexdigest(),raw)
