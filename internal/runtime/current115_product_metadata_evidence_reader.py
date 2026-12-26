"""Proposed server-bound read-only interface; operational evidence is absent.

Field provenance is a review contract over existing canonical joins, not SQL
or a new privilege. Existing fixture collector may not be used. No generic
query callback, caller identity/token, or caller-selected scope on read().
"""
from dataclasses import dataclass
from hashlib import sha256
from types import MappingProxyType
import re
from internal.contracts.service import Context
from internal.skills.role_execution import ExecutionKey
from internal.runtime.current115_product_metadata_intent import FIELDS

# Each value identifies the existing source(s) or explicitly missing vetted
# normal-product operation. The actual reader MUST independently enforce
# canonical current predicates; this static map is not evidence.
_GROUPS=(
 ("customer_strategy_request + customer_strategy_run + customer_strategy_run_job + queue_job; actual session Context bound",("tenant_id","subject","request_key","job_id","stage","customer_request_sha")),
 ("role_attempt + role_attempt_grant + queue_job; manifest_a01_runtime_current and exact current ExecutionKey",("worker_actor","generation","attempt_id","attempt_state","request_sha","lease_until")),
 ("customer_strategy_manifest immutable envelope + current owner/START principals + current run/limit policy; manifest not revoked",("manifest_sha","owner_actor","operator_actor","owner_review_until","run_policy_version","limit_version")),
 ("manifest_launch_approval + manifest_launch_observed + manifest_launch_plan; current independent launch, no revocation",("launch_sha","plan_sha","source_sha","payload_sha","configuration_sha","launch_reviewer_actor","launch_review_until","launch_observed","credential_generation")),
 ("canonical current approved configuration binding and independent reviewer policy; no client GUC authority",("configuration_reviewer_actor",)),
 ("a01_hold_approval + a01_hold_binding + role_attempt_grant + reservation + outbox HELD; exact existing v2 commitment recipes",("reservation_id","reservation_generation","hold_commitment_sha","credential_ref_commitment_sha","held_amount_minor","reserved_microusd","hold_commitment_version","reference_commitment_version","hold_until","budget_state")),
 ("canonical manifest_broker_binding + production_dispatch + production_usage_receipt absence checked within exact current scope",("broker_binding_present","actual_broker_epoch")),
 ("MISSING: separately approved normal product environment identity and actual nonfixture request/runtime provenance",("product_environment_sha","fixture_only","review_profile")),
 ("MISSING: independently approved normal product identity issuer/actor policy and server-owned reviewer/broker intent",("product_identity_policy_sha","proposed_metadata_reviewer_actor","proposed_broker_actor")),
 ("MISSING: independently authorized normal owner decision current expiry bounded by current canonical authority; not caller supplied",("requested_review_until",)),
)
_PROVENANCE={field:source for source,fields in _GROUPS for field in fields}
if len(_PROVENANCE)!=sum(len(fields) for _,fields in _GROUPS) or set(_PROVENANCE)!=FIELDS:
    raise RuntimeError("product evidence provenance incomplete")
FIELD_PROVENANCE=MappingProxyType(_PROVENANCE)
MISSING_DEPENDENCIES=("approved_product_environment_identity","approved_product_reviewer_identity_policy",
    "scoped_canonical_product_reader","canonical_product_owner_and_reviewer_receipt_transaction")

def _need(ok):
    if ok is not True:raise ValueError("product evidence scope unavailable")

@dataclass(frozen=True,slots=True,repr=False)
class ServerBoundEvidenceScope:
    """Pure join key only, not authentication/authority.

    Construct inside trusted server composition *after* existing customer
    session resolution and binding to the canonical scheduler ExecutionKey.
    The actual product reader is not present; no operation trusts this value
    as proof, and no request handler may create it from customer parameters.
    """
    context:Context
    request_key:str
    execution_key:ExecutionKey

def bind_existing_server_scope(context,request_key,execution_key):
    _need(type(context) is Context and context.mfa is True and context.can_submit is True)
    _need(type(request_key) is str and re.fullmatch(r"[a-f0-9]{48}",request_key) is not None)
    _need(type(execution_key) is ExecutionKey and type(execution_key.lease_generation) is int and execution_key.lease_generation==1)
    _need((context.tenant,context.subject)==(execution_key.tenant,execution_key.subject))
    _need(all(type(v) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v) is not None
        for v in (context.tenant,context.subject,execution_key.worker_actor)))
    _need(context.subject!=execution_key.worker_actor)
    _need(execution_key.job_id==sha256(("customer-strategy-stage-1|"+request_key+"|A01").encode("ascii")).hexdigest()[:48])
    return ServerBoundEvidenceScope(context,request_key,execution_key)

@dataclass(frozen=True,slots=True,repr=False)
class ProductEvidenceReadResult:
    state:str
    observation:None=None
    execution_authorized:bool=False
    missing_dependencies:tuple=MISSING_DEPENDENCIES

class ProductCanonicalEvidenceReader:
    """Intentionally closed until the exact actual canonical RPC is reviewed.

    Bound only to an existing server session/scheduler join key. No generic
    connection callback or SQL surface, and no runtime branch that can read
    fixture proof, allocate metadata, or confuse a pure scope with evidence.
    """
    def __init__(self,scope,*,enabled=False):
        _need(type(scope) is ServerBoundEvidenceScope and type(enabled) is bool)
        self._scope=bind_existing_server_scope(scope.context,scope.request_key,scope.execution_key)
        self._enabled=enabled

    def read_current(self):
        if not self._enabled:return ProductEvidenceReadResult("HOLD_DISABLED")
        return ProductEvidenceReadResult("HOLD_PRODUCT_CANONICAL_READER_NOT_REVIEWED")
