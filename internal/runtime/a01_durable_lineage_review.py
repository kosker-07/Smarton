"""Read-only A01 normal-product gateway readiness and durable lineage review.

No SQL, credential, callback, epoch allocation, receipt creation, claim or
provider operation exists here. The actual current ProductMetadataRepository is closed; this module is not a replacement.
The optional inspected row projections are diagnostics ONLY, not trusted
proof, and cannot authorize a send or substitute for an authenticated reader.
Integration order: server-owned current canonical receipt and independently
verified product decision -> actual owner-only broker binding/epoch -> private
broker request and durable consume -> independent send reverify/usage receipt.
The existing product evidence query is hard FALSE, legacy singleton binding
requires separate enrollment, and private broker_consume_launch only writes
metadata; none grants a transport key. This comparator neither queries them
nor accepts a supplied epoch as an authority. Real authenticated peer, approved
current reader, independent cost/receipt and separate A15 review remain missing.
"""
from dataclasses import dataclass
from internal.skills.loader import _hex,_id

@dataclass(frozen=True,slots=True,repr=False)
class DurableLineageCompatibility:
    state:str
    observed_shape_matches:bool=False
    production_authorized:bool=False
    execution_authorized:bool=False
    metadata_authorized:bool=False
    retry_authorized:bool=False

@dataclass(frozen=True,slots=True,repr=False)
class A01ReadProjection:
    tenant_id:str
    subject:str
    request_key:str
    job_id:str
    worker_actor:str
    generation:int
    attempt_id:str
    attempt_state:str
    queue_state:str
    launch_sha:str
    plan_sha:str
    request_sha:str
    payload_sha:str
    budget_state:str
    held_amount_minor:int
    reserved_microusd:int
    lease_until:int

@dataclass(frozen=True,slots=True,repr=False)
class ProductDecisionProjection:
    tenant_id:str
    subject:str
    request_key:str
    intent_sha:str
    nonce_sha:str
    reviewer_actor:str
    identity_policy_sha:str
    identity_sha:str
    action_sha:str
    action_until:int
    expires_at:int

@dataclass(frozen=True,slots=True,repr=False)
class BrokerBindingProjection:
    tenant_id:str
    subject:str
    job_id:str
    stage:str
    broker_login:str
    broker_actor:str
    epoch:int

@dataclass(frozen=True,slots=True,repr=False)
class BrokerRequestProjection:
    tenant_id:str
    subject:str
    job_id:str
    epoch:int
    broker_actor:str
    stage:str
    challenge_sha:str
    launch_sha:str
    plan_sha:str
    request_sha:str
    payload_sha:str
    attempt_id:str
    expires_at:int

@dataclass(frozen=True,slots=True,repr=False)
class ConsumedProjection:
    tenant_id:str
    subject:str
    job_id:str
    epoch:int
    challenge_sha:str
    attempt_id:str

@dataclass(frozen=True,slots=True,repr=False)
class UnknownProjection:
    tenant_id:str
    subject:str
    job_id:str
    epoch:int
    challenge_sha:str

def _scope(x):return x.tenant_id,x.subject,x.job_id
def _product_scope(x):return x.tenant_id,x.subject,x.request_key
def _positive(n):return type(n)is int and n>0
def _result(state,match=False):return DurableLineageCompatibility(state,match)

def compare_durable_lineage(*,review_enabled=False,current,decision=None,binding=None,request=None,
                             consumed=None,unknown=None,dispatch_seen=None,
                             usage_seen=None,disabled_seen=None,now=None):
    """Check exact known canonical row shape for reviewer diagnosis ONLY.

    Existing normal-product canonical evidence query is dormant: actual
    authenticated current/receipt/role visibility is absent. These values
    may be synthetic or stale; they can NEVER authorize, prove absence or
    produce a BrokerLaunch. Future real reader must prove identity/current
    locks independently and all writes must recheck. Dispatch/usage flags
    are observations not permission; absent/unknown visibility fails closed.
    """
    if review_enabled is not True:return _result('HOLD_COMPATIBILITY_REVIEW_DISABLED')
    try:
        if type(now)is not int or type(current)is not A01ReadProjection:
            return _result("HOLD_NO_CURRENT_PRODUCT")
        c=current
        if not all(_id(x) for x in (c.tenant_id,c.subject,c.request_key,c.job_id,c.worker_actor,c.attempt_id)) or not all(_hex(x) for x in (c.launch_sha,c.plan_sha,c.request_sha,c.payload_sha)):
            return _result("HOLD_LINEAGE_MISMATCH")
        # Historical terminal/ambiguous records are never a new opportunity.
        if usage_seen is True or dispatch_seen is True:
            return _result("HOLD_PROVIDER_HISTORY_PRESENT")
        if c.attempt_state=="UNKNOWN_EXTERNAL":return _result("HOLD_UNKNOWN_TERMINAL")
        if dispatch_seen is not False or usage_seen is not False or disabled_seen is not False:
            return _result("HOLD_VISIBILITY_OR_REVOKE_UNVERIFIED")
        if (type(c.generation)is not int or c.generation!=1 or c.attempt_state!="PRESEND" or c.queue_state!="RUNNING"
            or not _positive(c.held_amount_minor) or not _positive(c.reserved_microusd) or c.held_amount_minor*10000!=c.reserved_microusd
            or c.budget_state!="HELD" or not _positive(c.lease_until) or c.lease_until<=now):
            return _result("HOLD_CURRENT_OR_BUDGET_CHANGED")
        if type(decision)is not ProductDecisionProjection:return _result("HOLD_NO_PRODUCT_RECEIPT")
        d=decision
        if (_product_scope(c)!=_product_scope(d) or not _id(d.reviewer_actor) or d.reviewer_actor in (c.subject,c.worker_actor)
            or not all(_hex(x) for x in (d.intent_sha,d.nonce_sha,d.identity_policy_sha,d.identity_sha,d.action_sha))
            or not _positive(d.action_until) or not _positive(d.expires_at) or not now<d.expires_at<=min(d.action_until,c.lease_until)):
            return _result("HOLD_PRODUCT_RECEIPT_MISMATCH")
        if type(binding)is not BrokerBindingProjection:return _result("HOLD_NO_BROKER_EPOCH")
        b=binding
        if (_scope(b)!=_scope(c) or b.stage!="A01" or b.broker_login!="customer_strategy_transport_broker"
            or not _id(b.broker_actor) or b.broker_actor in (c.subject,c.worker_actor,d.reviewer_actor) or not _positive(b.epoch)):
            return _result("HOLD_BROKER_BINDING_MISMATCH")
        if type(request)is not BrokerRequestProjection:return _result("HOLD_BOUND_METADATA_NOT_SEND_AUTHORITY",True)
        r=request
        if (_scope(r)!=_scope(c) or r.stage!="A01" or type(r.epoch)is not int or r.epoch!=b.epoch or r.broker_actor!=b.broker_actor
            or (r.launch_sha,r.plan_sha,r.request_sha,r.payload_sha,r.attempt_id)!=(c.launch_sha,c.plan_sha,c.request_sha,c.payload_sha,c.attempt_id)
            or not _hex(r.challenge_sha) or not _positive(r.expires_at) or r.expires_at>min(c.lease_until,d.expires_at)):
            return _result("HOLD_BROKER_REQUEST_MISMATCH")
        if consumed is None:
            if unknown is not None:return _result("HOLD_LINEAGE_MISMATCH")
            return _result("HOLD_EXPIRED_REQUEST" if r.expires_at<=now else "HOLD_REQUEST_METADATA_NOT_SEND_AUTHORITY",True)
        if type(consumed)is not ConsumedProjection:return _result("HOLD_LINEAGE_MISMATCH")
        o=consumed
        if (_scope(o)!=_scope(c) or type(o.epoch)is not int or (o.epoch,o.challenge_sha,o.attempt_id)!=(r.epoch,r.challenge_sha,r.attempt_id)):
            return _result("HOLD_LINEAGE_MISMATCH")
        if unknown is not None:
            if type(unknown)is not UnknownProjection or _scope(unknown)!=_scope(c) or type(unknown.epoch)is not int or (unknown.epoch,unknown.challenge_sha)!=(o.epoch,o.challenge_sha):
                return _result("HOLD_LINEAGE_MISMATCH")
            return _result("HOLD_UNKNOWN_TERMINAL",True)
        return _result("HOLD_CONSUMED_METADATA_NOT_SEND_AUTHORITY",True)
    except Exception:return _result("HOLD_LINEAGE_MISMATCH")
