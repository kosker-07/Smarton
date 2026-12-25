"""Review-only OpenAI managed-strategy metadata derivation.

This is a *non-authorizing* checker, not a worker or broker entrypoint.  It
accepts independently read, current metadata and the existing exact OpenAI
request/permit shapes, does not issue or consume a permit, never reads key
material, does not call a database/provider/tokenizer, and has no wire method.
The caller must NOT use a successful check as authority. Durable broker-only
consumption, post-TLS revalidation and canonical managed SQL are still needed.
"""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import re

from internal.runtime.provider_transport_broker_proposal import (
    BrokerLaunch, exact_request_shape_sha256,
)
from internal.skills.loader import _hex, _id
from internal.skills.openai_transport import DispatchPermit, _payload
from internal.skills.role_execution import (
    ExecutionKey, ApprovedEvidence, TransportRequest, _key_ok, _json, _sha,
)

_STAGES = frozenset(("A01", "A02", "A13", "A14", "GM"))
_CONFIG_DOMAIN = "smarton-managed-openai-config-v1-review"
_INT_MAX = 2**63 - 1
_EPOCH_MAX = 253402300799

def _integer(v, lo, hi):
    return type(v) is int and lo <= v <= hi

def _model(v):
    return type(v) is str and re.fullmatch(r"gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}", v) is not None and not v.startswith("gpt-fixture")

def _ref(v):
    return type(v) is str and re.fullmatch(r"ref-[A-Za-z0-9_-]{1,90}", v) is not None

@dataclass(frozen=True, slots=True, repr=False)
class OpenAIReviewedConfiguration:
    tenant: str
    provider: str
    model: str
    tokenizer_sha256: str
    pricing_sha256: str
    context_tokens: int
    max_output_tokens: int
    input_rate_microusd_per_million: int
    output_rate_microusd_per_million: int
    expires_at: int

    def commitment(self):
        # New, explicitly versioned review-only configuration hash; it is not
        # a claim that an existing opaque production config has this shape.
        return _sha(_json({"domain": _CONFIG_DOMAIN, "configuration": asdict(self)}))

@dataclass(frozen=True, slots=True, repr=False)
class OpenAIVaultMetadata:
    tenant: str
    provider: str
    credential_ref: str
    generation: int
    monthly_cap_minor: int
    active: bool

@dataclass(frozen=True, slots=True, repr=False)
class OpenAIManagedStageApproval:
    key: ExecutionKey
    stage: str
    owner_decision_sha256: str
    source_version_sha256: str
    ordered_evidence_sha256: tuple
    # A13 source is independently verified GA4 aggregate digest (not merely
    # one of two owner-committed auxiliary artifacts). Other stages leave None.
    a13_ga4_aggregate_sha256: str | None
    reservation_id: str
    expires_at: int
    active: bool

@dataclass(frozen=True, slots=True, repr=False)
class OpenAIManagedBudgetMetadata:
    tenant: str
    period: str
    owner_cap_minor: int
    server_charge_minor: int
    server_receipt_sha256: str
    allocations_total_minor: int
    tenant_allocation_minor: int
    tenant_budget_cap_minor: int
    tenant_held_minor: int
    tenant_settled_minor: int
    reservation_id: str
    reservation_minor: int
    reservation_state: str

@dataclass(frozen=True, slots=True, repr=False)
class OpenAIManagedCountEvidence:
    payload_sha256: str
    configuration_sha256: str
    tokenizer_sha256: str
    input_tokens: int

@dataclass(frozen=True, slots=True)
class OpenAIManagedReview:
    payload_sha256: str
    request_shape_sha256: str
    worst_case_cost_microusd: int
    max_reserved_context_tokens: int
    # Always false, even on successful metadata verification.
    dispatch_authorized: bool = field(default=False, init=False)

def verify_managed_openai_review(*, request, launch, permit, stage_witness,
                                 configuration, vault, approval, budget,
                                 count, now):
    """Return metadata-only exact review or None. No side effects.

    Independent readers must already have established provenance, actual
    source authorization, canonical HELD reservation and verified tokenizer.
    This checker rebinds them; it does not establish their provenance or
    substitute for transaction locks. Do not expose these inputs to workers.
    """
    try:
        if not _integer(now, 1, _EPOCH_MAX):
            return None
        if (type(request) is not TransportRequest or type(launch) is not BrokerLaunch
            or type(permit) is not DispatchPermit or type(stage_witness) is not dict
            or type(configuration) is not OpenAIReviewedConfiguration
            or type(vault) is not OpenAIVaultMetadata
            or type(approval) is not OpenAIManagedStageApproval
            or type(budget) is not OpenAIManagedBudgetMetadata
            or type(count) is not OpenAIManagedCountEvidence):
            return None
        if (not _key_ok(launch.key) or not _key_ok(approval.key) or launch.key != approval.key
            or type(request.role) is not str or request.role not in _STAGES
            or approval.stage != request.role or approval.active is not True
            or (request.provider, launch.provider, configuration.provider, vault.provider)
                != ("openai",)*4
            or not _model(request.model)
            or (request.model, launch.model, configuration.model) != (request.model,)*3
            or configuration.tenant != launch.key.tenant
            or vault.tenant != launch.key.tenant or budget.tenant != launch.key.tenant
            or not all(_hex(h) for h in (
                launch.launch_sha256, launch.owner_decision_sha256, launch.request_sha256,
                launch.payload_sha256, launch.request_shape_sha256, launch.configuration_sha256,
                approval.owner_decision_sha256, approval.source_version_sha256,
                configuration.tokenizer_sha256, configuration.pricing_sha256,
                budget.server_receipt_sha256))
            or launch.owner_decision_sha256 != approval.owner_decision_sha256
            or not _integer(launch.epoch, 1, _INT_MAX)
            or not _integer(launch.credential_generation, 1, 10**15-1)
            or not _integer(vault.generation, 1, 10**15-1)
            or launch.credential_generation != vault.generation
            or vault.active is not True
            or not _ref(vault.credential_ref) or vault.credential_ref != launch.credential_ref
            or not _id(approval.reservation_id) or approval.reservation_id != budget.reservation_id
            or not _id(launch.scope_grant_id)
            or not _id(request.idempotency_key)
            or request.route != "gpt-primary"):
            return None
        # Exactly current managed manifest stage descriptor. A01 has one
        # additional exact plan pin; that pin is structurally checked here,
        # and its ownership must be proven by the independent reader.
        fields = {"provider", "model", "config_sha", "credential_ref",
                  "credential_generation", "source_version_sha", "purpose", "cap_micro"}
        if request.role == "A01":
            if set(stage_witness) != fields | {"execution_plan_sha"} or not _hex(stage_witness["execution_plan_sha"]):
                return None
        elif set(stage_witness) != fields:
            return None
        configuration_sha = configuration.commitment()
        if (stage_witness["provider"] != "openai" or stage_witness["model"] != request.model
            or stage_witness["purpose"] != "strategy-draft:" + request.role
            or stage_witness["source_version_sha"] != approval.source_version_sha256
            or stage_witness["config_sha"] != configuration_sha
            or configuration_sha != launch.configuration_sha256
            or stage_witness["credential_ref"] != vault.credential_ref
            or not _integer(stage_witness["credential_generation"], 1, 10**15-1)
            or stage_witness["credential_generation"] != vault.generation
            or not _integer(stage_witness["cap_micro"], 1, 99_999_999)
            or not _integer(request.max_cost_microusd, 1, stage_witness["cap_micro"])):
            return None
        if (not all(_integer(t, now + 1, _EPOCH_MAX) for t in (
                request.deadline, launch.expires_at, permit.deadline,
                configuration.expires_at, approval.expires_at))
            or permit.deadline > min(request.deadline, launch.expires_at,
                                     configuration.expires_at, approval.expires_at)):
            return None
        if (type(request.evidence) is not tuple or not request.evidence
            or type(request.schema_json) is not bytes or not 0 < len(request.schema_json) <= 65536
            or type(request.steps) is not tuple or not 0 < len(request.steps) <= 256
            or not all(type(s) is str and 0 < len(s) <= 4096 for s in request.steps)
            or type(approval.ordered_evidence_sha256) is not tuple
            or not all(_hex(h) for h in approval.ordered_evidence_sha256)
            or len(set(approval.ordered_evidence_sha256)) != len(approval.ordered_evidence_sha256)
            or not all(type(e) is ApprovedEvidence and e.tenant == launch.key.tenant
                and e.scope_grant_id == launch.scope_grant_id
                and e.approved_provider == "openai" and e.model_input_authorized is True
                and _id(e.artifact_id) for e in request.evidence)
            or len({e.artifact_id for e in request.evidence}) != len(request.evidence)
            or tuple(e.sha256 for e in request.evidence) != approval.ordered_evidence_sha256):
            return None
        if request.role == "A13":
            if (len(request.evidence) != 3 or not _hex(approval.a13_ga4_aggregate_sha256)
                or approval.a13_ga4_aggregate_sha256 not in approval.ordered_evidence_sha256):
                return None
        elif approval.a13_ga4_aggregate_sha256 is not None:
            return None
        # Recompute bytes consumed by the existing actual OpenAI transport;
        # _payload enforces source digests and refuses non-OpenAI evidence.
        body = _payload(request)
        digest = _sha(body)
        shape = exact_request_shape_sha256(request)
        if ((request.request_sha256, digest, shape) !=
            (launch.request_sha256, launch.payload_sha256, launch.request_shape_sha256)
            or (permit.request_sha256, permit.payload_sha256, permit.model,
                permit.credential_ref, permit.configuration_sha256) !=
                (request.request_sha256, digest, request.model,
                 vault.credential_ref, configuration_sha)
            or (count.payload_sha256, count.configuration_sha256, count.tokenizer_sha256) !=
                (digest, configuration_sha, configuration.tokenizer_sha256)):
            return None
        # Check combined context against the *approved maximum* rather than
        # just today's actual token count. Rates are explicit reviewed config;
        # never assume an OpenAI price from the DeepSeek profile.
        if (not _integer(configuration.context_tokens, 1, 2**31-1)
            or not _integer(configuration.max_output_tokens, 1, 100_000)
            or not _integer(request.max_input_tokens, 1, 100_000)
            or not _integer(request.max_output_tokens, 1, configuration.max_output_tokens)
            or not _integer(permit.approved_input_tokens, 1, request.max_input_tokens)
            or permit.approved_input_tokens != request.max_input_tokens
            or not _integer(count.input_tokens, 1, permit.approved_input_tokens)
            or not all(_integer(r, 1, 10**12) for r in (
                configuration.input_rate_microusd_per_million,
                configuration.output_rate_microusd_per_million,
                permit.input_rate_microusd_per_million,
                permit.output_rate_microusd_per_million))
            or (permit.input_rate_microusd_per_million, permit.output_rate_microusd_per_million) !=
               (configuration.input_rate_microusd_per_million, configuration.output_rate_microusd_per_million)
            or not _integer(permit.owner_cap_microusd, 1, request.max_cost_microusd)):
            return None
        context = permit.approved_input_tokens + request.max_output_tokens
        if context > configuration.context_tokens:
            return None
        ceiling = (permit.approved_input_tokens*permit.input_rate_microusd_per_million +
                   request.max_output_tokens*permit.output_rate_microusd_per_million + 999999)//1000000
        if ceiling > permit.owner_cap_microusd:
            return None
        # Canonical monetary subunits (1 USD cent = 10000 micro-USD). Budget
        # metadata are not authority; check exact current held amount plus
        # overall owner allocation, measured server charge and tenant ceiling.
        if (budget.period != datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m")
            or not all(_integer(n, 0, 10**12) for n in (
                budget.owner_cap_minor, budget.server_charge_minor,
                budget.allocations_total_minor, budget.tenant_allocation_minor,
                budget.tenant_budget_cap_minor, budget.tenant_held_minor,
                budget.tenant_settled_minor, budget.reservation_minor,
                vault.monthly_cap_minor))
            or not budget.owner_cap_minor or not budget.tenant_allocation_minor
            or not budget.reservation_minor
            or budget.allocations_total_minor < budget.tenant_allocation_minor
            or budget.allocations_total_minor + budget.server_charge_minor > budget.owner_cap_minor
            or budget.tenant_budget_cap_minor > min(vault.monthly_cap_minor, budget.tenant_allocation_minor)
            or budget.tenant_held_minor + budget.tenant_settled_minor > budget.tenant_budget_cap_minor
            or budget.reservation_minor > budget.tenant_held_minor
            or budget.reservation_state != "HELD"
            or budget.reservation_minor * 10000 != request.max_cost_microusd):
            return None
        return OpenAIManagedReview(digest, shape, ceiling, context)
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError, OSError):
        return None
