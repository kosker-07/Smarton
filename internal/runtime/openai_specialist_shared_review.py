"""Default-OFF OpenAI specialist common review route (A03/A06-A12).

This adds no canonical database grant or production transport. It reconstructs
the exact request from authenticated, independently read authority and existing
reviewed skill/evidence contracts, calls the independently scoped gateway only
through a literal pinned loopback TLS wire, and returns a private draft review.
No real credential resolver, provider hostname, worker-supplied role or endpoint
and no retry/fallback. Product gateway provisioning remains deliberately HOLD.
"""
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field, replace
from importlib import import_module
import re
import time
from types import MappingProxyType

from internal.runtime.provider_openai_loopback_review_wire import (
    OpenAILoopbackReviewWire, redacted_correlation,
)
from internal.runtime.provider_openai_managed_downstream_response_review import _response_parts
from internal.runtime.provider_transport_broker_proposal import BrokerLaunch, exact_request_shape_sha256
from internal.skills.loader import _hex, _id
from internal.skills.model_output import OutputPolicy, Usage
from internal.skills.openai_transport import DispatchPermit, ResponseEvidence, _payload
from internal.skills.role_execution import (
    Authority, RoleExecutionCoordinator, REVIEWED_MANIFEST, _json, _sha, _key_ok,
)

POLICY_VERSION = "specialist-draft-v1"
MODEL = "gpt-approved-test"
_MODULES = MappingProxyType({
    "A03": "social_copy_draft", "A06": "social_copy_draft",
    "A07": "seo_aso_draft", "A08": "seo_aso_draft",
    "A09": "role_artifact_geo_affiliate", "A10": "role_artifact_geo_affiliate",
    "A11": "paid_partnership_draft", "A12": "paid_partnership_draft",
})
ROLE_IDS = frozenset(_MODULES)

def _integer(n, low, high):
    return type(n) is int and low <= n <= high

def _need(ok):
    if not ok:
        raise ValueError("specialist review unavailable")

def _synthetic_key_allowed(gateway,key):
    if type(key) is not str:return False
    if re.fullmatch(r"(?:sk-)?smarton_fixture_[A-Za-z0-9_-]{16,96}",key):return True
    # Exact existing protected synthetic GM fixture identity only. No generic
    # key prefix, provider endpoint or production credential permission.
    if key!="sk-synthetic-never-sent-a01":return False
    from internal.runtime.openai_specialist_canonical_gateway import SpecialistCanonicalReviewGateway
    return (type(gateway) is SpecialistCanonicalReviewGateway
            and getattr(gateway,"_review_profile",None)=="guarded-mixed-review"
            and getattr(gateway,"_database",None)=="smarton_w07_service")

def _module(role):
    # Fixed deployment code modules only; no dynamic path/model-provided name.
    m = import_module("internal.skills." + _MODULES[role])
    _need(type(m.ROLE_IDS) is frozenset and m.ROLE_IDS == frozenset(
        r for r, mod in _MODULES.items() if mod == _MODULES[role]))
    _need(callable(m.specialist_schema) and callable(m.normalize_specialist))
    return m

@dataclass(frozen=True, slots=True, repr=False)
class SpecialistPlan:
    authority: Authority
    policy: OutputPolicy
    request: object
    payload_sha256: str
    shape_sha256: str
    dispatch_authorized: bool = field(default=False, init=False)

def prepare_specialist_review(*, authority, manifest, content, evidence, audit,
                              clock=time.time, approved_model=MODEL):
    """Canonical skill/evidence read path; never claims, resolves secrets or sends.

    All inputs are trusted broker-local repository reads, not a browser or
    worker-facing DTO. Missing role-specific code fails closed; no v1 fallback.
    """
    _need(type(authority) is Authority and authority.role in ROLE_IDS
          and authority.provider == "openai" and authority.route == "gpt-primary"
          and authority.policy_version == POLICY_VERSION
          and authority.phase == "AUTHORIZED_PILOT"
          and type(approved_model) is str
          and re.fullmatch(r"gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}",approved_model)
          and not approved_model.startswith("gpt-fixture")
          and authority.model == approved_model)
    key = authority.key
    _need(_key_ok(key) and callable(evidence) and callable(audit))
    # Reuse the exact existing checks, verified manifest/evidence loader and
    # canonical OutputPolicy. Dummy callbacks cannot claim or send.
    coord = RoleExecutionCoordinator(
        manifest, content, expected_manifest_sha256=REVIEWED_MANIFEST,
        model_routes={"gpt-primary": frozenset({approved_model})},
        current=lambda _: authority, evidence=evidence, audit=audit,
        claim=lambda _: None, finish=lambda *_: None, transport=lambda _: None,
        clock=clock, provider="openai",
    )
    coord._check(key, authority)
    policy, request = coord._prepare(key, authority)
    m = _module(authority.role)
    schema = m.specialist_schema(policy)
    _need(type(schema) is dict and schema.get("type") == "object"
          and schema.get("additionalProperties") is False)
    schema_json = _json(schema)
    digest = _sha(_json({"authority": asdict(authority),
                         "input_hashes": [e.sha256 for e in request.evidence],
                         "schema_sha256": _sha(schema_json)}))
    req = replace(request, schema_json=schema_json, request_sha256=digest)
    body = _payload(req)
    return SpecialistPlan(authority, policy, req, _sha(body), exact_request_shape_sha256(req))

class SpecialistReviewGateway(ABC):
    """Broker-local interface; no production implementation or grants here.

    Admission and PRESEND must atomically bind the exact independently
    authenticated launch to the current job/worker/epoch/lease/attempt, source,
    owner consent, vault generation, pricing and held reservation. The worker
    cannot supply any of these callbacks. An uncertain transaction is terminal,
    not a permit to retry. The test-only credential must not be a real key.
    """
    @abstractmethod
    def authenticated_launch(self): ...
    @abstractmethod
    def current(self, key): ...
    @abstractmethod
    def evidence(self, key, artifact_id): ...
    @abstractmethod
    def audit(self, event): ...
    @abstractmethod
    def consume_exact(self, launch, plan): ...
    @abstractmethod
    def count_exact(self, launch, permit, body): ...
    @abstractmethod
    def resolve_synthetic_credential(self, launch, permit): ...
    @abstractmethod
    def consume_presend_after_tls(self, launch, plan, permit): ...
    @abstractmethod
    def verify_usage(self, launch, evidence): ...
    @abstractmethod
    def record_terminal(self, launch, outcome, response_sha256, normalized_sha256):
        """Commit terminal read-review digest; output-bearing outcomes must
        atomically recheck exact current authority and deny stale output.
        Unknown/failed obligations must never reopen consumed authority."""
        ...

@dataclass(frozen=True, slots=True, repr=False)
class SpecialistReviewResult:
    state: str
    response_sha256: str | None = None
    normalized_sha256: str | None = None
    normalized: bytes | None = None
    usage: Usage | None = None
    raw_response: bytes | None = None
    response_evidence: ResponseEvidence | None = None
    execution_authorized: bool = field(default=False, init=False)
    production: bool = field(default=False, init=False)

def _launch_exact(launch, plan, now):
    a, req = plan.authority, plan.request
    return (
        type(launch) is BrokerLaunch and launch.key == a.key
        and all(_hex(x) for x in (launch.launch_sha256, launch.owner_decision_sha256,
                 launch.configuration_sha256))
        and _integer(launch.epoch, 1, 2**63-1)
        and _integer(launch.credential_generation, 1, 10**15-1)
        and _id(launch.scope_grant_id) and launch.scope_grant_id == a.scope_grant_id
        and type(launch.credential_ref) is str
        and re.fullmatch(r"ref-[A-Za-z0-9_-]{1,90}", launch.credential_ref) is not None
        and (launch.provider, launch.model) == ("openai", MODEL)
        and (launch.request_sha256, launch.payload_sha256, launch.request_shape_sha256)
              == (req.request_sha256, plan.payload_sha256, plan.shape_sha256)
        and _integer(launch.expires_at, int(now)+1, req.deadline)
        and all(e.scope_grant_id == launch.scope_grant_id and e.tenant == launch.key.tenant
                for e in req.evidence)
    )

def _permit_exact(permit, launch, plan, now):
    req = plan.request
    return (
        type(permit) is DispatchPermit
        and (permit.request_sha256, permit.payload_sha256, permit.model,
             permit.credential_ref, permit.configuration_sha256)
             == (req.request_sha256, plan.payload_sha256, launch.model,
                 launch.credential_ref, launch.configuration_sha256)
        and _integer(permit.deadline, int(now)+1, min(req.deadline, launch.expires_at))
        and _integer(permit.approved_input_tokens, 1, req.max_input_tokens)
        and _integer(permit.owner_cap_microusd, 1, min(100_000_000, req.max_cost_microusd))
        and all(_integer(v, 1, 10**12) for v in (
            permit.input_rate_microusd_per_million, permit.output_rate_microusd_per_million))
    )

def _cost(inp, out, permit):
    return (inp * permit.input_rate_microusd_per_million
            + out * permit.output_rate_microusd_per_million + 999999) // 1000000

@dataclass(frozen=True, slots=True, repr=False)
class OpenAISpecialistSharedReview:
    """Only synthetic loopback invocation is possible; default is disabled."""
    gateway: SpecialistReviewGateway | None = None
    wire: OpenAILoopbackReviewWire | None = None
    enabled: bool = False
    clock: object = time.time

    def execute(self, *, manifest, content):
        # No request or role provided by worker; the trusted channel supplies
        # a launch and the current repository supplies exact authority/inputs.
        if (self.enabled is not True or not isinstance(self.gateway, SpecialistReviewGateway)
                or type(self.wire) is not OpenAILoopbackReviewWire or not callable(self.clock)):
            return SpecialistReviewResult("NOT_SENT")
        g = self.gateway
        try:
            launch = g.authenticated_launch()
            _need(type(launch) is BrokerLaunch and _key_ok(launch.key))
            a = g.current(launch.key)
            _need(type(a) is Authority and a.key == launch.key)
            plan = prepare_specialist_review(authority=a, manifest=manifest,
                content=content, evidence=g.evidence, audit=g.audit, clock=self.clock)
            req = plan.request
            _need(_launch_exact(launch, plan, self.clock())
                  and self.wire.correlation == redacted_correlation(req.request_sha256)
                  and g.current(launch.key) == a)
        except Exception:
            return SpecialistReviewResult("NOT_SENT")
        try:
            permit = g.consume_exact(launch, plan)
        except Exception:
            # Unconfirmed durable admission never permits a new attempt.
            return SpecialistReviewResult("UNKNOWN_EXTERNAL")
        if permit is None:
            return SpecialistReviewResult("NOT_SENT")
        result = self._consumed(launch, plan, permit)
        try:
            if g.record_terminal(launch, result.state, result.response_sha256,
                                 result.normalized_sha256) is not True:
                return SpecialistReviewResult("UNKNOWN_EXTERNAL")
        except Exception:
            return SpecialistReviewResult("UNKNOWN_EXTERNAL")
        return result

    def _consumed(self, launch, plan, permit):
        g=self.gateway
        req=plan.request
        sent=False
        uncertain=False
        try:
            body=_payload(req)
            _need(_sha(body)==plan.payload_sha256
                  and _permit_exact(permit,launch,plan,self.clock()))
            count=g.count_exact(launch,permit,body)
            _need(_integer(count,1,permit.approved_input_tokens))
            ceiling=_cost(permit.approved_input_tokens,req.max_output_tokens,permit)
            _need(0<ceiling<=min(permit.owner_cap_microusd,req.max_cost_microusd)
                  and g.current(launch.key)==plan.authority)
            # Explicit synthetic credential namespace. No real provider key is
            # accepted even for loopback; never log or return the credential.
            key=g.resolve_synthetic_credential(launch,permit)
            _need(_synthetic_key_allowed(g,key))
            def presend():
                nonlocal sent,uncertain
                _need(not sent and _permit_exact(permit,launch,plan,self.clock())
                      and g.current(launch.key)==plan.authority)
                try:
                    current=g.consume_presend_after_tls(launch,plan,permit)
                except Exception:
                    uncertain=True
                    raise
                _need(type(current) is DispatchPermit and current==permit and self.clock()<permit.deadline)
                sent=True
            timeout=min(30,permit.deadline-self.clock(),launch.expires_at-self.clock())
            _need(timeout>0)
            raw=self.wire(body,key,timeout,presend)
            _need(sent and type(raw) is bytes and key.encode("ascii") not in raw)
            rid,reply,u=_response_parts(raw,req.model)
            _need(key.encode("ascii") not in reply)
            del key
            inp,out=u.get("input_tokens"),u.get("output_tokens")
            _need(_integer(inp,1,permit.approved_input_tokens)
                  and _integer(out,1,req.max_output_tokens))
            evidence=ResponseEvidence(req.request_sha256,plan.payload_sha256,
                _sha(rid.encode()),_sha(raw),_sha(reply),req.model,inp,out,
                permit.configuration_sha256)
            usage=g.verify_usage(launch,evidence)
            _need(type(usage) is Usage and (usage.input_tokens,usage.output_tokens)==(inp,out)
                  and _integer(usage.cost_microusd,0,min(ceiling,_cost(inp,out,permit)))
                  and g.current(launch.key)==plan.authority and self.clock()<permit.deadline)
            canonical=_module(req.role).normalize_specialist(reply,plan.policy,
                route=req.route,usage=usage)
            _need(type(canonical) is dict and canonical.get("status") in ("DRAFT","BLOCKED")
                  and canonical.get("execution_authorized") is False)
            normalized=_json(canonical)
            _need(0<len(normalized)<=65536)
            # A second exact current check: no result on changed authorization.
            _need(g.current(launch.key)==plan.authority and self.clock()<permit.deadline)
            return SpecialistReviewResult("REVIEW_PENDING" if canonical["status"]=="DRAFT" else "BLOCKED",
                evidence.response_sha256,_sha(normalized),normalized,usage,raw,evidence)
        except Exception:
            return SpecialistReviewResult("UNKNOWN_EXTERNAL" if sent or uncertain else "NOT_SENT")
