"""Server-only role execution gate; no network, credentials or tool dispatch.

Trusted repository contracts must atomically check the lease, provider grant,
operating reservation and one attempt per idempotency key. This module is
preparation only: static role clearance does not activate provider calls.
"""
from dataclasses import dataclass, asdict
from enum import Enum
from hashlib import sha256
import json
import re
import time
from types import MappingProxyType

from .loader import ReviewedSkillLoader, ContractDenied, _id, _hex
from .role_envelope import RoleJob, _tenant
from .model_output import OutputPolicy, Usage, normalize_reply, reply_schema
from .gm_strategy_output import POLICY_VERSION as GM_STRATEGY_POLICY, gm_reply_schema, normalize_gm_reply
from .role_artifact_output import POLICY_VERSION as ROLE_ARTIFACT_POLICY, role_artifact_schema, normalize_role_artifact

REVIEWED_MANIFEST="a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590"
_ROUTES=frozenset({"gpt-primary","gpt-fallback","gpt-repair"})
_MAX_BYTES=65536
_MODEL=re.compile(r"gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}",re.ASCII)
_MAX_EPOCH=253402300799

def _json(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def _sha(raw):return sha256(raw).hexdigest()
def _integer(value,lower,upper):return type(value) is int and lower<=value<=upper

class State(Enum):
    DENIED="DENIED"
    NOT_SENT="NOT_SENT"
    UNKNOWN_EXTERNAL="UNKNOWN_EXTERNAL"
    INVALID_OUTPUT="INVALID_OUTPUT"
    AUTHORIZATION_CHANGED="AUTHORIZATION_CHANGED"
    BUDGET_EXCEEDED="BUDGET_EXCEEDED"
    AUDIT_BLOCKED="AUDIT_BLOCKED"
    REVIEW_PENDING="REVIEW_PENDING"
    BLOCKED="BLOCKED"

@dataclass(frozen=True,slots=True,repr=False)
class ExecutionKey:
    tenant:str
    subject:str
    job_id:str
    worker_actor:str
    lease_generation:int

@dataclass(frozen=True,slots=True,repr=False)
class Authority:
    """Trusted, atomic current server-side policy row, never a request DTO."""
    key:ExecutionKey
    role:str
    skill:str
    version:str
    skill_sha256:str
    envelope_sha256:str
    manifest_sha256:str
    role_job:RoleJob
    policy_version:str
    scope_grant_id:str
    scope_generation:int
    reservation_id:str
    reservation_generation:int
    reservation_kind:str
    reservation_currency:str
    reserved_microusd:int
    model:str
    route:str
    provider:str
    idempotency_key:str
    deadline:int
    lease_until:int
    grant_expires_at:int
    reservation_expires_at:int
    max_input_tokens:int
    max_output_tokens:int
    phase:str
    provider_authorized:bool
    reservation_active:bool
    kill_switch_clear:bool
    inputs_reviewed:bool
    attempt_limit:int
    scope_action:str
    reservation_purpose:str

@dataclass(frozen=True,slots=True,repr=False)
class ApprovedEvidence:
    """Exact immutable source bytes authorized for model processing by repository."""
    tenant:str
    artifact_id:str
    sha256:str
    content:bytes
    model_input_authorized:bool
    approved_provider:str
    scope_grant_id:str

@dataclass(frozen=True,slots=True,repr=False)
class AttemptBinding:
    authority:Authority
    request_sha256:str

@dataclass(frozen=True,slots=True,repr=False)
class AttemptClaim:
    """Only after durable atomic claim/reservation binding; no auto retry."""
    key:ExecutionKey
    request_sha256:str
    reservation_id:str
    attempt_id:str

@dataclass(frozen=True,slots=True,repr=False)
class TransportRequest:
    route:str
    model:str
    request_sha256:str
    idempotency_key:str
    contract_sha256:str
    envelope_sha256:str
    role:str
    steps:tuple
    evidence:tuple
    schema_json:bytes
    max_input_tokens:int
    max_output_tokens:int
    max_cost_microusd:int
    deadline:int
    provider:str="openai"

@dataclass(frozen=True,slots=True,repr=False)
class TransportReply:
    outcome:str  # COMPLETE / NOT_SENT / UNKNOWN, trusted adapter attestation
    raw_reply:bytes|None=None
    usage:Usage|None=None

@dataclass(frozen=True,slots=True,repr=False)
class Completion:
    state:State
    request_sha256:str
    output_sha256:str|None
    output_bytes:bytes|None
    raw_reply_sha256:str|None
    usage:Usage|None

@dataclass(frozen=True,slots=True)
class ExecutionResult:
    state:State
    output_sha256:str|None=None
    usage:Usage|None=None

@dataclass(frozen=True,slots=True)
class AuditEvent:
    stage:str
    state:str
    request_sha256:str|None
    output_sha256:str|None=None
    manifest_sha256:str|None=None
    skill_sha256:str|None=None
    reviewer:str|None=None
    checked_pins:tuple=()

def _key_ok(key):
    return (type(key) is ExecutionKey and _tenant(key.tenant) and _tenant(key.subject)
            and _id(key.job_id) and _id(key.worker_actor) and _integer(key.lease_generation,1,2**63-1))

def _valid_usage(usage):
    return (type(usage) is Usage and all(_integer(x,0,10**12)
            for x in (usage.input_tokens,usage.output_tokens,usage.cost_microusd)))

def _input_limit(a):
    """Full context only for the exact DeepSeek routes; 100000 otherwise."""
    full=((a.provider,a.model,a.route)==("deepseek","deepseek-flash","gpt-primary")
          and (a.role,a.policy_version) in (("GM",GM_STRATEGY_POLICY),*((r,ROLE_ARTIFACT_POLICY) for r in ("A01","A02","A14"))))
    return 1_048_576 if full and type(a.max_output_tokens) is int and a.max_output_tokens<=4096 else 100000

class RoleExecutionCoordinator:
    """Explicit server-only dependency-injected preparation.

    current(key) -> Authority from authenticated lease/grant/reservation state.
    evidence(key,artifact_id) -> ApprovedEvidence from private repository.
    claim(AttemptBinding) -> AttemptClaim only if durable single-use claim and
    original exact current policy/lease/reservation still hold atomically.
    finish(claim,AttemptBinding,Completion) -> actual persisted State only.
    For output-bearing completion it must verify exact durable PRECOMMIT
    audit, lease and all original authority atomically at the point of
    storing output. If fenced, it must record AUTHORIZATION_CHANGED without
    output but with measured usage. No output may become readable unless
    that atomic gate passed. FINAL is telemetry only. No PASS or retry.
    transport(request) is trusted, separately vetted and must enforce bounds.
    audit(AuditEvent) returns True only on acknowledged durable audit.
    """
    def __init__(self,manifest,content,*,expected_manifest_sha256,model_routes,
                 current,evidence,claim,finish,transport,audit,clock=time.time,enable_gm_strategy_v2=False,enable_role_artifact_v2=False,provider="openai"):
        if (expected_manifest_sha256!=REVIEWED_MANIFEST or type(expected_manifest_sha256) is not str
            or not all(map(callable,(current,evidence,claim,finish,transport,audit,clock)))
            or type(model_routes) is not dict or not model_routes or type(enable_gm_strategy_v2) is not bool or type(enable_role_artifact_v2) is not bool or (enable_gm_strategy_v2 and enable_role_artifact_v2)):
            raise ValueError("execution configuration")
        if provider not in ("openai","deepseek"):raise ValueError("execution configuration")
        self._provider=provider
        routes={}
        for route,models in model_routes.items():
            if (type(route) is not str or route not in _ROUTES or type(models) is not frozenset or not models
                or any(type(m) is not str or (not _MODEL.fullmatch(m) if provider=="openai" else m!="deepseek-flash") for m in models)
                or (provider=="deepseek" and route!="gpt-primary")):
                raise ValueError("execution configuration")
            routes[route]=models
        self._models=MappingProxyType(routes)
        self._gm_strategy_v2=enable_gm_strategy_v2;self._role_artifact_v2=enable_role_artifact_v2
        self._audit=audit;self._clock=clock
        self._current=current;self._evidence=evidence;self._claim=claim;self._finish=finish;self._transport=transport
        self._loader=ReviewedSkillLoader(manifest,expected_sha256=expected_manifest_sha256,
                  content=content,audit=lambda event:self._ack(AuditEvent("SKILL_LOAD",event["decision"],None,
                    manifest_sha256=event["manifest_sha256"],skill_sha256=event["digest"],
                    reviewer=event["reviewer"],checked_pins=tuple(
                        (p["digest"],p["role_envelope_sha256"],p["reviewer"]) for p in event["checked_pins"]))))
    def _ack(self,event):
        try:return self._audit(event) is True
        except Exception:return False
    def _now(self):
        now=self._clock()
        if type(now) not in (int,float) or not 0<now<=_MAX_EPOCH:raise ValueError("clock")
        return now
    def _check(self,key,a):
        now=self._now()
        if (type(a) is not Authority or a.key!=key or type(a.role_job) is not RoleJob
            or a.role_job.tenant!=key.tenant or a.role_job.actor_id!=key.worker_actor
            or not all(_id(x) for x in (a.role,a.skill,a.version,a.policy_version,a.scope_grant_id,a.reservation_id,a.idempotency_key))
            or not all(_hex(x) for x in (a.skill_sha256,a.envelope_sha256,a.manifest_sha256))
            or a.manifest_sha256!=REVIEWED_MANIFEST
            or not _integer(a.scope_generation,1,2**63-1) or not _integer(a.reservation_generation,1,2**63-1)
            or type(a.reservation_kind) is not str or a.reservation_kind!="operating"
            or type(a.reservation_currency) is not str or a.reservation_currency!="USD"
            or not _integer(a.reserved_microusd,1,10**12)
            or type(a.provider) is not str or a.provider!=self._provider
            or type(a.route) is not str or a.route not in self._models or type(a.model) is not str or a.model not in self._models[a.route]
            or not all(_integer(x,1,_MAX_EPOCH) and now<x for x in (a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at))
            or not _integer(a.max_input_tokens,1,_input_limit(a)) or not _integer(a.max_output_tokens,1,100000)
            or type(a.phase) is not str or a.phase not in ("AUTHORIZED_PILOT","PRODUCTION")
            or a.provider_authorized is not True or a.reservation_active is not True
            or a.kill_switch_clear is not True or a.inputs_reviewed is not True
            or type(a.attempt_limit) is not int or a.attempt_limit!=1
            or type(a.scope_action) is not str or a.scope_action!="model_inference"
            or type(a.reservation_purpose) is not str or a.reservation_purpose!="model_inference"):
            raise ContractDenied("execution_authority")
    def _output_contract(self,a):
        gm=a.policy_version==GM_STRATEGY_POLICY
        artifact=a.policy_version==ROLE_ARTIFACT_POLICY
        if gm != self._gm_strategy_v2 or artifact != self._role_artifact_v2 or (gm and a.role!="GM") or (artifact and a.role not in ("A01","A02","A14")):
            raise ContractDenied("role_output_authority")
        # The plain draft contract has one DeepSeek role: A13.
        if a.provider=="deepseek" and not gm and not artifact and a.role!="A13":raise ContractDenied("role_output_authority")
        return "gm" if gm else "artifact" if artifact else "v1"
    def _prepare(self,key,a):
        variant=self._output_contract(a)
        contract=self._loader.load(a.role,a.skill,a.version,a.skill_sha256)
        if contract.envelope.digest!=a.envelope_sha256:raise ContractDenied("execution_envelope")
        policy=OutputPolicy(contract,frozenset(x.id for x in a.role_job.inputs),
              frozenset(x.digest for x in a.role_job.inputs),frozenset(x.id for x in a.role_job.handoffs),
              frozenset({"gpt-primary",a.route}),a.role_job)
        inputs=[];total=0
        for ref in a.role_job.inputs:
            record=self._evidence(key,ref.id)
            if (type(record) is not ApprovedEvidence or record.tenant!=key.tenant
                or record.artifact_id!=ref.id or record.sha256!=ref.digest or type(record.content) is not bytes
                or not 0<len(record.content)<=16384 or record.model_input_authorized is not True
                or type(record.approved_provider) is not str or record.approved_provider!=a.provider
                or type(record.scope_grant_id) is not str or record.scope_grant_id!=a.scope_grant_id
                or _sha(record.content)!=ref.digest):raise ContractDenied("execution_evidence")
            # No executable interpolation; transport must frame evidence as
            # untrusted data only and expose no tools. Strict UTF-8 bounded text.
            record.content.decode("utf-8",errors="strict")
            total+=len(record.content)
            if total>_MAX_BYTES:raise ContractDenied("execution_evidence")
            inputs.append(record)
        schema_json=_json(gm_reply_schema(policy) if variant=="gm" else role_artifact_schema(policy) if variant=="artifact" else reply_schema(policy))
        request_hash=_sha(_json({"authority":asdict(a),"input_hashes":[x.sha256 for x in inputs],
                                "schema_sha256":_sha(schema_json)}))
        request=TransportRequest(a.route,a.model,request_hash,a.idempotency_key,contract.digest,
                 contract.envelope.digest,contract.role,contract.steps,tuple(inputs),schema_json,
                 a.max_input_tokens,a.max_output_tokens,a.reserved_microusd,
                 min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at),a.provider)
        return policy,request
    def _finalize(self,claim,authority,state,*,output=None,raw_sha=None,usage=None):
        output_hash=_sha(output) if output is not None else None
        if not self._ack(AuditEvent("PRECOMMIT",state.value,claim.request_sha256,output_hash)):
            if state is not State.UNKNOWN_EXTERNAL:state=State.AUDIT_BLOCKED
            output=None;output_hash=None
        if output is not None:
            try:
                current=self._current(claim.key);self._check(claim.key,current)
                if current!=authority:raise ContractDenied("execution_authority")
            except Exception:
                state=State.AUTHORIZATION_CHANGED;output=None;output_hash=None
        complete=Completion(state,claim.request_sha256,output_hash,output,raw_sha,usage)
        binding=AttemptBinding(authority,claim.request_sha256)
        try:committed=self._finish(claim,binding,complete)
        except Exception:committed=None
        if (committed is not state and not (output is not None and committed is State.AUTHORIZATION_CHANGED)):
            self._ack(AuditEvent("FINAL",State.UNKNOWN_EXTERNAL.value,claim.request_sha256))
            return ExecutionResult(State.UNKNOWN_EXTERNAL,usage=usage)
        if committed is State.AUTHORIZATION_CHANGED:
            output_hash=None
        # PRECOMMIT + atomic finish is the mandatory authoritative gate.
        # FINAL is best-effort telemetry, never a second publication gate.
        self._ack(AuditEvent("FINAL",committed.value,claim.request_sha256,output_hash))
        return ExecutionResult(committed,output_hash,usage)
    def execute(self,key):
        """At most one provider attempt per durable claim; never auto retries."""
        claim=None
        try:
            if not _key_ok(key):raise ContractDenied("execution_key")
            authority=self._current(key);self._check(key,authority)
            policy,request=self._prepare(key,authority)
            current=self._current(key);self._check(key,current)
            if current!=authority:raise ContractDenied("execution_authority")
            if not self._ack(AuditEvent("PRECLAIM","AUTHORIZED",request.request_sha256)):
                return ExecutionResult(State.DENIED)
            # Repository must recheck and record this exact attempt atomically.
            try:claim=self._claim(AttemptBinding(authority,request.request_sha256))
            except Exception:
                self._ack(AuditEvent("CLAIM",State.UNKNOWN_EXTERNAL.value,request.request_sha256))
                return ExecutionResult(State.UNKNOWN_EXTERNAL)
            if claim is None:return ExecutionResult(State.DENIED)
            if (type(claim) is not AttemptClaim or claim.key!=key or claim.request_sha256!=request.request_sha256
                or claim.reservation_id!=authority.reservation_id or not _id(claim.attempt_id)):
                return ExecutionResult(State.UNKNOWN_EXTERNAL)
        except Exception:
            self._ack(AuditEvent("DENIED",State.DENIED.value,None))
            return ExecutionResult(State.DENIED)
        try:
            current=self._current(key);self._check(key,current)
            if current!=authority:raise ContractDenied("execution_authority")
        except Exception:
            return self._finalize(claim,authority,State.NOT_SENT)
        if not self._ack(AuditEvent("PRESEND","AUTHORIZED",request.request_sha256)):
            return self._finalize(claim,authority,State.NOT_SENT)
        try:
            current=self._current(key);self._check(key,current)
            if current!=authority or self._now()>=request.deadline:
                raise ContractDenied("execution_authority")
        except Exception:
            return self._finalize(claim,authority,State.NOT_SENT)
        try:
            response=self._transport(request)
        except Exception:
            return self._finalize(claim,authority,State.UNKNOWN_EXTERNAL)
        if type(response) is not TransportReply or type(response.outcome) is not str:
            return self._finalize(claim,authority,State.UNKNOWN_EXTERNAL)
        if response.outcome=="NOT_SENT" and response.raw_reply is None and response.usage is None:
            return self._finalize(claim,authority,State.NOT_SENT)
        if (response.outcome!="COMPLETE" or not _valid_usage(response.usage)
            or response.usage.input_tokens==0 or response.usage.output_tokens==0):
            return self._finalize(claim,authority,State.UNKNOWN_EXTERNAL,
                                  usage=response.usage if _valid_usage(response.usage) else None)
        usage=response.usage
        raw=response.raw_reply
        raw_sha=_sha(raw) if type(raw) is bytes and 0<len(raw)<=_MAX_BYTES else None
        if (usage.cost_microusd>authority.reserved_microusd or usage.input_tokens>authority.max_input_tokens
            or usage.output_tokens>authority.max_output_tokens):
            return self._finalize(claim,authority,State.BUDGET_EXCEEDED,raw_sha=raw_sha,usage=usage)
        try:
            current=self._current(key);self._check(key,current)
            if current!=authority:raise ContractDenied("execution_authority")
        except Exception:
            return self._finalize(claim,authority,State.AUTHORIZATION_CHANGED,raw_sha=raw_sha,usage=usage)
        try:
            variant=self._output_contract(authority)
            normalized=(normalize_gm_reply if variant=="gm" else normalize_role_artifact if variant=="artifact" else normalize_reply)(raw,policy,route=authority.route,usage=usage)
            output=_json(normalized)
            state=State.REVIEW_PENDING if normalized["status"]=="DRAFT" else State.BLOCKED
        except Exception:
            return self._finalize(claim,authority,State.INVALID_OUTPUT,raw_sha=raw_sha,usage=usage)
        return self._finalize(claim,authority,state,output=output,raw_sha=raw_sha,usage=usage)

