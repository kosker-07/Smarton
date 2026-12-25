"""CR-18 optional OpenCode engine contract prototype, mock-only.

No OpenCode SDK import, subprocess, network, environment, credential access or
subscription use. The only executable backend is an exact in-memory test
boundary; no production adapter exists. SMARTon retains authority, role
contracts, durable attempts, independent review and budget ownership.
"""
from dataclasses import dataclass, field, asdict
from hashlib import sha256
import re,time
from internal.skills.role_execution import Authority, TransportRequest, _json,_sha,_key_ok
from internal.skills.model_output import OutputPolicy, Usage, reply_schema, normalize_reply
from internal.skills.gm_strategy_output import gm_reply_schema, normalize_gm_reply
from internal.skills.role_artifact_output import role_artifact_schema, normalize_role_artifact
from internal.runtime.openai_specialist_shared_review import ROLE_IDS, _module
from internal.runtime.provider_transport_broker_proposal import exact_request_shape_sha256
from internal.skills.loader import _hex,_id
DIRECT="direct_gpt"
OPTIONAL=frozenset({"opencode_gpt","opencode_claude"})
MOCK_VERSION="smarton-opencode-sdk-contract-fixture-v1"
ROLES=ROLE_IDS|{"GM","A01","A02","A13","A14"}
def _int(v,lo,hi):return type(v) is int and lo<=v<=hi
def _need(v):
    if not v:raise ValueError("optional engine unavailable")
def engine_choice(value=None):
    if value is None or value==DIRECT:return DIRECT
    if type(value) is str and value in OPTIONAL:return value
    raise ValueError("unknown engine")
@dataclass(frozen=True,slots=True,repr=False)
class EngineApproval:
    tenant:str;subject:str;job_id:str;worker:str;generation:int
    engine:str;provider:str;model:str;version:str;request_sha:str;shape_sha:str
    reservation_id:str;credential_generation:int;auth_mode:str;scope_grant_id:str
    provider_input_approved:bool;source_scope_sha:str
    expires_at:int;input_limit:int;output_limit:int;context_limit:int
    input_rate:int;output_rate:int;budget_microusd:int
    enabled:bool=False
@dataclass(frozen=True,slots=True,repr=False)
class MockReply:
    engine:str;provider:str;model:str;request_sha:str
    raw:bytes;usage:Usage
    tools:tuple=()
    status:str="COMPLETE"
class MockSDKBoundary:
    """Exact inert fixture callback only, never a real SDK or tool invocation."""
    def __init__(self,reply):self._reply=reply;self.calls=0
    def invoke(self,request,approval):
        self.calls+=1
        return self._reply
@dataclass(frozen=True,slots=True,repr=False)
class EngineResult:
    state:str
    normalized:bytes|None=None
    output_sha:str|None=None
    usage:Usage|None=None
    execution_authorized:bool=field(default=False,init=False)

def _policy(a,p):
    _need(type(p) is OutputPolicy and p.contract.role==a.role
         and p.contract.digest==a.skill_sha256 and p.contract.envelope.digest==a.envelope_sha256
         and p.job==a.role_job)
    if a.role in ROLE_IDS:
        _need(a.policy_version=="specialist-draft-v1")
        m=_module(a.role);return m.specialist_schema(p),m.normalize_specialist
    if a.role=="GM":
        _need(a.policy_version=="gm-strategy-v2");return gm_reply_schema(p),normalize_gm_reply
    if a.role in ("A01","A02","A14"):
        _need(a.policy_version=="role-artifact-v2");return role_artifact_schema(p),normalize_role_artifact
    _need(a.role=="A13" and a.policy_version=="policy-1")
    return reply_schema(p),normalize_reply

def _exact(a,p,r,approval,selected,now):
    _need(type(a) is Authority and _key_ok(a.key) and a.role in ROLES and type(r) is TransportRequest
          and type(approval) is EngineApproval and approval.enabled is True and selected in OPTIONAL
          and a.provider=="openai" and a.route=="gpt-primary" and a.provider_authorized is True
          and a.reservation_active is True and a.inputs_reviewed is True and a.kill_switch_clear is True
          and a.attempt_limit==1 and a.reservation_kind=="operating" and a.reservation_currency=="USD"
          and a.scope_action==a.reservation_purpose=="model_inference")
    schema,normalizer=_policy(a,p)
    _need((r.role,r.steps,r.contract_sha256,r.envelope_sha256,r.provider,r.model,r.route,r.idempotency_key)
      ==(a.role,p.contract.steps,a.skill_sha256,a.envelope_sha256,a.provider,a.model,a.route,a.idempotency_key)
      and r.schema_json==_json(schema)
      and tuple(e.artifact_id for e in r.evidence)==tuple(x.id for x in a.role_job.inputs)
      and tuple(e.sha256 for e in r.evidence)==tuple(x.digest for x in a.role_job.inputs)
      and all(type(e.content) is bytes and 0<len(e.content)<=16384 and _sha(e.content)==e.sha256 and
          e.tenant==a.key.tenant and e.scope_grant_id==a.scope_grant_id and e.model_input_authorized is True
          and e.approved_provider=="openai" for e in r.evidence))
    _need(sum(len(e.content) for e in r.evidence)<=65536)
    expected=_sha(_json({"authority":asdict(a),"input_hashes":[e.sha256 for e in r.evidence],"schema_sha256":_sha(r.schema_json)}))
    _need(r.request_sha256==expected and r.deadline==min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at)
          and (r.max_input_tokens,r.max_output_tokens,r.max_cost_microusd)==(a.max_input_tokens,a.max_output_tokens,a.reserved_microusd))
    k=a.key;v=approval
    _need((v.tenant,v.subject,v.job_id,v.worker,v.generation)==(k.tenant,k.subject,k.job_id,k.worker_actor,k.lease_generation)
          and (v.engine,v.provider)==(selected,"openai" if selected=="opencode_gpt" else "anthropic")
          and type(v.model) is str and re.fullmatch(r"(gpt|claude)-fixture-[A-Za-z0-9_-]{1,32}",v.model)
          and v.model.startswith("gpt-" if selected=="opencode_gpt" else "claude-")
          and v.version==MOCK_VERSION and (v.request_sha,v.shape_sha)==(r.request_sha256,exact_request_shape_sha256(r))
          and v.reservation_id==a.reservation_id and v.scope_grant_id==a.scope_grant_id
          and v.provider_input_approved is True and v.source_scope_sha==_sha(_json([v.provider,k.tenant,k.subject,k.job_id,a.scope_grant_id,[e.sha256 for e in r.evidence]]))
          and v.auth_mode=="synthetic_mock_only" and _int(v.credential_generation,1,10**15)
          and _int(v.expires_at,int(now)+1,r.deadline) and now<r.deadline
          and _int(v.input_limit,1,r.max_input_tokens) and _int(v.output_limit,1,r.max_output_tokens)
          and _int(v.context_limit,1,1_048_576) and v.input_limit+v.output_limit<=v.context_limit
          and _int(v.budget_microusd,1,min(r.max_cost_microusd,100_000_000))
          and _int(v.input_rate,1,10**12) and _int(v.output_rate,1,10**12)
          and (v.input_limit*v.input_rate+v.output_limit*v.output_rate+999999)//1000000<=v.budget_microusd)
    return normalizer

class OpenCodeEnginePrototype:
    """Mock-only. Gateway owns durable one-shot consume/current/terminal.
    No live gateway is included. A real SDK needs separate package lock,
    isolated host and provider-specific consent; this class cannot activate it.
    """
    def __init__(self,gateway=None,backend=None,*,enabled=False,clock=time.time):
        self._gateway=gateway;self._backend=backend;self._enabled=enabled is True;self._clock=clock
    def execute(self,*,selected=None,authority=None,policy=None,request=None):
        try:choice=engine_choice(selected)
        except ValueError:return EngineResult("DENIED")
        if choice==DIRECT:return EngineResult("DIRECT_UNCHANGED")
        if not self._enabled or type(self._backend) is not MockSDKBoundary:return EngineResult("NOT_SENT")
        g=self._gateway
        try:
            ap=g.current(authority.key)
            normalizer=_exact(authority,policy,request,ap,choice,self._clock())
            # Mock exact byte bound. Real approved tokenizer absent => no real activation.
            body=_json({"steps":request.steps,"schema":request.schema_json.decode("ascii"),
              "evidence":[{"id":e.artifact_id,"untrusted_source_text":e.content.decode("utf-8")} for e in request.evidence]})
            _need(len(body)<=ap.input_limit and g.current(authority.key)==ap)
        except Exception:return EngineResult("DENIED")
        try:won=g.consume(ap)
        except Exception:return EngineResult("UNKNOWN_EXTERNAL")
        if won is not True:return EngineResult("NOT_SENT")
        result=EngineResult("UNKNOWN_EXTERNAL")
        try:
            if g.current(authority.key)!=ap or self._clock()>=ap.expires_at:
                result=EngineResult("NOT_SENT")
            else:
                reply=self._backend.invoke(body,ap)
                _need(type(reply) is MockReply and reply.status=="COMPLETE" and reply.tools==()
                     and (reply.engine,reply.provider,reply.model,reply.request_sha)==(choice,ap.provider,ap.model,ap.request_sha)
                     and type(reply.raw) is bytes and 0<len(reply.raw)<=65536 and type(reply.usage) is Usage)
                u=reply.usage
                _need(_int(u.input_tokens,1,ap.input_limit) and _int(u.output_tokens,1,ap.output_limit)
                     and u.input_tokens+u.output_tokens<=ap.context_limit
                     and u.cost_microusd==(u.input_tokens*ap.input_rate+u.output_tokens*ap.output_rate+999999)//1000000
                     and u.cost_microusd<=ap.budget_microusd and g.current(authority.key)==ap and self._clock()<ap.expires_at)
                d=normalizer(reply.raw,policy,route="gpt-primary",usage=u)
                _need(d["status"] in ("DRAFT","BLOCKED") and d.get("execution_authorized",False) is False)
                normalized=_json(d);_need(len(normalized)<=65536)
                result=EngineResult("REVIEW_PENDING" if d["status"]=="DRAFT" else "BLOCKED",normalized,_sha(normalized),u)
        except Exception:pass
        try:
            if g.terminal(ap,result.state,result.output_sha) is not True:return EngineResult("UNKNOWN_EXTERNAL")
        except Exception:return EngineResult("UNKNOWN_EXTERNAL")
        return result
