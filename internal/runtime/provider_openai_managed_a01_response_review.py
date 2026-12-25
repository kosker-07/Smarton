"""Pure managed A01 response normalization/receipt evidence; no wire, key or DB.

The trusted broker supplies the exact independently admitted request, permit,
and received response bytes. The separate usage reviewer independently runs
the same pure verifier and verifies durable broker response lineage before
returning measured/bounded review telemetry. This is not invoice settlement.
"""
from dataclasses import dataclass
from hashlib import sha256
import re
from internal.skills.openai_transport import DispatchPermit,ResponseEvidence,_payload,_parse
from internal.skills.role_execution import TransportRequest,Usage,_json
from internal.skills.model_output import OutputPolicy
from internal.skills.role_artifact_output import role_artifact_schema,normalize_role_artifact

_HEX=re.compile(r'^[a-f0-9]{64}$')
_MAX_RESPONSE=262144
def _h(raw):return sha256(raw).hexdigest()
def _need(ok):
    if not ok:raise ValueError('managed A01 response review unavailable')
def _integer(value,lo,hi):return type(value) is int and lo<=value<=hi


@dataclass(frozen=True,slots=True,repr=False)
class ManagedA01Response:
    evidence:ResponseEvidence
    usage:Usage
    normalized:bytes
    normalized_sha256:str


def review_managed_a01_response(request,policy,permit,raw):
    """Fail closed; normalized result must be exact A01 DRAFT_REVIEW_REQUIRED."""
    _need(type(request) is TransportRequest and request.role=='A01' and request.provider=='openai'
          and request.route=='gpt-primary' and type(policy) is OutputPolicy and policy.contract.role=='A01'
          and type(permit) is DispatchPermit and type(raw) is bytes and 0<len(raw)<=_MAX_RESPONSE)
    _need(request.contract_sha256==policy.contract.digest and request.envelope_sha256==policy.contract.envelope.digest
          and request.schema_json==_json(role_artifact_schema(policy))
          and tuple(ev.artifact_id for ev in request.evidence)==tuple(x.id for x in policy.job.inputs)
          and tuple(ev.sha256 for ev in request.evidence)==tuple(x.digest for x in policy.job.inputs))
    payload=_h(_payload(request))
    _need((permit.request_sha256,permit.payload_sha256,permit.model)==(request.request_sha256,payload,request.model)
          and type(permit.configuration_sha256) is str and _HEX.fullmatch(permit.configuration_sha256) is not None
          and _integer(permit.approved_input_tokens,1,request.max_input_tokens)
          and _integer(permit.input_rate_microusd_per_million,1,10**12)
          and _integer(permit.output_rate_microusd_per_million,1,10**12)
          and _integer(permit.owner_cap_microusd,1,request.max_cost_microusd)
          and _integer(permit.deadline,1,request.deadline))
    response=_parse(raw)
    _need(type(response) is dict and response.get('status')=='completed' and response.get('model')==request.model)
    rid=response.get('id')
    _need(type(rid) is str and re.fullmatch(r'resp_[A-Za-z0-9_-]{1,180}',rid) is not None)
    output=response.get('output')
    _need(type(output) is list and len(output)==1 and type(output[0]) is dict)
    msg=output[0];content=msg.get('content')
    _need((msg.get('type'),msg.get('role'),msg.get('status'))==('message','assistant','completed')
          and type(content) is list and len(content)==1 and type(content[0]) is dict
          and content[0].get('type')=='output_text')
    text=content[0].get('text')
    _need(type(text) is str and 0<len(text.encode('utf-8'))<=65536)
    reply=text.encode('utf-8');u=response.get('usage')
    _need(type(u) is dict and _integer(u.get('input_tokens'),1,permit.approved_input_tokens)
          and _integer(u.get('output_tokens'),1,request.max_output_tokens))
    inp,out=u['input_tokens'],u['output_tokens']
    ir,orr=permit.input_rate_microusd_per_million,permit.output_rate_microusd_per_million
    ceiling=(permit.approved_input_tokens*ir+request.max_output_tokens*orr+999999)//1000000
    cost=(inp*ir+out*orr+999999)//1000000
    _need(0<cost<=ceiling<=min(permit.owner_cap_microusd,request.max_cost_microusd))
    usage=Usage(inp,out,cost)
    canonical=normalize_role_artifact(reply,policy,route=request.route,usage=usage)
    _need(canonical['status']=='DRAFT' and canonical['artifact_state']=='DRAFT_REVIEW_REQUIRED'
          and canonical['execution_authorized'] is False)
    normalized=_json(canonical)
    evidence=ResponseEvidence(request.request_sha256,payload,_h(rid.encode()),_h(raw),_h(reply),
                              request.model,inp,out,permit.configuration_sha256)
    return ManagedA01Response(evidence,usage,normalized,_h(normalized))
