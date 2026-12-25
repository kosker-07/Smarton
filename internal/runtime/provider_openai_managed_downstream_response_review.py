"""Exact managed A02/A14 role-artifact-v2 and A13 policy-1 response review.

No new routing, credentials, model transport, persistence, activation or
provider dispatch authority. The three public entrypoints are fixed to
existing reviewed contracts and reproduce their existing canonical output.
A01's separately verified implementation is deliberately unchanged.
"""
from dataclasses import dataclass
from hashlib import sha256
import re
from internal.skills.openai_transport import DispatchPermit,ResponseEvidence,_payload,_parse
from internal.skills.role_execution import TransportRequest,Usage,_json
from internal.skills.model_output import OutputPolicy,normalize_reply,reply_schema
from internal.skills.role_artifact_output import role_artifact_schema,normalize_role_artifact

_HEX=re.compile(r'^[a-f0-9]{64}$')
_MAX_RESPONSE=262144
_A02=('A02','marketing-customer-research','w10-v1',
      'afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0',
      'd8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c','role-artifact-v2','A02_market_matrix')
_A14=('A14','marketing-analytics','w10-v1',
      '2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7',
      'ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169','role-artifact-v2','A14_performance_report')
_A13=('A13','marketing-attribution','w10-v1',
      'e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80',
      '3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da','policy-1',None)
def _h(raw):return sha256(raw).hexdigest()
def _need(ok):
    if not ok:raise ValueError('managed downstream response review unavailable')
def _integer(value,lo,hi):return type(value) is int and lo<=value<=hi

@dataclass(frozen=True,slots=True,repr=False)
class ManagedDownstreamResponse:
    role:str
    policy_version:str
    evidence:ResponseEvidence
    usage:Usage
    normalized:bytes
    normalized_sha256:str


def _response_parts(raw,model):
    _need(type(raw) is bytes and 0<len(raw)<=_MAX_RESPONSE)
    response=_parse(raw)
    _need(type(response) is dict and response.get('status')=='completed' and response.get('model')==model)
    # No tools, prior response linkage or incomplete/errored response. Typical
    # inert response metadata may exist, but no tool-bearing output is accepted.
    _need(response.get('tools') in (None,[]) and response.get('tool_choice') in (None,'auto','none')
          and (response.get('max_tool_calls') is None or _integer(response.get('max_tool_calls'),0,0))
          and response.get('previous_response_id') is None and response.get('error') is None
          and response.get('incomplete_details') is None and (response.get('store') is None or response.get('store') is False)
          and not any(k in response for k in ('tool_calls','function_call','function_calls','tool_call')))
    rid=response.get('id')
    _need(type(rid) is str and re.fullmatch(r'resp_[A-Za-z0-9_-]{1,180}',rid) is not None)
    output=response.get('output')
    _need(type(output) is list and len(output)==1 and type(output[0]) is dict)
    msg=output[0];content=msg.get('content')
    _need(set(msg)<= {'id','type','role','status','content'} and
          (msg.get('type'),msg.get('role'),msg.get('status'))==('message','assistant','completed')
          and type(content) is list and len(content)==1 and type(content[0]) is dict)
    if 'id' in msg:_need(type(msg['id']) is str and re.fullmatch(r'msg_[A-Za-z0-9_-]{1,180}',msg['id']) is not None)
    part=content[0]
    _need(set(part)<= {'type','text','annotations','logprobs'} and part.get('type')=='output_text'
          and part.get('annotations') in (None,[]) and part.get('logprobs') in (None,[]))
    text=part.get('text');u=response.get('usage')
    _need(type(text) is str and 0<len(text.encode('utf-8'))<=65536 and type(u) is dict)
    return rid,text.encode('utf-8'),u


def _review(rule,request,policy,permit,raw):
    role,skill,version,skill_digest,envelope_digest,policy_version,artifact_kind=rule
    _need(type(request) is TransportRequest and request.role==role and request.provider=='openai'
          and request.route=='gpt-primary' and type(policy) is OutputPolicy and type(permit) is DispatchPermit
          and policy.routes==frozenset({'gpt-primary'}))
    contract=policy.contract
    _need((contract.role,contract.skill,contract.version,contract.digest,contract.envelope.digest)==
          (role,skill,version,skill_digest,envelope_digest)
          and (request.contract_sha256,request.envelope_sha256,request.steps)==
              (skill_digest,envelope_digest,contract.steps))
    schema=role_artifact_schema(policy) if artifact_kind is not None else reply_schema(policy)
    _need(request.schema_json==_json(schema)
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
    rid,reply,u=_response_parts(raw,request.model)
    _need(_integer(u.get('input_tokens'),1,permit.approved_input_tokens)
          and _integer(u.get('output_tokens'),1,request.max_output_tokens))
    inp,out=u['input_tokens'],u['output_tokens']
    ir,orr=permit.input_rate_microusd_per_million,permit.output_rate_microusd_per_million
    ceiling=(permit.approved_input_tokens*ir+request.max_output_tokens*orr+999999)//1000000
    cost=(inp*ir+out*orr+999999)//1000000
    _need(0<cost<=ceiling<=min(permit.owner_cap_microusd,request.max_cost_microusd))
    usage=Usage(inp,out,cost)
    if artifact_kind is not None:
        canonical=normalize_role_artifact(reply,policy,route=request.route,usage=usage)
        _need(canonical['status']=='DRAFT' and canonical['artifact_state']=='DRAFT_REVIEW_REQUIRED'
              and canonical['artifact']['kind']==artifact_kind and canonical['execution_authorized'] is False)
    else:
        canonical=normalize_reply(reply,policy,route=request.route,usage=usage)
        # Preserve A13's existing plain policy-1 shape; do not manufacture a
        # role-artifact-v2 field or execution-authorization property.
        _need(canonical['status']=='DRAFT' and canonical['result_schema_version']==1
              and 'artifact' not in canonical and 'execution_authorized' not in canonical)
    normalized=_json(canonical)
    ev=ResponseEvidence(request.request_sha256,payload,_h(rid.encode()),_h(raw),_h(reply),
                        request.model,inp,out,permit.configuration_sha256)
    return ManagedDownstreamResponse(role,policy_version,ev,usage,normalized,_h(normalized))


def review_managed_a02_response(request,policy,permit,raw):
    return _review(_A02,request,policy,permit,raw)


def review_managed_a14_response(request,policy,permit,raw):
    return _review(_A14,request,policy,permit,raw)


def review_managed_a13_response(request,policy,permit,raw):
    return _review(_A13,request,policy,permit,raw)
