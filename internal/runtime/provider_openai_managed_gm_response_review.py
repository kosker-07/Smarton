"""Read-only independent managed GM strategy v2 response normalization.

No provider call, key access, persistence, dispatch, attempt or customer
delivery authority. Call only with separately verified original Authority,
protected bytes and the independently read current dispatch permit.
"""
from dataclasses import asdict
from internal.skills.role_execution import Authority,ApprovedEvidence,TransportRequest,Usage,_json,REVIEWED_MANIFEST
from internal.skills.openai_transport import DispatchPermit,ResponseEvidence,_payload
from internal.skills.model_output import OutputPolicy
from internal.skills.gm_strategy_output import POLICY_VERSION,gm_reply_schema,normalize_gm_reply
from internal.runtime.provider_openai_managed_downstream_response_review import (
    ManagedDownstreamResponse,_response_parts,_h,_need,_integer,_HEX)

_RULE=('GM','marketing-marketing-plan','w10-v1',
       'ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30',
       '50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca')

def review_managed_gm_response(authority,request,policy,permit,raw,*,expected_configuration_sha256,expected_payload_sha256):
    _need(type(authority) is Authority and type(request) is TransportRequest
          and type(policy) is OutputPolicy and type(permit) is DispatchPermit)
    a=authority;k=a.key;c=policy.contract
    _need((a.role,a.skill,a.version,a.skill_sha256,a.envelope_sha256)==_RULE
          and (c.role,c.skill,c.version,c.digest,c.envelope.digest)==_RULE
          and a.manifest_sha256==REVIEWED_MANIFEST and a.policy_version==POLICY_VERSION
          and a.provider==request.provider=='openai' and a.route==request.route=='gpt-primary'
          and policy.routes==frozenset({'gpt-primary'}) and policy.job==a.role_job
          and k.lease_generation==1 and a.attempt_limit==1
          and a.phase=='AUTHORIZED_PILOT' and a.provider_authorized is True
          and a.reservation_active is True and a.inputs_reviewed is True and a.kill_switch_clear is True
          and (a.reservation_kind,a.reservation_currency,a.scope_action,a.reservation_purpose)==
              ('operating','USD','model_inference','model_inference'))
    deadline=min(a.deadline,a.lease_until,a.grant_expires_at,a.reservation_expires_at)
    _need((request.role,request.model,request.idempotency_key,request.contract_sha256,request.envelope_sha256,
           request.steps,request.max_input_tokens,request.max_output_tokens,request.max_cost_microusd,request.deadline)==
          ('GM',a.model,a.idempotency_key,c.digest,c.envelope.digest,c.steps,a.max_input_tokens,a.max_output_tokens,
           a.reserved_microusd,deadline))
    refs=a.role_job.inputs
    _need(type(request.evidence) is tuple and len(request.evidence)==len(refs)==6)
    for ev,ref in zip(request.evidence,refs):
        _need(type(ev) is ApprovedEvidence and ev.tenant==k.tenant and ev.artifact_id==ref.id
              and ev.sha256==ref.digest and type(ev.content) is bytes and 0<len(ev.content)<=16384
              and _h(ev.content)==ev.sha256 and ev.approved_provider=='openai'
              and ev.scope_grant_id==a.scope_grant_id and ev.model_input_authorized is True)
        ev.content.decode('utf-8',errors='strict')
    schema=_json(gm_reply_schema(policy))
    _need(request.schema_json==schema and
          request.request_sha256==_h(_json({'authority':asdict(a),'input_hashes':[ev.sha256 for ev in request.evidence],
                                            'schema_sha256':_h(schema)})))
    payload=_h(_payload(request))
    _need(type(expected_configuration_sha256) is str and _HEX.fullmatch(expected_configuration_sha256) is not None
          and type(expected_payload_sha256) is str and _HEX.fullmatch(expected_payload_sha256) is not None
          and (permit.request_sha256,permit.payload_sha256,permit.model,permit.configuration_sha256)==
              (request.request_sha256,payload,request.model,expected_configuration_sha256)
          and payload==expected_payload_sha256
          and _integer(permit.approved_input_tokens,1,request.max_input_tokens)
          and _integer(permit.input_rate_microusd_per_million,1,10**12)
          and _integer(permit.output_rate_microusd_per_million,1,10**12)
          and _integer(permit.owner_cap_microusd,1,request.max_cost_microusd)
          and _integer(permit.deadline,1,deadline))
    rid,reply,u=_response_parts(raw,request.model)
    _need(_integer(u.get('input_tokens'),1,permit.approved_input_tokens)
          and _integer(u.get('output_tokens'),1,request.max_output_tokens))
    inp,out=u['input_tokens'],u['output_tokens']
    ir,orr=permit.input_rate_microusd_per_million,permit.output_rate_microusd_per_million
    quote=(permit.approved_input_tokens*ir+request.max_output_tokens*orr+999999)//1000000
    cost=(inp*ir+out*orr+999999)//1000000
    _need(0<cost<=quote<=min(permit.owner_cap_microusd,request.max_cost_microusd))
    usage=Usage(inp,out,cost)
    canonical=normalize_gm_reply(reply,policy,route=request.route,usage=usage)
    _need(canonical['status']=='DRAFT' and canonical['result_schema_version']==2
          and canonical['strategy_state']=='DRAFT_REVIEW_REQUIRED'
          and type(canonical['strategy']) is dict and canonical['execution_authorized'] is False
          and 'artifact' not in canonical)
    normalized=_json(canonical)
    evidence=ResponseEvidence(request.request_sha256,payload,_h(rid.encode()),_h(raw),_h(reply),
                              request.model,inp,out,permit.configuration_sha256)
    return ManagedDownstreamResponse('GM',POLICY_VERSION,evidence,usage,normalized,_h(normalized))
