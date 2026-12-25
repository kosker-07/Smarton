"""Actual PG16 downstream authority/request/approval, pure synthetic replies.

Existing A02/A13/A14 managed scope fixtures provide their exact real reviewed
contract, active current request and canonical provider approval. No target
dispatch is consumed, no receipt/output is persisted and no network call is
made by this response review. Historical predecessor fixture evidence remains
separate from any new downstream managed execution.
"""
from dataclasses import replace
from pathlib import Path
from hashlib import sha256
from copy import deepcopy
import json,os,sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
import w07_service_harness as pg
from internal.skills.role_execution import RoleExecutionCoordinator,REVIEWED_MANIFEST,Usage,_json
from internal.skills.role_attempts import _digest
from internal.skills.model_output import normalize_reply
from internal.skills.role_artifact_output import normalize_role_artifact
from internal.skills.openai_transport import DispatchPermit,_payload,ResponseEvidence
from internal.runtime.provider_openai_managed_downstream_response_review import (
    review_managed_a02_response,review_managed_a13_response,review_managed_a14_response)

def h(raw):return sha256(raw if type(raw) is bytes else raw.encode()).hexdigest()
def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_DOWNSTREAM_RESPONSE_DISPOSABLE_ONLY')=='yes'
    assert (pg.HOST,int(pg.PORT),pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1',55432,'smarton_ci','shared_role_union_disposable_test_only','smarton_w07_service')
    assert os.getenv('DOWNSTREAM_RESPONSE_ROLE') in ('A02','A13','A14')

def fixture_reply(role,a):
    refs={x.kind:x for x in a.role_job.inputs}
    base={'result_schema_version':1 if role=='A13' else 2,'status':'DRAFT',
          'evidence_ids':[x.id for x in a.role_job.inputs], 'proposed_actions':[],
          'artifact_hashes':[],'confidence':0.75,'blockers':[],'next_task_proposals':[]}
    def item(kind,title_tr,title_en,desc_tr,desc_en,ids):
        return {'classification':kind,'title':{'tr':title_tr,'en':title_en},
                'interpretation':{'tr':desc_tr,'en':desc_en},'evidence_ids':ids}
    if role=='A02':
        assert set(refs)=={'adult_audience_aggregate','approved_market_priorities','A01_public_competitor_profile'}
        base['proposed_actions']=[{'action':'draft_market_opportunity','artifact_hash':None}]
        base['artifact']={'kind':'A02_market_matrix','items':[
          item('aggregate_adult_need','Eğitim ihtiyacı','Learning support need','Sadece yetişkin örnekleminde ölçülen ihtiyaç.','Need measured within an adult-only sample.',[refs['adult_audience_aggregate'].id]),
          item('market_opportunity','Pazar araştırması','Market research','Onaylı pazar önceliği ve kamusal gözlem.','Approved market priority and public observations.',[refs['approved_market_priorities'].id,refs['A01_public_competitor_profile'].id])],
          'limitations':[{'tr':'Sentetik örnek, yayın veya harcama izni değildir.','en':'Synthetic fixture, not publishing or spending consent.'}]}
    elif role=='A14':
        assert set(refs)=={'A13_validated_aggregates','campaign_receipts','experiment_definitions'}
        base['proposed_actions']=[{'action':'draft_performance_report','artifact_hash':None}]
        base['artifact_hashes']=[refs['A13_validated_aggregates'].digest]
        base['artifact']={'kind':'A14_performance_report','items':[
          item('observed_metric','Oturum ölçümü','Session measurement','Sentetik toplu oturum kaydı.','Synthetic aggregate session record.',[refs['A13_validated_aggregates'].id]),
          item('matched_period_interpretation','Geçmiş makbuz','Historical receipt','Onaylı geçmiş dönem kanıtı.','Approved historical period evidence.',[refs['campaign_receipts'].id]),
          item('experiment_hypothesis','Kayıtlı deney','Registered experiment','Henüz deney sonucu değil.','Not an experiment result.',[refs['experiment_definitions'].id])],
          'limitations':[{'tr':'Sentetik test; yayın veya harcama yetkisi yok.','en':'Synthetic test; no publishing or spending authority.'}]}
    else:
        assert role=='A13'
        base['proposed_actions']=[{'action':'draft_attribution_evidence','artifact_hash':None}]
    return base

def response(a,reply):
    return {'id':'resp_managed_review_'+a.role.lower(),'object':'response','status':'completed','model':a.model,
      'tools':[],'previous_response_id':None,'store':False,'output':[{'type':'message','role':'assistant','status':'completed',
      'content':[{'type':'output_text','text':json.dumps(reply),'annotations':[]}]}],'usage':{'input_tokens':10,'output_tokens':5}}
def encode(obj):return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()

def run(admin,key,a,req,repo,contract,content,evidence,check):
    safety();role=os.environ['DOWNSTREAM_RESPONSE_ROLE']
    assert role==a.role and a.provider=='openai' and a.model=='gpt-approved-test' and key==a.key
    artifact=role in ('A02','A14')
    check('downstream_response_exact_actual_current_authority',repo.current(key),a)
    coord=RoleExecutionCoordinator(contract,content,expected_manifest_sha256=REVIEWED_MANIFEST,
       model_routes={'gpt-primary':frozenset({a.model})},current=repo.current,evidence=evidence,
       claim=lambda _:None,finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,
       enable_role_artifact_v2=artifact,provider='openai')
    coord._check(key,a)
    policy,real_request=coord._prepare(key,a)
    check('downstream_response_exact_current_request',real_request,req)
    def snapshot():
        with admin() as c:
            return c.execute("""SELECT
              (SELECT count(*) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s AND job_id=%s),
              (SELECT count(*) FROM snapshot_v1.production_usage_receipt WHERE tenant_id=%s AND subject=%s AND job_id=%s),
              a.state,a.output_sha256,a.raw_reply_sha256,a.cost_microusd,r.amount,o.state,b.held,b.settled
              FROM snapshot_v1.role_attempt a
              JOIN snapshot_v1.reservation r ON (r.tenant_id,r.request_key)=(a.tenant_id,a.reservation_id)
              JOIN snapshot_v1.outbox o ON (o.tenant_id,o.request_key)=(r.tenant_id,r.request_key)
              JOIN snapshot_v1.budget b ON (b.tenant_id,b.kind,b.period_start,b.currency)=(r.tenant_id,r.kind,r.period_start,r.currency)
              WHERE (a.tenant_id,a.subject,a.job_id)=(%s,%s,%s)""",
              (key.tenant,key.subject,key.job_id)*3).fetchone()
    before=snapshot()
    check('downstream_response_no_target_dispatch_receipt_or_output',before[:6],(0,0,'PRESEND',None,None,None))
    check('downstream_response_target_hold',before[7],'HELD')
    with admin() as c:
        row=c.execute("""SELECT p.credential_ref,p.configuration_sha256,
          least(floor(extract(epoch FROM p.expires_at))::bigint,g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,
                floor(extract(epoch FROM q.expires_at))::bigint),
          p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd,
          p.request_sha256,p.payload_sha256,p.model,p.provider,p.active,g.authority_sha256,g.reserved_microusd,
          g.max_input_tokens,g.max_output_tokens,g.role,g.policy_version
          FROM snapshot_v1.production_provider_approval p JOIN snapshot_v1.role_attempt_grant g USING(tenant_id,subject,job_id,lease_generation)
          JOIN snapshot_v1.queue_grant q USING(tenant_id,subject)
          WHERE (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(%s,%s,%s,%s)""",
          (key.tenant,key.subject,key.job_id,key.lease_generation)).fetchone()
    assert row is not None
    payload=h(_payload(req))
    check('downstream_response_actual_approval_lineage',row[7:],(req.request_sha256,payload,a.model,'openai',True,_digest(a),a.reserved_microusd,a.max_input_tokens,a.max_output_tokens,role,a.policy_version))
    # Approval-shaped exact review DTO, not a consumed dispatch permit. The
    # canonical target dispatch fence still denies; no callback is invoked.
    permit=DispatchPermit(req.request_sha256,payload,a.model,*row[:7])
    check('downstream_response_actual_approval_limit',permit.owner_cap_microusd,a.reserved_microusd)
    check('downstream_response_actual_approval_input',permit.approved_input_tokens,a.max_input_tokens)
    fn={'A02':review_managed_a02_response,'A13':review_managed_a13_response,'A14':review_managed_a14_response}[role]
    reply=fixture_reply(role,a);doc=response(a,reply);raw=encode(doc)
    reviewed=fn(req,policy,permit,raw)
    usage=Usage(10,5,(10*permit.input_rate_microusd_per_million+5*permit.output_rate_microusd_per_million+999999)//1000000)
    raw_reply=doc['output'][0]['content'][0]['text'].encode()
    canonical=(normalize_role_artifact if artifact else normalize_reply)(raw_reply,policy,route='gpt-primary',usage=usage)
    check('downstream_response_exact_existing_canonical_bytes',reviewed.normalized,_json(canonical))
    check('downstream_response_exact_existing_canonical_sha',reviewed.normalized_sha256,h(_json(canonical)))
    check('downstream_response_existing_role_and_policy',(reviewed.role,reviewed.policy_version),(role,a.policy_version))
    check('downstream_response_exact_response_evidence',reviewed.evidence,ResponseEvidence(req.request_sha256,payload,h(doc['id']),h(raw),h(raw_reply),a.model,10,5,permit.configuration_sha256))
    check('downstream_response_exact_approved_rate_telemetry',reviewed.usage,usage)
    check('downstream_response_deterministic_independent_recheck',fn(req,policy,permit,raw),reviewed)
    check('downstream_response_positive_draft_only',canonical['status'],'DRAFT')
    if artifact:
        check('downstream_response_role_artifact_review_required',(canonical['artifact_state'],canonical['execution_authorized'],canonical['artifact']['kind']),
            ('DRAFT_REVIEW_REQUIRED',False,reply['artifact']['kind']))
    else:
        check('downstream_response_A13_existing_plain_policy_shape',(canonical['result_schema_version'],'artifact' in canonical,'execution_authorized' in canonical),(1,False,False))
    def denied(name,call):
        try:call()
        except Exception:check('downstream_response_denial_'+name,True,True)
        else:raise AssertionError('unexpected accepted negative '+name)
    def mutate(name,change):
        d=deepcopy(doc);change(d);denied(name,lambda:fn(req,policy,permit,encode(d)))
    def mutate_reply(name,change):
        r=deepcopy(reply);change(r);d=response(a,r);denied(name,lambda:fn(req,policy,permit,encode(d)))
    mutate('wrong_model',lambda d:d.update(model='gpt-other'))
    mutate('noncompleted',lambda d:d.update(status='incomplete'))
    mutate('empty_output',lambda d:d.update(output=[]))
    mutate('extra_tool_output',lambda d:d['output'].append({'type':'function_call','name':'publish_campaign','arguments':'{}'}))
    mutate('message_tool_calls',lambda d:d['output'][0].update(tool_calls=[{'name':'publish_campaign'}]))
    mutate('explicit_tools',lambda d:d.update(tools=[{'type':'function','name':'publish_campaign'}]))
    mutate('required_tool_choice',lambda d:d.update(tool_choice='required'))
    mutate('previous_response_state',lambda d:d.update(previous_response_id='resp_previous'))
    mutate('tool_content',lambda d:d['output'][0]['content'][0].update(type='tool_call'))
    mutate('unreviewed_annotations',lambda d:d['output'][0]['content'][0].update(annotations=[{'type':'url_citation','url':'https://example.invalid'}]))
    mutate('over_input',lambda d:d['usage'].update(input_tokens=permit.approved_input_tokens+1))
    mutate('over_output',lambda d:d['usage'].update(output_tokens=req.max_output_tokens+1))
    mutate('boolean_usage',lambda d:d['usage'].update(input_tokens=True))
    mutate('zero_usage',lambda d:d['usage'].update(output_tokens=0))
    mutate('missing_usage',lambda d:d.pop('usage'))
    mutate('invalid_response_id',lambda d:d.update(id='foreign-response'))
    mutate_reply('wrong_result_schema',lambda r:r.update(result_schema_version=99))
    mutate_reply('unapproved_evidence',lambda r:r.update(evidence_ids=['fabricated-unapproved-source']))
    mutate_reply('missing_evidence',lambda r:r.update(evidence_ids=[]))
    mutate_reply('unauthorized_action',lambda r:r.update(proposed_actions=[{'action':'publish_campaign','artifact_hash':None}]))
    mutate_reply('self_approval',lambda r:r.update(status='PASS'))
    mutate_reply('fake_usage',lambda r:r.update(usage={'cost_microusd':0}))
    mutate_reply('extra_tool_instruction',lambda r:r.update(tool_calls=[{'name':'publish_campaign'}]))
    if artifact:
        mutate_reply('wrong_artifact_kind',lambda r:r['artifact'].update(kind='A01_competitor_profile'))
        mutate_reply('wrong_classified_evidence',lambda r:r['artifact']['items'][0].update(evidence_ids=r['artifact']['items'][-1]['evidence_ids']))
        mutate_reply('unknown_artifact_class',lambda r:r['artifact']['items'][0].update(classification='invented'))
    else:
        mutate_reply('unexpected_artifact_v2',lambda r:r.update(artifact={'kind':'A13_fake'}))
    denied('wrong_permit_request',lambda:fn(req,policy,replace(permit,request_sha256='0'*64),raw))
    denied('wrong_permit_payload',lambda:fn(req,policy,replace(permit,payload_sha256='1'*64),raw))
    denied('wrong_permit_model',lambda:fn(req,policy,replace(permit,model='gpt-other'),raw))
    denied('invalid_permit_configuration',lambda:fn(req,policy,replace(permit,configuration_sha256='not-a-digest'),raw))
    denied('owner_cost_cap',lambda:fn(req,policy,replace(permit,owner_cap_microusd=1),raw))
    denied('unbounded_rate_quote',lambda:fn(req,policy,replace(permit,input_rate_microusd_per_million=10**12),raw))
    denied('over_approved_input',lambda:fn(req,policy,replace(permit,approved_input_tokens=req.max_input_tokens+1),raw))
    denied('different_request_schema',lambda:fn(replace(req,schema_json=b'{}'),policy,permit,raw))
    denied('wrong_input_content',lambda:fn(replace(req,evidence=(replace(req.evidence[0],content=b'wrong'),*req.evidence[1:])),policy,permit,raw))
    wrong_fn=review_managed_a13_response if role!='A13' else review_managed_a02_response
    denied('cross_role_entrypoint',lambda:wrong_fn(req,policy,permit,raw))
    duplicate=b'{"id":"resp_one","id":"resp_two"}'
    denied('duplicate_json_field',lambda:fn(req,policy,permit,duplicate))
    check('downstream_response_no_dispatch_receipt_output_or_budget_mutation',snapshot(),before)
    check('downstream_response_target_current_unchanged',repo.current(key),a)

def install():
    safety();role=os.environ['DOWNSTREAM_RESPONSE_ROLE']
    path=Path(__file__).with_name('customer_strategy_manifest_'+role.lower()+'_openai_case.py')
    raw=path.read_bytes();pins={'A02':'1a567462a2a6cf4cabefd844b049d5f5d027a8b76bec4a8f727f9b2dc3aeaaea',
      'A13':'1ec4dc952455d589a6d24ca0ca4d80ca2222189a1d6367debeff5dfeaaae8bfd',
      'A14':'5a0d4b9193c7bbcb4261852cbe37e6c70785a6128f85d0a6dd6e686f2ccead9d'}
    assert sha256(raw).hexdigest()==pins[role]
    text=raw.decode()
    markers={'A02':'    print(json.dumps(dict(manifest_a02_pg16=True,','A13':'    print(json.dumps(dict(manifest_a13_pg16=True,','A14':'    print(json.dumps(dict(manifest_a14_openai_pg16=True,'}
    marker=markers[role];assert text.count(marker)==1
    args='admin,key,authority,actual,repo,contract,content,evidence,check' if role=='A13' else 'admin,key,a,req,repo,contract,content,plan.current,check'
    inject="    from openai_managed_downstream_response_case import run as response_review\n    response_review("+args+")\n"
    path.write_text(text.replace(marker,inject+marker,1))

if __name__=='__main__':install()
