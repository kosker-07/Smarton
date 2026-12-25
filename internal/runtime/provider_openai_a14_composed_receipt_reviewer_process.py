"""A14-only independent receipt reviewer; isolated exact approved inputs and raw response.
No transport, broker credentials, worker store or automatic execution.
"""
from contextlib import closing
from dataclasses import asdict
from datetime import date,datetime,timezone
import base64,json,os,re,sys,time
from internal.runtime.provider_openai_a01_receipt_reviewer_process import (ROLE,DATABASE,identity,root_fd,database_config,need,h,integer,scoped_review as scoped_a01_review)
from internal.runtime.provider_openai_a02_composed_receipt_reviewer_process import scoped_a02_review
from internal.runtime.attempt_worker_rpc import _job,_PIN_SQL
from internal.runtime.provider_broker_process_proposal import _parse
from internal.runtime.role_process_preflight import verify_connection
from internal.runtime.worker_authority import _reviewed
from internal.runtime.provider_openai_managed_downstream_response_review import review_managed_a14_response
from internal.runtime.a14_aggregate_repository import checked as check_aggregate
from internal.runtime.a14_historical_evidence import CAMPAIGNS,EXPERIMENTS,checked as check_history,linked
from internal.runtime.a14_source_plan import AGGREGATE
from internal.skills.role_execution import (ExecutionKey,Authority,ApprovedEvidence,RoleExecutionCoordinator,REVIEWED_MANIFEST,_key_ok,_json)
from internal.skills.role_attempts import _digest
from internal.skills.openai_transport import DispatchPermit
from internal.skills.production_receipt import ProductionUsageReviewer
from internal.skills.loader import _hex
A14_PURPOSE='disposable-managed-openai-a14-independent-receipt-v1'
A01_CONFIRM='snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
A02_CONFIRM='snapshot_v1.confirm_managed_a02_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
A13_CONFIRM='snapshot_v1.confirm_managed_a13_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
A14_CONFIRM='snapshot_v1.confirm_managed_a14_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
PINS=(
 (A01_CONFIRM,'88efba1b54e5b0be6d5787c0f6fee6e790bf86dcf4acd2abb4907a7a565bea1f',True,'v',True),
 (A02_CONFIRM,'6a378321657c276f5a8cd8d5b02fb05adf67d2e69c22e8f7aa71af33289f4709',True,'v',True),
 (A14_CONFIRM,'0bc6be5769e914ded5254cf974b64d52aa0f3e44c83db921e62b58a02817034a',True,'v',True),
 ('snapshot_v1.managed_a14_response_prereqs()','77aa6ec8717369ac3d263f7208757e4fa4b0061dd545d6d2ad5d6cdb9af71f08',False,'s',False),
 (A13_CONFIRM,'3d410cf72b132ca6adf81718e1cc6816261c6ae237058efa78c012e6217c2339',True,'v',True),
 ('snapshot_v1.managed_openai_receipt_fence()','1a97c4b4e9e3c73d8654a1d4f24aac8e46fcd3d2d894555376be63db080844c4',True,'v',False),
 ('snapshot_v1.managed_openai_output_fence()','ce65b1b22e6ffafdda37595c272c0bd7173bd36fbb7cfb331ce66d07100401da',True,'v',False),
 ('snapshot_v1.managed_a01_response_prereqs()','538cf650c2cbf4d593c1829ae6f8b6c06535f66f5b21a09e0d72a1ff74649d13',False,'s',False),
 ('snapshot_v1.managed_a02_response_prereqs()','4ddec9a31d7da2760c30e67c0fb42d554307a24efac67400147946d8822411b9',False,'s',False),
 ('snapshot_v1.managed_a13_response_prereqs()','9ad0dacc6fb07c6f9d5e255ab8ca974b25a5e01c267da94706c49ab0bde44fd4',False,'s',False),
)

def scoped_a14_review(plan_raw,raw):
    p=_parse(plan_raw,131072)
    need(set(p)=={'purpose','database','reviewer_uid','reviewer_pid','reviewer_start','expires_at',
         'authority','authority_sha','request_sha','payload_sha','response_sha','permit','evidence'}
         and p['purpose']==A14_PURPOSE and p['database']==DATABASE
         and all(_hex(p[k]) for k in ('authority_sha','request_sha','payload_sha','response_sha')))
    identity(p);need(h(raw)==p['response_sha'])
    au=p['authority']
    need(type(au) is dict and set(au)==set(Authority.__dataclass_fields__) and type(au['key']) is dict and set(au['key'])==set(ExecutionKey.__dataclass_fields__))
    key=ExecutionKey(**au['key']);need(_key_ok(key))
    job=_job(au['role_job'],key);a=Authority(**{**au,'key':key,'role_job':job})
    need(a.role=='A14' and a.provider=='openai' and a.model=='gpt-approved-test' and a.route=='gpt-primary'
         and a.policy_version=='role-artifact-v2' and _digest(a)==p['authority_sha'])
    # Exact three source records, normalized independently and linked.
    allowed={AGGREGATE:'AGENT_ARTIFACT',CAMPAIGNS:'VERIFIED_JOB_INPUT',EXPERIMENTS:'VERIFIED_JOB_INPUT'}
    need(type(p['evidence']) is list and len(p['evidence'])==len(job.inputs)==3
         and {x.kind:x.provenance for x in job.inputs}==allowed)
    ev={};raws={}
    for doc,ref in zip(p['evidence'],job.inputs):
        need(type(doc) is dict and set(doc)=={'id','sha256','content_b64'} and
             (doc['id'],doc['sha256'])==(ref.id,ref.digest) and type(doc['content_b64']) is str)
        body=base64.b64decode(doc['content_b64'],validate=True)
        need(base64.b64encode(body).decode()==doc['content_b64'] and 0<len(body)<=16384 and h(body)==ref.digest)
        if ref.kind==AGGREGATE:
            need(ref.producer_role=='A13' and ref.id=='a13-aggregate-'+ref.digest and ref.producer_id!=key.worker_actor and check_aggregate(ref.digest,body) is not None)
        else:
            need(ref.producer_role is None and ref.producer_id is None and check_history(ref.kind,body))
        raws[ref.kind]=body
        ev[ref.id]=ApprovedEvidence(key.tenant,ref.id,ref.digest,body,True,'openai',a.scope_grant_id)
    need(len(ev)==3 and linked(raws[CAMPAIGNS],raws[EXPERIMENTS]) and sum(map(len,raws.values()))<=34816)
    manifest,content=_reviewed()
    coordinator=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
        model_routes={'gpt-primary':frozenset({'gpt-approved-test'})},current=lambda _:a,
        evidence=lambda k,aid:ev.get(aid) if k==key else None,claim=lambda _:None,
        finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,
        enable_role_artifact_v2=True,provider='openai')
    coordinator._check(key,a)
    policy,request=coordinator._prepare(key,a)
    need(request.request_sha256==p['request_sha'])
    # The credential reference is unnecessary to independent receipt review,
    # excluded from the supervisor packet, and no resolver is present here.
    fields={'configuration_sha256','deadline','approved_input_tokens','input_rate_microusd_per_million',
            'output_rate_microusd_per_million','owner_cap_microusd'}
    d=p['permit'];need(type(d) is dict and set(d)==fields and _hex(d['configuration_sha256'])
         and integer(d['deadline'],1,request.deadline) and time.time()<d['deadline'])
    permit=DispatchPermit(request.request_sha256,p['payload_sha'],a.model,'ref-redacted-review',**d)
    response=review_managed_a14_response(request,policy,permit,raw)
    need(response.evidence.response_sha256==p['response_sha'] and response.evidence.payload_sha256==p['payload_sha'])
    # Definitions are not experiment outcomes. Missing outcome evidence
    # must stay UNKNOWN; require the three explicit source-bound classes.
    normalized=json.loads(response.normalized)
    classes={}
    for item in normalized['artifact']['items']:
        classes.setdefault(item['classification'],set()).update(item['evidence_ids'])
    ids={r.kind:r.id for r in job.inputs}
    need(ids[AGGREGATE] in classes.get('observed_metric',set())
         and ids[CAMPAIGNS] in classes.get('matched_period_interpretation',set())
         and ids[EXPERIMENTS] in classes.get('experiment_hypothesis',set())
         and any('UNKNOWN' in x['en'].upper() for x in normalized['artifact']['limitations']))
    identity(p)
    return p,key,response

def reviewer_preflight(db):
    # Generic login/TLS/role isolation, then exact reviewer-specific sole
    # INSERT exception plus one private confirmation function grant.
    verify_connection(db,ROLE,DATABASE,{})
    with db.transaction():
        db.execute('SET TRANSACTION READ ONLY')
        db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
        db.execute("SET LOCAL statement_timeout='5s'")
        need(db.execute("SELECT current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')").fetchone()==('0','0'))
        funcs=db.execute("""SELECT n.nspname||'.'||p.proname||'('||replace(oidvectortypes(p.proargtypes),' ','')||')'
          FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1')
          AND has_function_privilege(current_user,p.oid,'EXECUTE') ORDER BY 1""").fetchall()
        need(funcs==sorted([(A01_CONFIRM,),(A02_CONFIRM,),(A13_CONFIRM,),(A14_CONFIRM,)]))
        acl=db.execute("""SELECT n.nspname||'.'||c.relname,
          has_any_column_privilege(current_user,c.oid,'SELECT'),
          has_any_column_privilege(current_user,c.oid,'INSERT'),
          has_any_column_privilege(current_user,c.oid,'UPDATE'),
          has_any_column_privilege(current_user,c.oid,'REFERENCES'),
          has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')
          FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f')
          AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
               OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')) ORDER BY 1""").fetchall()
        need(acl==[('snapshot_v1.production_usage_receipt',False,True,False,False,False)])
        for sig,dig,definer,vol,grant in PINS:
            need(db.execute(_PIN_SQL,(grant,sig)).fetchone()==(dig,definer,vol,'snapshot_owner',True,grant,True))

def main():
    stage='identity'
    try:
        mode=os.environ.get('SMARTON_MANAGED_RECEIPT_REVIEW')
        need(os.geteuid()!=0 and len(sys.argv)==1 and mode=='disposable_a14_reviewer')
        scoped,confirm=scoped_a14_review,A14_CONFIRM
        need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_','PYTHON')) or k.lower().endswith('_proxy')
           or k in ('SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ))
        stage='review';p,key,response=scoped(root_fd(3,131072),root_fd(4,262144))
        stage='mount';cfg=database_config(p['reviewer_uid']);identity(p)
        import psycopg
        def connect():return psycopg.connect(**cfg,autocommit=False)
        stage='acl'
        with closing(connect()) as db:reviewer_preflight(db)
        identity(p);e=response.evidence;u=response.usage
        stage='confirm'
        with closing(connect()) as db:
            reviewer_preflight(db)
            with db.transaction():
                db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                db.execute("SET LOCAL lock_timeout='2s'")
                db.execute("SET LOCAL statement_timeout='5s'")
                need(db.execute("SELECT set_config('smarton.tenant',%s,true)",(key.tenant,)).fetchone()==(key.tenant,))
                identity(p)
                need(db.execute("SELECT "+confirm.split('(')[0]+"("+','.join(['%s']*13)+")",
                 (key.tenant,key.subject,key.job_id,e.request_sha256,e.payload_sha256,e.configuration_sha256,e.response_id_sha256,e.response_sha256,
                  e.reply_sha256,response.normalized_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)).fetchone()==(True,))
        # Existing canonical receipt API, separate transaction. A failed or
        # uncertain commit is HOLD and must not trigger automatic retry.
        stage='receipt';identity(p)
        reviewer=ProductionUsageReviewer(connect,key,lambda candidate:u if candidate==e else None,
                                          expected_database=DATABASE,provider_mode='openai',provider_marker=True)
        need(reviewer(e)==u)
        print(json.dumps({'status':'RECEIPT_COMMITTED','pid':os.getpid(),'uid':os.geteuid(),
            'request_sha':e.request_sha256,'payload_sha':e.payload_sha256,'response_sha':e.response_sha256,
            'reply_sha':e.reply_sha256,'normalized_sha':response.normalized_sha256,'usage':asdict(u),
            'exact_acl':True,'protected_mount':True},sort_keys=True),flush=True)
        return 0
    except Exception as e:
        print(json.dumps({'status':'HOLD','stage':stage,'error':type(e).__name__},sort_keys=True),flush=True)
        return 78

if __name__=='__main__':sys.exit(main())
