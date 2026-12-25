"""Review-only exact composed A01/A02/A13 independent receipt reviewer.

Fixed role policies, no generic route or model transport. The prior A01/A02
profiles remain separate. A13 uses only the exact approved observed GA4
aggregate and two approved typed owner inputs via protected root-owned plan
FD; no raw GA4 account/credential, model key, broker challenge or worker DSN.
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
from internal.runtime.provider_openai_managed_downstream_response_review import review_managed_a13_response
from internal.skills.role_execution import (ExecutionKey,Authority,ApprovedEvidence,RoleExecutionCoordinator,REVIEWED_MANIFEST,_key_ok,_json)
from internal.skills.role_attempts import _digest
from internal.skills.openai_transport import DispatchPermit
from internal.skills.production_receipt import ProductionUsageReviewer
from internal.skills.loader import _hex
A13_PURPOSE='disposable-managed-openai-a13-independent-receipt-v1'
A01_CONFIRM='snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
A02_CONFIRM='snapshot_v1.confirm_managed_a02_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
A13_CONFIRM='snapshot_v1.confirm_managed_a13_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)'
PINS=(
 (A01_CONFIRM,'88efba1b54e5b0be6d5787c0f6fee6e790bf86dcf4acd2abb4907a7a565bea1f',True,'v',True),
 (A02_CONFIRM,'6a378321657c276f5a8cd8d5b02fb05adf67d2e69c22e8f7aa71af33289f4709',True,'v',True),
 (A13_CONFIRM,'3d410cf72b132ca6adf81718e1cc6816261c6ae237058efa78c012e6217c2339',True,'v',True),
 ('snapshot_v1.managed_openai_receipt_fence()','22d2c85551bc75beb2b648a2017e3452e2fd865eb498f8a3090827125a416315',True,'v',False),
 ('snapshot_v1.managed_openai_output_fence()','cacbef392ef563a090520f844ddd19cc41d96712b1926aec8b06bb54b045cbe2',True,'v',False),
 ('snapshot_v1.managed_a01_response_prereqs()','b6a7317ea465eb9fe1b39060eb5c55b2f80eb8a88df8de54fae255f0c628a27d',False,'s',False),
 ('snapshot_v1.managed_a02_response_prereqs()','4ddec9a31d7da2760c30e67c0fb42d554307a24efac67400147946d8822411b9',False,'s',False),
 ('snapshot_v1.managed_a13_response_prereqs()','9ad0dacc6fb07c6f9d5e255ab8ca974b25a5e01c267da94706c49ab0bde44fd4',False,'s',False),
)

def scoped_a13_review(plan_raw,raw):
    p=_parse(plan_raw,131072)
    need(set(p)=={'purpose','database','reviewer_uid','reviewer_pid','reviewer_start','expires_at',
         'authority','authority_sha','request_sha','payload_sha','response_sha','permit','evidence'}
         and p['purpose']==A13_PURPOSE and p['database']==DATABASE
         and all(_hex(p[k]) for k in ('authority_sha','request_sha','payload_sha','response_sha')))
    identity(p);need(h(raw)==p['response_sha'])
    au=p['authority']
    need(type(au) is dict and set(au)==set(Authority.__dataclass_fields__) and type(au['key']) is dict and set(au['key'])==set(ExecutionKey.__dataclass_fields__))
    key=ExecutionKey(**au['key']);need(_key_ok(key))
    job=_job(au['role_job'],key);a=Authority(**{**au,'key':key,'role_job':job})
    need(a.role=='A13' and a.provider=='openai' and a.model=='gpt-approved-test' and a.route=='gpt-primary'
         and a.policy_version=='policy-1' and _digest(a)==p['authority_sha'])
    # Only the exact approved observed GA4 aggregate and two owner-committed inputs.
    allowed={'authorized_aggregate_marketing_results':'AUTHORIZED_AGGREGATE','metric_definitions':'VERIFIED_JOB_INPUT','matching_currency_period':'VERIFIED_JOB_INPUT'}
    need(type(p['evidence']) is list and len(p['evidence'])==len(job.inputs)==3
         and {x.kind:x.provenance for x in job.inputs}==allowed)
    ev={}
    for doc,ref in zip(p['evidence'],job.inputs):
        need(type(doc) is dict and set(doc)=={'id','sha256','content_b64'} and
             (doc['id'],doc['sha256'])==(ref.id,ref.digest) and type(doc['content_b64']) is str)
        body=base64.b64decode(doc['content_b64'],validate=True)
        need(base64.b64encode(body).decode()==doc['content_b64'] and 0<len(body)<=16384 and h(body)==ref.digest)
        if ref.kind=='authorized_aggregate_marketing_results':
            aggregate=_parse(body,16384)
            need(set(aggregate)=={'day','asOf','sessions','quality','provider','receiptSha'} and aggregate['quality']=='observed_not_final' and aggregate['provider']=='GA4 Data API' and _hex(aggregate['receiptSha'])
                 and integer(aggregate['sessions'],0,10**12) and type(aggregate['day']) is str and type(aggregate['asOf']) is str)
            need(date.fromisoformat(aggregate['day']).isoformat()==aggregate['day'] and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',aggregate['asOf']) is not None)
            need(datetime.fromisoformat(aggregate['asOf']).tzinfo==timezone.utc and _json(aggregate)==body)
        ev[ref.id]=ApprovedEvidence(key.tenant,ref.id,ref.digest,body,True,'openai',a.scope_grant_id)
    manifest,content=_reviewed()
    coordinator=RoleExecutionCoordinator(manifest,content,expected_manifest_sha256=REVIEWED_MANIFEST,
        model_routes={'gpt-primary':frozenset({'gpt-approved-test'})},current=lambda _:a,
        evidence=lambda k,aid:ev.get(aid) if k==key else None,claim=lambda _:None,
        finish=lambda *_:None,transport=lambda _:None,audit=lambda _:True,
        enable_role_artifact_v2=False,provider='openai')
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
    response=review_managed_a13_response(request,policy,permit,raw)
    need(response.evidence.response_sha256==p['response_sha'] and response.evidence.payload_sha256==p['payload_sha'])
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
        need(funcs==sorted([(A01_CONFIRM,),(A02_CONFIRM,),(A13_CONFIRM,)]))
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
        need(os.geteuid()!=0 and len(sys.argv)==1 and mode in ('disposable_a01_three_role_reviewer','disposable_a02_three_role_reviewer','disposable_a13_reviewer'))
        scoped,confirm={'disposable_a01_three_role_reviewer':(scoped_a01_review,A01_CONFIRM),'disposable_a02_three_role_reviewer':(scoped_a02_review,A02_CONFIRM),'disposable_a13_reviewer':(scoped_a13_review,A13_CONFIRM)}[mode]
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
