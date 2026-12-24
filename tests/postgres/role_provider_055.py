"""The provider the fixture's role chain runs on. In deepseek-fresh the customer
never has an OpenAI key: every role, consent, hold and dispatch names DeepSeek.
Synthetic key and synthetic replies only; nothing leaves the test machine."""
import hashlib,json,os,time
from internal.skills import deepseek_strategy_transport as ds
from internal.skills.openai_transport import _payload as openai_payload
from internal.skills.model_output import Usage
FRESH=os.getenv('GM_CASE')=='deepseek-fresh'
EARLY=os.getenv('GM_CASE','').endswith(('first','fresh'))
PROVIDER='deepseek' if FRESH else 'openai';MODEL=ds.MODEL if FRESH else 'gpt-approved-test'
KEY='ds-synthetic-never-sent-gm'
_payload=ds._payload if FRESH else openai_payload
def _h(s):return hashlib.sha256(s.encode()).hexdigest()
TOKENIZER,PRICE=_h('fixture-tokenizer'),_h('fixture-price')
def consent(statement,values):
    """The old functions mean OpenAI; the new ones take the provider as a value."""
    if not FRESH:return statement,values
    name=statement.split('snapshot_v1.')[1].split('(')[0]
    return statement.replace(name+'(',name+'_for(').replace('%s)','%s,%s)'),(*values,PROVIDER)
def rates(statement):
    if not FRESH:return statement
    assert statement.count('1000,1000000,1000000,10000')==1
    return statement.replace('1000,1000000,1000000,10000','1000,300000,1200000,10000')
def approve(c,tenant,subject,job,request,config):
    if not FRESH:return
    c.execute("INSERT INTO snapshot_v1.deepseek_execution_configuration VALUES(%s,%s,%s,%s,%s,clock_timestamp()+interval '1 hour',true) ON CONFLICT DO NOTHING",(tenant,config,TOKENIZER,PRICE,ds.RATE))
    c.execute("INSERT INTO snapshot_v1.deepseek_approval VALUES(%s,%s,%s,1,1,%s,clock_timestamp()+interval '45 seconds',true)",(tenant,subject,job,[e.sha256 for e in request.evidence]))
def cipher():
    from internal.vault.deepseek_keys import DeepSeekCipher
    return DeepSeekCipher(lambda _:b'd'*32,'fixture-v1')
def resolver(repo):
    from internal.vault.deepseek_keys import DeepSeekKeyResolver
    return DeepSeekKeyResolver(repo,cipher(),enabled=True)
def store_key(db,factory,bind,database,vctx,vb,expect):
    from internal.contracts.service import Response
    from internal.vault.deepseek_keys import DeepSeekVaultAdminRepository
    with db('vault_admin_issuer') as c:
        bind(c,vctx.tenant);c.execute("INSERT INTO snapshot_v1.deepseek_vault_admin_grant VALUES(%s,%s,clock_timestamp()+interval '1 hour',true)",(vctx.tenant,vctx.subject))
    writer=DeepSeekVaultAdminRepository(factory('vault_writer'),cipher(),expected_database=database,enabled=True)
    expect('fresh_deepseek_key_stored',writer.handle(vctx,'rotate',{'apiKey':KEY,'monthlyCapMinor':100},vb),Response(200,{'configured':True}))
def transport(repo,key,factory,database,synthetic_send):
    from internal.skills.production_receipt import ProductionUsageReviewer
    def send(body,credential,timeout,presend):
        if credential!=KEY:raise AssertionError('fixture credential only')
        presend();old=json.loads(synthetic_send(body,'sk-synthetic-never-sent-a01',timeout))
        return json.dumps({'id':old['id'],'model':ds.MODEL,'choices':[{'index':0,'finish_reason':'stop','message':{'role':'assistant','content':old['output'][0]['content'][0]['text']}}],
            'usage':{'prompt_tokens':10,'completion_tokens':5,'total_tokens':15}}).encode()
    ds._send=send
    return ds.DeepSeekStrategyTransport(repo.consume_dispatch,repo.reverify_dispatch,resolver(repo),
        ProductionUsageReviewer(factory('production_usage_reviewer'),key,lambda e:Usage(e.input_tokens,e.output_tokens,e.upper_bound_microusd),expected_database=database,provider_mode='deepseek',provider_marker=True),
        lambda body,model,config:ds.TokenCountEvidence(ds._sha(body),config,TOKENIZER,100),True,time.time)
def other_consent_stops(admin,expect,table,job,try_hold):
    """Consent for OpenAI never opens a DeepSeek hold, one source at a time."""
    if not FRESH:return
    with admin() as c:rows=c.execute('SELECT ctid::text FROM snapshot_v1.'+table+' WHERE '+('target_job' if 'consent' in table else 'job_id')+'=%s ORDER BY ctid',(job,)).fetchall()
    expect('fresh_'+table+'_present',len(rows)>0,True)
    def put(provider,row):
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            return c.execute('UPDATE snapshot_v1.'+table+' SET provider=%s WHERE ctid=%s::tid RETURNING ctid::text',(provider,row)).fetchone()[0]
    for n,(row,) in enumerate(rows,1):
        moved=put('openai',row);expect('fresh_'+table+'_'+str(n)+'_openai_consent_no_hold',try_hold(),'stopped');put('deepseek',moved)
