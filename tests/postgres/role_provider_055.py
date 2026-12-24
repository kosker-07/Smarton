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
class A13Gates:
    """Consent and bound hold of the A13 job: every gate is closed without them."""
    def __init__(self,db,factory,admin,bind,database,expect,key,a,job_sha,config,ref,period,account,receipt):
        self.db=db;self.factory=factory;self.admin=admin;self.bind=bind;self.database=database;self.expect=expect;self.key=key;self.a=a
        self.sha=job_sha;self.config=config;self.ref=ref;self.period=period;self.account=account;self.receipt=receipt;self.other='openai' if FRESH else 'deepseek'
    def approve(self,**kw):
        k=self.key;v=dict(tenant=k.tenant,subject=k.subject,job=k.job_id,worker=k.worker_actor,scope=self.a.scope_grant_id,sha=self.sha,account=self.account,prop='222',stream='333',receipt=self.receipt,provider=PROVIDER,until=600,attested=True);v.update(kw)
        with self.db('a13_consent_approver') as c:
            return c.execute('SELECT snapshot_v1.a13_approve_provider(%s,%s,%s,%s,1,%s,1,%s,%s,%s,%s,%s,%s,%s,%s)',(v['tenant'],v['subject'],v['job'],v['worker'],v['scope'],v['sha'],v['account'],v['prop'],v['stream'],v['receipt'],v['provider'],int(time.time())+v['until'],v['attested'])).fetchone()[0]
    def each(self,prefix,blocked,want,bound=True):
        """Disposable administrator only: the exact rows are put back afterwards."""
        consent,hold='snapshot_v1.a13_provider_consent','snapshot_v1.a13_hold_approval'
        steps=[('other_provider',consent,"provider='"+self.other+"'"),('other_inputs',consent,"job_sha256=repeat('0',64)"),('other_scope',consent,"scope_grant_id='other'"),
            ('other_property',consent,"ga4_property_id='999'"),('other_stream',consent,"ga4_stream_id='999'"),('other_receipt',consent,"ga4_receipt_sha256=decode(repeat('00',32),'hex')"),
            ('ended',consent,'consent_until=1'),('source_off','snapshot_v1.connector_grant','active=false'),('stream_binding_off','snapshot_v1.ga4_live_binding','active=false')]
        if bound:steps+=[('ends_before_lease',consent,'consent_until='+str(self.a.lease_until-1)),('other_amount',hold,'amount=amount+1'),('other_config',hold,"config_sha=repeat('0',64)"),('other_authority',hold,"authority_sha=repeat('0',64)")]
        k=self.key;where=(k.tenant,k.subject)
        with self.admin() as c:
            c.execute('SET session_replication_role=replica');c.commit()
            for name,table,change in steps:
                c.execute('CREATE TEMP TABLE kept AS SELECT * FROM '+table);c.execute('UPDATE '+table+' SET '+change+' WHERE tenant_id=%s AND subject=%s',where);c.commit()
                self.expect(prefix+name,blocked(),want)
                c.execute('DELETE FROM '+table);c.execute('INSERT INTO '+table+' SELECT * FROM kept');c.execute('DROP TABLE kept');c.commit()
            for name,put,undo in (('revoked','INSERT INTO snapshot_v1.a13_consent_revocation SELECT tenant_id,subject,job_id,generation FROM '+consent,'DELETE FROM snapshot_v1.a13_consent_revocation'),)+((('unbound','CREATE TEMP TABLE kept AS SELECT * FROM snapshot_v1.a13_hold_binding;DELETE FROM snapshot_v1.a13_hold_binding','INSERT INTO snapshot_v1.a13_hold_binding SELECT * FROM kept;DROP TABLE kept'),) if bound else ()):
                c.execute(put);c.commit();self.expect(prefix+name,blocked(),want);c.execute(undo);c.commit()
    def reserve(self,insert_grant):
        from internal.runtime.a13_atomic_hold import A13AtomicHold,A13HoldRequest
        k,a=self.key,self.a;expect=self.expect
        hold=A13AtomicHold(self.factory('a13_hold_writer'),expected_database=self.database);request=A13HoldRequest(k,a.scope_grant_id,a.scope_generation,self.sha)
        reserve=lambda:hold.reserve(request,enabled=True).reason
        for name,kw in (('not_attested',{'attested':False}),('unknown_provider',{'provider':'other'}),('no_provider',{'provider':None}),('not_the_worker',{'worker':'other-worker'}),('not_the_customer',{'subject':k.worker_actor}),('past',{'until':-1}),('too_long',{'until':90000})):
            expect('a13_consent_'+name+'_refused',self.approve(**kw),False)
        expect('a13_consent_given',self.approve(),True);expect('a13_consent_not_replaced',self.approve(provider=self.other),False)
        expect('a13_no_approved_hold_no_reservation',reserve(),'stopped')
        with self.db('production_grant_issuer') as c:
            self.bind(c,k.tenant);c.execute('INSERT INTO snapshot_v1.a13_hold_approval VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                (k.tenant,k.subject,k.job_id,k.worker_actor,1,a.scope_grant_id,a.scope_generation,self.sha,authority_digest(a),a.reservation_id,1,self.period,a.model,self.config,self.ref,a.grant_expires_at,a.reservation_expires_at,a.lease_until))
        self.each('a13_hold_stopped_',reserve,'stopped',bound=False)
        def unbound():
            try:insert_grant()
            except Exception as exc:return getattr(exc,'sqlstate',None)
        expect('a13_grant_without_bound_hold_refused',unbound(),'42501')
        expect('a13_hold_disabled',hold.reserve(request,enabled=False).reason,'stopped')
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:expect('a13_hold_exactly_once',sorted(pool.map(lambda _:reserve(),range(2))),['replay','reserved'])
        with self.admin() as c:expect('a13_one_reservation_one_binding',c.execute('SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE tenant_id=%s AND request_key=%s),(SELECT count(*) FROM snapshot_v1.a13_hold_binding WHERE tenant_id=%s)',(k.tenant,a.reservation_id,k.tenant)).fetchone(),(1,1))
def authority_digest(a):
    from internal.skills.role_attempts import _digest
    return _digest(a)
def a13_revoked(db,expect,tenant,subject,jobid):
    if not EARLY:return
    with db('a13_consent_approver') as c:
        call=lambda s:c.execute('SELECT snapshot_v1.a13_revoke_provider(%s,%s,%s,1)',(tenant,s,jobid)).fetchone()[0]
        expect('a13_consent_revoked_once',(call('other'),call(subject),call(subject)),(False,True,False))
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
