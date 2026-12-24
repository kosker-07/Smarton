"""The provider the fixture's role chain runs on. In deepseek-fresh the customer
never has an OpenAI key: every role, consent, hold and dispatch names DeepSeek.
Synthetic key and synthetic replies only; nothing leaves the test machine."""
import hashlib,json,os,time
from internal.skills import deepseek_strategy_transport as ds
from internal.skills.openai_transport import _payload as openai_payload
from internal.skills.model_output import Usage
REAL_SEND=ds._send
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
def release_plan(step,database,key,lease,hold=None,wait=8):
    one={'tenant':key.tenant,'subject':key.subject,'job':key.job_id,'generation':1,'leaseUntil':lease,**(hold or {})}
    return {'step':step,'database':database,'giveUpAt':int(time.time())+1+wait,'holds':[one]}
def run_program(admin,database,step,plan,extra=None,count=1,during=None,env={}):
    """The real program with root-owned mounts and a TLS database; nothing is imported from here."""
    import subprocess,sys,tempfile
    import w07_service_harness as pg
    from pathlib import Path
    from internal.runtime.a13_hold_launch import STEPS
    from internal.runtime.role_process_preflight import dsn_name
    root=Path('/run/secrets');role=STEPS[step]
    if os.getenv('GITHUB_ACTIONS')!='true' or pg.HOST!='127.0.0.1' or root.exists():raise AssertionError('CI fixture only')
    sudo=lambda *x:subprocess.run(['sudo','-n',*x],check=True,timeout=20)
    with admin() as c:
        pg.ROLES[role]=_h(role+str(time.time()));c.execute('ALTER ROLE "'+role+'" PASSWORD \''+pg.ROLES[role]+"'")
    files={dsn_name(role):f"host=127.0.0.1 port={pg.PORT} dbname={database} user={role} password={pg.ROLES[role]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem",'smarton-db-ca.pem':Path(os.environ['ROLE052_TEST_CA']).read_text(),
        'smarton-a13-hold-plan':json.dumps(plan),**(extra or {})}
    try:
        sudo('install','-d','-o','root','-m','0755',str(root))
        for kind in ('a13','role'):sudo('install','-d','-o',str(os.getuid()),'-g',str(os.getgid()),'-m','0700','/var/lib/smarton-holds/'+kind)
        for name,text in files.items():
            with tempfile.NamedTemporaryFile('w') as f:f.write(text);f.flush();sudo('install','-o','root','-g',str(os.getgid()),'-m','0440',f.name,str(root/name))
        children=[subprocess.Popen([sys.executable,'-B','-m','internal.runtime.a13_hold_launch'],cwd=pg.ROOT,env={'PATH':os.environ['PATH'],'PYTHONDONTWRITEBYTECODE':'1','PYTHONNOUSERSITE':'1','SMARTON_A13_HOLD_STEP':step,**env},stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(count)]
        said=[]
        try:
            if during:during(children[0])
            for child in children:
                out,err=child.communicate(timeout=20)
                if pg.ROLES[role] in out+err or 'password=' in out+err or err:raise AssertionError('process output')
                said.append((child.returncode,out.strip()))
        finally:
            for child in children:
                if child.poll() is None:child.kill();child.wait()
        return said[0] if count==1 else sorted(said)
    finally:sudo('rm','-r',str(root))
def desk_entries(kind):
    from internal.runtime.a13_hold_desk import DESK,Desk
    desk=Desk(DESK/kind,kind)
    try:return sorted(desk.entries()[0].values())
    finally:desk.close()
def desk_until(kind,field,value,end):
    """Wait until the running desk itself says so, then stop it in the given way."""
    def during(child):
        from internal.runtime.a13_hold_desk import DESK
        limit=time.monotonic()+12
        while True:
            try:now=json.loads((DESK/kind/'metrics.json').read_text())
            except (OSError,ValueError):now={}
            if now.get(field)==value:break
            if child.poll() is not None or time.monotonic()>limit:raise AssertionError('desk state '+json.dumps(now))
            time.sleep(.05)
        getattr(child,end)()
    return during
def race(connect,adapter,role,key):
    """Two calls of the database function itself: the program would let only one round run."""
    from concurrent.futures import ThreadPoolExecutor
    args=(*((role,) if role else ()),*key._args())
    def one(_):
        with connect() as c:said=c.execute('SELECT '+adapter.SIGNATURE.split('(')[0]+'('+','.join(['%s']*len(args))+')',args).fetchone()[0];c.commit()
        return said
    with ThreadPoolExecutor(max_workers=2) as pool:return sorted(pool.map(one,range(2)))
def unused_role(admin,factory,expect,database,role,key,reservation,reserve):
    """An unclaimed hold of this role: kept while it is usable, given back once when its lease is over, never after a claim or a send."""
    if not EARLY:return
    from internal.runtime.a13_atomic_hold import RoleUnusedHold,HoldKey
    key_only=HoldKey(key.tenant,key.subject,key.job_id,key.lease_generation)
    adapter=RoleUnusedHold(factory('role_hold_releaser'),expected_database=database);low=role.lower();name=low+'_unused_';approval='snapshot_v1.'+low+'_hold_approval'
    release=lambda as_role=role:adapter.release_many([(as_role,key_only)],enabled=True)[0];one='WHERE tenant_id=%s AND request_key=%s';row=(key.tenant,reservation)
    job='WHERE tenant_id=%s AND subject=%s AND request_key=%s';where=(key.tenant,key.subject,key.job_id);mine='WHERE tenant_id=%s AND subject=%s AND job_id=%s'
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        period,amount=c.execute('SELECT period_start,amount FROM snapshot_v1.reservation '+one,row).fetchone()
        def money():
            found=c.execute("SELECT held,settled FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(key.tenant,period)).fetchone()+c.execute('SELECT state FROM snapshot_v1.outbox '+one,row).fetchone()
            found+=c.execute('SELECT (SELECT count(*) FROM snapshot_v1.budget_receipt '+one+'),(SELECT count(*) FROM snapshot_v1.role_hold_release)',row).fetchone();c.commit();return found
        held=money();given=(held[0]-amount,held[1],'SETTLED',1,1);lease=c.execute('SELECT lease_until FROM '+approval+' '+mine,where).fetchone()[0]
        def put_back():
            c.execute('DELETE FROM snapshot_v1.role_hold_release');c.execute('DELETE FROM snapshot_v1.budget_receipt '+one,row);c.execute("UPDATE snapshot_v1.outbox SET state='HELD' "+one,row)
            c.execute("UPDATE snapshot_v1.budget SET held=%s,settled=%s WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(*held[:2],key.tenant,period));c.commit();assert money()==held
        def lease_is(value):c.execute('UPDATE '+approval+' SET lease_until=%s '+mine,(value,*where));c.commit()
        expect(name+'usable_hold_kept',(release(),money()),('stopped',held))
        lease_is(1)
        expect(name+'other_role_finds_nothing',(release('A02' if role=='A01' else 'A01'),money()),('missing',held))
        c.execute("UPDATE snapshot_v1.outbox SET state='UNKNOWN_EXTERNAL' "+one,row);c.commit()
        expect(name+'unknown_send_kept',(release(),money()),('claimed',held[:2]+('UNKNOWN_EXTERNAL',0,0)));put_back()
        was=c.execute('SELECT state,generation,lease_owner,lease_until FROM snapshot_v1.queue_job '+job,where).fetchone()
        c.execute("UPDATE snapshot_v1.queue_job SET state='RUNNING',generation=1,lease_owner=%s,lease_until=clock_timestamp()+interval '1 minute' "+job,(key.worker_actor,*where));c.commit()
        expect(name+'claimed_job_kept',(release(),money()),('claimed',held))
        c.execute('UPDATE snapshot_v1.queue_job SET state=%s,generation=%s,lease_owner=%s,lease_until=%s '+job,(*was,*where));c.commit()
        expect(name+'released_once',race(factory('role_hold_releaser'),adapter,role,key_only),['released','replay'])
        expect(name+'money_exact',money(),given);put_back()
        # The desk of the roles finds the entry, gives the money back once and forgets the entry.
        from internal.runtime.a13_hold_desk import DESK,Desk
        run_program(admin,database,'desk_role',{'step':'desk_role'}) # only makes the directory; the plan is refused
        desk=Desk(DESK/'role','role');desk.enter({'tenant':key.tenant,'subject':key.subject,'job':key.job_id,'generation':1,'leaseUntil':1,'role':role});before=desk.totals()['released'];desk.close()
        code,text=run_program(admin,database,'desk_role',{'step':'desk_role','database':database},during=desk_until('role','released',before+1,'terminate'))
        expect(name+'desk_released',(code,text.startswith('a13 hold: desk_role stopped released='),money(),desk_entries('role')),(0,True,given,[]));put_back()
        # The real program gives the same money back, and a second start finds it done.
        for word in ('released','replay'):expect(name+'program_'+word,(run_program(admin,database,'release_role',release_plan('release_role',database,key,1,{'role':role})),money()),((0,'a13 hold: release_role '+word+'=1'),given))
        lease_is(lease)
        expect(name+'released_hold_not_reused',(reserve() in ('conflict','stopped'),money()),(True,given));put_back()
class A13Gates:
    """Consent and bound hold of the A13 job: every gate is closed without them."""
    def __init__(self,db,factory,admin,bind,database,expect,key,a,job_sha,config,ref,period,account,receipt):
        self.db=db;self.factory=factory;self.admin=admin;self.bind=bind;self.database=database;self.expect=expect;self.key=key;self.a=a
        self.sha=job_sha;self.config=config;self.ref=ref;self.period=period;self.account=account;self.receipt=receipt;self.other='openai' if FRESH else 'deepseek'
    def approve(self,**kw):
        k=self.key;v=dict(tenant=k.tenant,subject=k.subject,job=k.job_id,worker=k.worker_actor,scope=self.a.scope_grant_id,sha=self.sha,account=self.account,prop='222',stream='333',receipt=self.receipt,provider=PROVIDER,until=3600,attested=True);v.update(kw)
        with self.db('a13_consent_approver') as c:
            return c.execute('SELECT snapshot_v1.a13_approve_provider(%s,%s,%s,%s,1,%s,1,%s,%s,%s,%s,%s,%s,%s,%s)',(v['tenant'],v['subject'],v['job'],v['worker'],v['scope'],v['sha'],v['account'],v['prop'],v['stream'],v['receipt'],v['provider'],int(time.time())+v['until'],v['attested'])).fetchone()[0]
    def each(self,prefix,blocked,want,bound=True):
        """Disposable administrator only: the exact rows are put back afterwards."""
        consent,hold='snapshot_v1.a13_provider_consent','snapshot_v1.a13_hold_approval'
        steps=[('other_provider',consent,"provider='"+self.other+"'"),('other_inputs',consent,"job_sha256=repeat('0',64)"),('other_scope',consent,"scope_grant_id='other'"),
            ('other_property',consent,"ga4_property_id='999'"),('other_stream',consent,"ga4_stream_id='999'"),('other_receipt',consent,"ga4_receipt_sha256=decode(repeat('00',32),'hex')"),
            ('ended',consent,'consent_until=1'),('ends_before_lease',consent,'consent_until='+str(self.a.lease_until-1)),('source_off','snapshot_v1.connector_grant','active=false'),('stream_binding_off','snapshot_v1.ga4_live_binding','active=false')]
        if bound:steps+=[('other_amount',hold,'amount=amount+1'),('other_config',hold,"config_sha=repeat('0',64)"),('other_authority',hold,"authority_sha=repeat('0',64)")]
        k=self.key;where=(k.tenant,k.subject)
        with self.admin() as c:
            c.execute('SET session_replication_role=replica');c.commit()
            for name,table,change in steps:
                c.execute('CREATE TEMP TABLE kept AS SELECT * FROM '+table);c.execute('UPDATE '+table+' SET '+change+' WHERE tenant_id=%s AND subject=%s',where);c.commit()
                self.expect(prefix+name,blocked(),want)
                c.execute('DELETE FROM '+table);c.execute('INSERT INTO '+table+' SELECT * FROM kept');c.execute('DROP TABLE kept');c.commit()
            for name,put,undo in (('revoked','INSERT INTO snapshot_v1.a13_consent_revocation SELECT tenant_id,subject,job_id,generation FROM '+consent,'DELETE FROM snapshot_v1.a13_consent_revocation'),)+((('unbound','CREATE TEMP TABLE kept AS SELECT * FROM snapshot_v1.a13_hold_binding;DELETE FROM snapshot_v1.a13_hold_binding','INSERT INTO snapshot_v1.a13_hold_binding SELECT * FROM kept;DROP TABLE kept'),) if bound else ()):
                c.execute(put);c.commit();self.expect(prefix+name,blocked(),want);c.execute(undo);c.commit()
    def nothing_held(self,c):
        return c.execute("""SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE tenant_id=%s AND request_key=%s),(SELECT count(*) FROM snapshot_v1.outbox WHERE tenant_id=%s AND request_key=%s),
            (SELECT count(*) FROM snapshot_v1.a13_hold_binding),(SELECT held FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD')""",(self.key.tenant,self.a.reservation_id)*2+(self.key.tenant,self.period)).fetchone()
    def early_ends(self,reserve):
        """Valid now but over before the planned lease: the claim would refuse it, so nothing is held."""
        early=self.a.lease_until-1;k=self.key;stamp='to_timestamp('+str(early)+')'
        with self.admin() as c:
            c.execute('SET session_replication_role=replica');before=self.nothing_held(c);c.commit();self.expect('a13_nothing_held_before',before[:3],(0,0,0))
            for name,table,change in (('grant','a13_hold_approval','grant_expiry='+str(early)),('reservation','a13_hold_approval','reservation_expiry='+str(early)),('queue_grant','queue_grant','expires_at='+stamp),
                ('connector','connector_grant','expires_at='+str(early)),('stream_binding','ga4_live_binding','expires_at='+stamp),('consent','a13_provider_consent','consent_until='+str(early)),('receipt_age','ga4_live_observation','as_of='+str(early-172800))):
                table='snapshot_v1.'+table;c.execute('CREATE TEMP TABLE kept AS SELECT * FROM '+table);c.execute('UPDATE '+table+' SET '+change+' WHERE tenant_id=%s AND subject=%s',(k.tenant,k.subject));c.commit()
                self.expect('a13_hold_early_end_'+name,(reserve(),self.nothing_held(c)),('stopped',before));c.rollback()
                c.execute('DELETE FROM '+table);c.execute('INSERT INTO '+table+' SELECT * FROM kept');c.execute('DROP TABLE kept');c.commit()
    def revoke(self,c,wait='10s'):
        k=self.key;c.execute("SELECT set_config('lock_timeout',%s,true)",(wait,));return c.execute('SELECT snapshot_v1.a13_revoke_provider(%s,%s,%s,1)',(k.tenant,k.subject,k.job_id)).fetchone()[0]
    def races(self,reserve):
        from concurrent.futures import ThreadPoolExecutor
        k=self.key;consent='snapshot_v1.a13_provider_consent'
        def waiting(n):
            end=time.monotonic()+2.5
            while time.monotonic()<end:
                with self.admin() as m:
                    if m.execute("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted").fetchone()[0]>=n:return True
                time.sleep(.03)
            return False
        with self.admin() as c,ThreadPoolExecutor(max_workers=2) as pool:
            before=self.nothing_held(c);c.commit()
            # Revocation first: the hold waits for it and then holds nothing.
            with self.db('a13_consent_approver') as r:
                self.expect('a13_race_revoked',self.revoke(r),True);late=pool.submit(reserve);self.expect('a13_race_hold_waits',(waiting(1),late.done()),(True,False))
            self.expect('a13_race_revoked_first_no_hold',(late.result(10),self.nothing_held(c)),('stopped',before));c.execute('DELETE FROM snapshot_v1.a13_consent_revocation');c.commit()
            # Authority ends while the hold waits for the allocation lock; a revocation waits behind it.
            c.execute('CREATE TEMP TABLE kept AS SELECT * FROM '+consent);c.commit()
            c.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,172017))',(k.tenant,));late=pool.submit(reserve);self.expect('a13_race_hold_waits_for_allocation',waiting(1),True)
            def behind():
                with self.db('a13_consent_approver') as r:return self.revoke(r)
            after=pool.submit(behind);self.expect('a13_race_revocation_waits_for_hold',(waiting(2),after.done()),(True,False))
            with self.admin() as m:m.execute('SET session_replication_role=replica');m.execute('UPDATE '+consent+' SET consent_until=1')
            c.commit();self.expect('a13_race_lost_while_waiting_no_hold',(late.result(10),after.result(10),self.nothing_held(c)),('stopped',True,before));c.commit()
            c.execute('SET session_replication_role=replica');c.execute('DELETE FROM snapshot_v1.a13_consent_revocation');c.execute('UPDATE '+consent+' t SET consent_until=k.consent_until FROM kept k WHERE (t.tenant_id,t.job_id)=(k.tenant_id,k.job_id)');c.execute('DROP TABLE kept');c.commit()
    def keep(self,consume):
        def kept(request,payload_sha):
            self.permit=consume(request,payload_sha);return self.permit
        return kept
    def after_tls(self,check):
        """The last check before the body, with the consent just taken back: first alone, then on an open TLS connection.
        DeepSeek allows one successful last check per attempt, so the open case comes last and is the one that counts."""
        def reverify(request,payload_sha):
            try:
                downstream(self.db,self.admin,self.expect,'a13_last_check',lambda:check(request,payload_sha),None)
                passed=self.open_tls(request,self.permit,check);self.expect('a13_last_check_open',passed==self.permit,True)
                self.expect('a13_last_check_repeated',check(request,payload_sha),None if FRESH else self.permit)
            except BaseException:
                # The transport turns every error into "not sent"; the reason must stay visible.
                import traceback;traceback.print_exc();raise
            return passed
        return reverify
    def open_tls(self,request,permit,check):
        """The real transport against a local server with the provider's name: connected, then revoked, no body."""
        import socket,ssl,threading
        from http.server import BaseHTTPRequestHandler,HTTPServer
        from internal.skills.openai_transport import OpenAIResponsesTransport
        if os.getenv('GITHUB_ACTIONS')!='true' or any(socket.gethostbyname(n)!='127.0.0.1' for n in ('api.openai.com','api.deepseek.com')):raise AssertionError('provider name must be local')
        seen={'handshakes':0,'bodies':0};context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(os.environ['GM_PROVIDER_CERT'],os.environ['GM_PROVIDER_KEY'])
        class Provider(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']));seen['bodies']+=1
                self.send_response(500);self.send_header('Content-Length','0');self.end_headers()
        class Server(HTTPServer):
            def get_request(self):
                raw,address=self.socket.accept();raw.settimeout(10);secure=context.wrap_socket(raw,server_side=True);seen['handshakes']+=1;return secure,address
            def handle_error(self,*_):pass
        server=Server(('127.0.0.1',443),Provider);threading.Thread(target=server.serve_forever,daemon=True).start()
        patched,ds._send=ds._send,REAL_SEND;answers=[]
        def send(revoke):
            seen.update(handshakes=0,bodies=0);asked=[];answers.clear()
            def last(req,sha):
                asked.append(sha)
                if len(asked)==(1 if FRESH else 2):
                    end=time.monotonic()+5
                    while not seen['handshakes'] and time.monotonic()<end:time.sleep(.01)
                    self.expect('a13_open_tls_'+('revoked' if revoke else 'kept')+'_connected_nothing_sent',dict(seen),{'handshakes':1,'bodies':0})
                    if revoke:
                        with self.db('a13_consent_approver') as c:self.expect('a13_open_tls_consent_taken_back',self.revoke(c),True)
                try:answers.append(check(req,sha));return answers[-1]
                except BaseException:
                    import traceback;traceback.print_exc();raise
            credential=lambda *_:'sk-synthetic-never-sent-a01'
            def unused(*_):raise AssertionError('no answer can be used')
            if FRESH:real=ds.DeepSeekStrategyTransport(lambda *_:permit,last,credential,unused,lambda body,model,config:ds.TokenCountEvidence(ds._sha(body),config,TOKENIZER,100),True,time.time)
            else:real=OpenAIResponsesTransport(consume_permit=lambda *_:permit,reverify_permit=last,token_count=lambda *_:100,resolve_credential=credential,verify_usage=unused,allowed_models=frozenset({request.model}),enabled=True)
            result=real(request).outcome,len(asked),seen['bodies'];return result
        try:
            self.expect('a13_open_tls_revoked_no_body',send(True),('NOT_SENT',1 if FRESH else 2,0))
            with self.admin() as c:c.execute('DELETE FROM snapshot_v1.a13_consent_revocation')
            self.expect('a13_open_tls_kept_consent_body_leaves',send(False),('UNKNOWN',1 if FRESH else 2,1));return answers[-1]
        finally:ds._send=patched;server.shutdown();server.server_close()
    def reserve(self,insert_grant):
        from internal.runtime.a13_atomic_hold import A13AtomicHold,A13HoldRequest
        k,a=self.key,self.a;expect=self.expect
        hold=A13AtomicHold(self.factory('a13_hold_writer'),expected_database=self.database);request=A13HoldRequest(k,a.scope_grant_id,a.scope_generation,self.sha,a.lease_until)
        reserve=lambda:hold.reserve(request,enabled=True).reason
        for name,kw in (('not_attested',{'attested':False}),('unknown_provider',{'provider':'other'}),('no_provider',{'provider':None}),('not_the_worker',{'worker':'other-worker'}),('not_the_customer',{'subject':k.worker_actor}),('past',{'until':-1}),('too_long',{'until':90000})):
            expect('a13_consent_'+name+'_refused',self.approve(**kw),False)
        expect('a13_consent_given',self.approve(),True);expect('a13_consent_not_replaced',self.approve(provider=self.other),False)
        expect('a13_no_approved_hold_no_reservation',reserve(),'stopped')
        with self.db('production_grant_issuer') as c:
            self.bind(c,k.tenant);c.execute('INSERT INTO snapshot_v1.a13_hold_approval VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',
                (k.tenant,k.subject,k.job_id,k.worker_actor,1,a.scope_grant_id,a.scope_generation,self.sha,authority_digest(a),a.reservation_id,1,self.period,a.model,self.config,self.ref,a.grant_expires_at,a.reservation_expires_at,a.lease_until))
        self.each('a13_hold_stopped_',reserve,'stopped',bound=False);self.early_ends(reserve);self.races(reserve)
        if EARLY:self.never_held(hold,request,reserve)
        def unbound():
            try:insert_grant()
            except Exception as exc:return getattr(exc,'sqlstate',None)
        expect('a13_grant_without_bound_hold_refused',unbound(),'42501')
        expect('a13_hold_disabled',hold.reserve(request,enabled=False).reason,'stopped')
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:expect('a13_hold_exactly_once',sorted(pool.map(lambda _:reserve(),range(2))),['replay','reserved'])
        with self.admin() as c:expect('a13_one_reservation_one_binding',c.execute('SELECT (SELECT count(*) FROM snapshot_v1.reservation WHERE tenant_id=%s AND request_key=%s),(SELECT count(*) FROM snapshot_v1.a13_hold_binding WHERE tenant_id=%s)',(k.tenant,a.reservation_id,k.tenant)).fetchone(),(1,1))
        self.unused(reserve)
    def never_held(self,hold,request,reserve):
        """An approved amount without a hold: open while its lease runs, then closed for good."""
        from concurrent.futures import ThreadPoolExecutor
        from dataclasses import replace
        from internal.runtime.a13_atomic_hold import A13UnusedHold,HoldKey
        k,a=self.key,self.a;expect=self.expect;adapter=A13UnusedHold(self.factory('a13_hold_releaser'),expected_database=self.database)
        ask=lambda job=k.job_id:adapter.release_many([(None,HoldKey(k.tenant,k.subject,job,k.lease_generation))],enabled=True)[0]
        expect('a13_no_hold_yet_is_not_final',(ask(),ask('job-without-approval')),('missing','missing'))
        for name,lease in (('shorter',a.lease_until-1),('longer',a.lease_until+1),('none',None)):expect('a13_lease_'+name+'_than_approved_refused',hold.reserve(replace(request,lease_until=lease),enabled=True).reason,'stopped')
        # A reservation that is done but not committed: the desk waits for it and cannot call it missing.
        with self.db('a13_hold_writer') as w,ThreadPoolExecutor(max_workers=1) as pool:
            made=w.execute('SELECT * FROM snapshot_v1.reserve_a13_operating(%s,%s,%s,%s,%s,%s,%s,%s,%s)',request._args()).fetchone();late=pool.submit(ask);time.sleep(.5);waits=not late.done();w.rollback()
            expect('a13_paused_reservation_blocks_the_answer',(made,waits,late.result(10)),(('reserved','HELD'),True,'missing'))
        with self.admin() as c:
            c.execute('SET session_replication_role=replica');c.execute('UPDATE snapshot_v1.a13_hold_approval SET lease_until=1');c.commit()
            expect('a13_never_held_is_closed',(ask(),ask()),('closed','closed'))
            # The clock is back before the end of the lease: the closed hold still cannot be made.
            c.execute('UPDATE snapshot_v1.a13_hold_approval SET lease_until=%s',(self.a.lease_until,));c.commit()
            expect('a13_late_reservation_refused_by_the_closing',(reserve(),ask(),c.execute('SELECT count(*) FROM snapshot_v1.reservation WHERE request_key=%s',(self.a.reservation_id,)).fetchone()[0]),('stopped','closed',0))
            c.execute('DELETE FROM snapshot_v1.a13_hold_closed');c.commit()
    def money(self,c):
        k=self.key;row=c.execute("SELECT held,settled FROM snapshot_v1.budget WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(k.tenant,self.period)).fetchone()
        return row+c.execute("SELECT o.state,(SELECT count(*) FROM snapshot_v1.budget_receipt r WHERE (r.tenant_id,r.request_key)=(o.tenant_id,o.request_key)),(SELECT count(*) FROM snapshot_v1.a13_hold_release) FROM snapshot_v1.outbox o WHERE o.tenant_id=%s AND o.request_key=%s",(k.tenant,self.a.reservation_id)).fetchone()
    def unused(self,reserve):
        """A hold that no worker claimed: given back once, and never after a claim."""
        from concurrent.futures import ThreadPoolExecutor
        from internal.runtime.a13_atomic_hold import A13UnusedHold,HoldKey
        k=self.key;expect=self.expect;adapter=A13UnusedHold(self.factory('a13_hold_releaser'),expected_database=self.database);only=HoldKey(k.tenant,k.subject,k.job_id,k.lease_generation);self.release=lambda:adapter.release_many([(None,only)],enabled=True)[0]
        def taken_back(c):c.execute('INSERT INTO snapshot_v1.a13_consent_revocation SELECT tenant_id,subject,job_id,generation FROM snapshot_v1.a13_provider_consent');c.commit()
        with self.admin() as c:
            c.execute('SET session_replication_role=replica');held=self.money(c);amount=c.execute('SELECT amount FROM snapshot_v1.a13_hold_approval').fetchone()[0];c.commit()
            given=(held[0]-amount,held[1],'SETTLED',1,1)
            def put_back():
                c.execute('DELETE FROM snapshot_v1.a13_hold_release');c.execute('DELETE FROM snapshot_v1.budget_receipt WHERE tenant_id=%s AND request_key=%s',(k.tenant,self.a.reservation_id));c.execute('DELETE FROM snapshot_v1.a13_consent_revocation')
                c.execute("UPDATE snapshot_v1.outbox SET state='HELD' WHERE tenant_id=%s AND request_key=%s",(k.tenant,self.a.reservation_id));c.execute("UPDATE snapshot_v1.budget SET held=%s,settled=%s WHERE tenant_id=%s AND kind='operating' AND period_start=%s AND currency='USD'",(*held[:2],k.tenant,self.period));c.commit()
                assert self.money(c)==held;c.commit()
            expect('a13_usable_hold_not_released',(self.release(),self.money(c)),('stopped',held));c.commit()
            expect('a13_release_disabled',adapter.release_many([(None,only)],enabled=False)[0],'stopped')
            with self.db('a13_hold_releaser') as r:
                try:r.execute("SELECT * FROM snapshot_v1.budget_apply(%s,%s,%s,'operating',%s,'USD',%s,'settle',true,NULL,NULL)",(k.tenant,k.subject,self.a.reservation_id,self.period,amount));code=None
                except Exception as exc:code=exc.sqlstate;r.rollback()
            expect('a13_releaser_has_no_budget_right',code,'42501')
            taken_back(c)
            expect('a13_revoked_hold_released_once',race(self.factory('a13_hold_releaser'),adapter,None,only),['released','replay'])
            expect('a13_released_money_exact',self.money(c),given);c.execute('DELETE FROM snapshot_v1.a13_consent_revocation');c.commit()
            expect('a13_released_hold_not_reused',(reserve(),self.money(c)),('conflict',given));c.commit();put_back()
            until=c.execute('SELECT lease_until FROM snapshot_v1.a13_hold_approval').fetchone()[0];c.execute('UPDATE snapshot_v1.a13_hold_approval SET lease_until=1');c.commit()
            expect('a13_lease_over_hold_released',(self.release(),self.money(c),c.execute('SELECT reason FROM snapshot_v1.a13_hold_release').fetchall()),('released',given,[('LEASE_OVER',)]));c.commit();put_back()
            c.execute('UPDATE snapshot_v1.a13_hold_approval SET lease_until=%s',(until,));c.commit();taken_back(c)
            c.execute("UPDATE snapshot_v1.outbox SET state='UNKNOWN_EXTERNAL' WHERE tenant_id=%s AND request_key=%s",(k.tenant,self.a.reservation_id));c.commit()
            expect('a13_unknown_send_not_released',(self.release(),self.money(c)),('claimed',held[:2]+('UNKNOWN_EXTERNAL',0,0)));c.commit();put_back();taken_back(c)
            # A claim that holds the job's lock and commits first wins; the release waits and gives nothing back.
            job='WHERE tenant_id=%s AND subject=%s AND request_key=%s';where=(k.tenant,k.subject,k.job_id);was=c.execute('SELECT state,generation FROM snapshot_v1.queue_job '+job,where).fetchone();c.commit()
            with ThreadPoolExecutor(max_workers=1) as pool:
                c.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,721204))",(k.tenant+':'+k.subject+':'+k.job_id,));c.execute("UPDATE snapshot_v1.queue_job SET state='RUNNING',generation=1,lease_owner=%s,lease_until=clock_timestamp()+interval '1 minute' "+job,(k.worker_actor,*where))
                late=pool.submit(self.release);time.sleep(.5);waits=not late.done();c.commit();expect('a13_claim_first_release_waits_and_refuses',(waits,late.result(10),self.money(c)),(True,'claimed',held));c.commit()
            c.execute('UPDATE snapshot_v1.queue_job SET state=%s,generation=%s,lease_owner=NULL,lease_until=NULL '+job,(*was,*where));c.commit();put_back()
            # The real programs take long and the approved lease of this fixture ends after 55 s: each half runs in one case.
            half={'first':self.desk_programs,'deepseek-first':self.programs}.get(os.environ['GM_CASE'])
            if half:half(c,held,given,taken_back,put_back)
    def process(self,step,plan=None,hold=None,extra=None,count=1,during=None,**env):
        k=self.key;a=self.a
        full={'step':'reserve','tenant':k.tenant,'subject':k.subject,'actor':k.worker_actor,'database':self.database,'job':k.job_id,'generation':1,'scopeGrant':a.scope_grant_id,'scopeGeneration':a.scope_generation,'roleJobSHA256':self.sha,'leaseUntil':a.lease_until} if step=='reserve' else release_plan(step,self.database,k,a.lease_until,hold)
        return run_program(self.admin,self.database,step,{**full,**(plan or {})},extra,count,during,env)
    def clocks(self):
        """The waiting itself, with clocks that move only here and no database."""
        from internal.runtime.a13_hold_launch import give_back,HoldUnavailable
        def run(give_up,answers=lambda i,at:'stopped',leases=(10**6,),jump=0):
            at={'wall':1000.0,'steady':50.0,'jump':jump};asked=[]
            def sleep(s):
                at['wall']+=s+at['jump'];at['steady']+=s;at['jump']=0
            def ask(some,left):
                asked.append((round(at['steady']-50),len(some)));return [answers(i,at['steady']-50) for i,_ in some]
            try:return give_back([(i,None,x) for i,x in enumerate(leases)],ask,give_up,lambda:at['wall'],lambda:at['steady'],sleep),asked,round(at['steady']-50)
            except HoldUnavailable as code:return str(code),asked
        expect=self.expect;polls=[(0,1),(60,1),(120,1)]
        expect('a13_clock_over_at_start_asks_nothing',(run(1000),run(999),run(1000+86401)),(('plan time',[]),)*3)
        expect('a13_clock_nothing_after_the_end',(run(1150),run(1120)),((['waiting'],polls,150),(['waiting'],polls[:2],120)))
        expect('a13_clock_set_back_adds_no_time',run(1150,jump=-3600),(['waiting'],polls,150))
        expect('a13_clock_set_forward_stops',run(1150,jump=86400),(['waiting'],polls[:1],60))
        expect('a13_clock_asks_when_the_lease_ends',run(1150,lambda i,at:'released' if at>10 else 'stopped',(1010,)),(['released'],[(0,1),(11,1)],11))
        expect('a13_clock_never_faster_than_five_seconds',run(1021,leases=(1001,)),(['waiting'],[(0,1),(5,1),(10,1),(20,1)],21))
        expect('a13_clock_one_round_for_all_holds',run(1150,lambda i,at:'claimed' if i==0 else 'unconfirmed' if i==1 and at<60 else 'stopped',(10**6,)*3),(['claimed','waiting','waiting'],[(0,3),(5,1),(15,1),(35,1),(60,1),(75,1),(120,2)],150))
        # A whole day, 50 holds, every lease and every lost answer at another moment: the minute marks, one lease end and four short pauses for each hold.
        day=run(1000+86400,lambda i,at:'unconfirmed' if (int(at)+i)%3 else 'stopped',tuple(1007+i*997 for i in range(50)))[1];times=[x for x,_ in day]
        expect('a13_clock_rounds_of_a_day_are_bounded',(1440<=len(day)<=1441+50*5,times==sorted(times),max(n for _,n in day)<=50),(True,True,True))
    def programs(self,c,held,given,taken_back,put_back):
        expect=self.expect;said=lambda code,text:(code,'a13 hold: '+text)
        expect('a13_program_disabled_by_default',self.process('reserve',SMARTON_A13_HOLD_STEP=''),said(78,'HOLD (disabled)'))
        expect('a13_program_ambient_key_refused',self.process('reserve',OPENAI_API_KEY='x'),said(78,'HOLD (ambient authority)'))
        expect('a13_program_other_step_plan_refused',self.process('release',plan={'step':'reserve','actor':'x'}),said(78,'HOLD (plan shape)'))
        expect('a13_program_extra_mount_refused',self.process('release',extra={'smarton-vault-master-fixture-v1':'x'*32}),said(78,'HOLD (secret inventory)'))
        expect('a13_program_reserve_replay',(self.process('reserve'),self.money(c)),(said(0,'reserve replay'),held));c.commit()
        expect('a13_program_release_step_name_checked',self.process('release',plan={'step':'reserve'}),said(78,'HOLD (plan step)'))
        expect('a13_program_release_refuses_unchecked_fields',self.process('release',hold={'actor':self.key.worker_actor}),said(78,'HOLD (plan shape)'))
        for field,value in (('actor','other-worker'),('scopeGrant','other-grant'),('roleJobSHA256','0'*64)):
            expect('a13_program_reserve_other_'+field,(self.process('reserve',plan={field:value}),self.money(c)),(said(78,'reserve stopped'),held));c.commit()
        def revoked_later(child):
            time.sleep(1.5)
            if child.poll() is not None:raise AssertionError('program did not wait')
            taken_back(c)
        expect('a13_program_waits_for_the_revocation',(self.process('release',hold={'leaseUntil':int(time.time())+4},plan={'giveUpAt':int(time.time())+15},during=revoked_later),self.money(c)),(said(0,'release released=1'),given));c.commit();put_back()
        expect('a13_program_usable_hold_kept',(self.process('release',plan={'giveUpAt':int(time.time())+3}),self.money(c)),(said(78,'release waiting=1'),held));c.commit()
        expect('a13_program_other_tenant_gets_nothing',(self.process('release',hold={'tenant':'other-tenant'}),self.money(c)),(said(78,'release missing=1'),held));c.commit()
        expect('a13_program_role_step_needs_a_role',self.process('release_role'),said(78,'HOLD (plan shape)'))
        expect('a13_program_role_step_never_a13',(self.process('release_role',hold={'role':'A01'}),self.money(c)),(said(78,'release_role missing=1'),held));c.commit()
        hold='WHERE tenant_id=%s AND request_key=%s';where=(self.key.tenant,self.a.reservation_id)
        # This hold could be given back at once, but the time of the plan is over.
        taken_back(c)
        for name,until in (('over',int(time.time())-1),('too_long',int(time.time())+90000)):expect('a13_program_plan_time_'+name,(self.process('release',plan={'giveUpAt':until}),self.money(c)),(said(78,'HOLD (plan time)'),held));c.commit()
        whole=release_plan('release',self.database,self.key,1)['holds'][0]
        expect('a13_program_repeated_hold_refused',(self.process('release',plan={'holds':[whole,whole]}),self.money(c)),(said(78,'HOLD (plan repeats a hold)'),held));c.commit()
        expect('a13_program_too_many_holds_refused',self.process('release',plan={'holds':[{**whole,'job':'job-'+str(i)} for i in range(51)]}),said(78,'HOLD (plan size)'))
        expect('a13_program_one_round_for_two_holds',(self.process('release',plan={'holds':[{**whole,'tenant':'other-tenant'},whole]}),self.money(c)),(said(78,'release released=1 missing=1'),given));c.commit();put_back()
        # The first hold is blocked until the time of the plan is over; the second one, which could be given back, is never begun.
        with self.admin() as other:
            taken_back(c);other.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,721204))",(self.key.tenant+':'+self.key.subject+':blocked-job',))
            began=time.monotonic();answer=self.process('release',plan={'giveUpAt':int(time.time())+3,'holds':[{**whole,'job':'blocked-job'},whole]})
            expect('a13_program_nothing_begins_after_the_deadline',(answer,self.money(c),time.monotonic()-began<5),(said(78,'release waiting=1 unconfirmed=1'),held,True));c.commit();put_back()
        # One round at a time in the whole database.
        with self.db('a13_hold_releaser') as r:
            taken_back(c);r.execute("SELECT pg_advisory_lock(hashtextextended('a13_hold_releaser',721205))");r.commit()
            expect('a13_program_other_round_running_asks_nothing',(self.process('release',plan={'giveUpAt':int(time.time())+3}),self.money(c)),(said(78,'release waiting=1'),held));c.commit();put_back()
            r.execute("SELECT pg_advisory_unlock_all()");r.commit()
        self.clocks()
        taken_back(c);c.execute("UPDATE snapshot_v1.outbox SET state='UNKNOWN_EXTERNAL' "+hold,where);c.commit()
        expect('a13_program_unknown_send_kept',(self.process('release'),self.money(c)),(said(78,'release claimed=1'),held[:2]+('UNKNOWN_EXTERNAL',0,0)));c.commit();put_back()
        # Killed while it waits for the job's lock: nothing is committed, and a new start finishes the work.
        taken_back(c);mine="FROM pg_stat_activity WHERE usename='a13_hold_releaser' AND datname=current_database()"
        def until(sql,want):
            end=time.monotonic()+10
            while c.execute('SELECT count(*) '+sql).fetchone()[0]!=want:
                c.commit() # one transaction keeps one picture of pg_stat_activity
                if time.monotonic()>end:raise AssertionError('process state')
                time.sleep(.05)
        before=c.execute('SELECT count(*) '+mine).fetchone()[0];c.commit()
        def kill(child):
            c.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,721204))",(self.key.tenant+':'+self.key.subject+':'+self.key.job_id,))
            # The program was started first; it either waits here or had not reached the lock yet.
            with self.admin() as see:
                see.autocommit=True;end=time.monotonic()+10
                while not see.execute("SELECT EXISTS(SELECT 1 "+mine+" AND wait_event_type='Lock')").fetchone()[0]:
                    if child.poll() is not None or time.monotonic()>end:raise AssertionError('program did not wait')
                    time.sleep(.05)
            child.kill();child.wait();c.commit();until(mine,before);c.commit()
        expect('a13_program_killed_gave_nothing',(self.process('release',during=kill),self.money(c)),((-9,''),held));c.commit()
        expect('a13_program_two_starts_release_once',(self.process('release',count=2),self.money(c)),([said(0,'release released=1'),said(0,'release replay=1')],given));c.commit()
        expect('a13_program_restart_replay',(self.process('release'),self.money(c)),(said(0,'release replay=1'),given));c.commit()
        expect('a13_program_reserve_after_revocation',(self.process('reserve'),self.money(c)),(said(78,'reserve stopped'),given));c.commit();put_back()
        lease=c.execute('SELECT lease_until FROM snapshot_v1.a13_hold_approval').fetchone()[0];c.execute('UPDATE snapshot_v1.a13_hold_approval SET lease_until=1');c.commit()
        expect('a13_program_lease_over_released',(self.process('release'),self.money(c)),(said(0,'release released=1'),given));c.commit();put_back()
        c.execute('UPDATE snapshot_v1.a13_hold_approval SET lease_until=%s',(lease,));c.commit()
    def desk_programs(self,c,held,given,taken_back,put_back):
        expect=self.expect;said=lambda code,text:(code,'a13 hold: '+text)
        expect('a13_desk_reserve_replay',(self.process('reserve'),self.money(c)),(said(0,'reserve replay'),held));c.commit()
        # The desk: the entry is older than the hold, survives a kill, and leaves only after the money is back.
        k=self.key;entry=[(None,(k.tenant,k.subject,k.job_id,1),self.a.lease_until)];desk={'step':'desk','database':self.database}
        expect('a13_desk_entry_written_by_reserve',desk_entries('a13'),entry)
        expect('a13_no_other_lease_for_the_same_hold',self.process('reserve',plan={'leaseUntil':self.a.lease_until-1}),said(78,'HOLD (desk entry differs)'))
        expect('a13_desk_killed_keeps_entry',(run_program(self.admin,self.database,'desk',desk,during=desk_until('a13','waiting',1,'kill')),desk_entries('a13'),self.money(c)),((-9,''),entry,held));c.commit();taken_back(c)
        expect('a13_desk_restart_released',(run_program(self.admin,self.database,'desk',desk,during=desk_until('a13','released',1,'terminate')),desk_entries('a13'),self.money(c)),(said(0,'desk stopped released=1 replay=0 settled=0 closed=0'),[],given));c.commit();put_back()
        self.desk_container(c,held,given,taken_back,put_back)
    def desk_container(self,c,held,given,taken_back,put_back):
        """The same programs in their own image, with the compose file of the proposal: a volume, one login, no way out."""
        import subprocess,tempfile
        import w07_service_harness as pg
        from pathlib import Path
        expect=self.expect;root=Path('/var/lib/smarton-hold-secrets');volume='smarton-hold-desk_holds-a13';k=self.key;a=self.a
        def sh(*x,ok=True):
            r=subprocess.run(x,text=True,capture_output=True,timeout=60,env={**os.environ,'SMARTON_HOLD_SECRETS':str(root)})
            if ok and r.returncode:raise AssertionError('container step '+' '.join(x[:6])+': '+r.stderr[-400:])
            return r
        compose=lambda *x,**y:sh('docker','compose','-f',str(pg.ROOT/'deploy/smarton/compose.hold-desk.yaml'),'--profile','hold-desk','--profile','hold-reserve',*x,**y)
        def login(role):
            pg.ROLES[role]=_h(role+str(time.time()))
            with self.admin() as x:x.execute('ALTER ROLE "'+role+'" PASSWORD \''+pg.ROLES[role]+"'")
            return f'host=smarton-db port=5432 dbname={self.database} user={role} password={pg.ROLES[role]} sslmode=verify-full sslrootcert=/run/secrets/smarton-db-ca.pem'
        reserve={'step':'reserve','tenant':k.tenant,'subject':k.subject,'actor':k.worker_actor,'database':self.database,'job':k.job_id,'generation':1,'scopeGrant':a.scope_grant_id,'scopeGeneration':a.scope_generation,'roleJobSHA256':self.sha,'leaseUntil':a.lease_until}
        files={'smarton-db-ca.pem':Path(os.environ['ROLE052_TEST_CA']).read_text(),'a13-reserve-plan':json.dumps(reserve),'a13-desk-plan':json.dumps({'step':'desk','database':self.database}),'role-desk-plan':'unused',
            'smarton-a13-hold-writer-dsn':login('a13_hold_writer'),'smarton-a13-hold-releaser-dsn':login('a13_hold_releaser'),'smarton-role-hold-releaser-dsn':'unused'}
        sh('sudo','install','-d','-m','0755',str(root))
        for name,text in files.items():
            with tempfile.NamedTemporaryFile('w') as f:f.write(text);f.flush();sh('sudo','install','-o','root','-g','65534','-m','0440',f.name,str(root/name))
        try:
            compose('up','--no-start','hold-desk','hold-reserve');sh('docker','network','connect','--alias','smarton-db','smarton-hold-desk_database','role055-pg16')
            place=sh('docker','volume','inspect',volume,'--format','{{.Mountpoint}}').stdout.strip();count=lambda:int(sh('sudo','sh','-c','ls '+place+' | grep -cE "^[a-f0-9]{64}[.]json$" || true').stdout)
            def until(**want):
                end=time.monotonic()+20
                while True:
                    r=sh('sudo','cat',place+'/metrics.json',ok=False);now=json.loads(r.stdout) if r.returncode==0 and r.stdout else {}
                    if all(now.get(x)==y for x,y in want.items()):return True
                    if time.monotonic()>end:raise AssertionError('container desk '+json.dumps(now)+compose('logs','hold-desk',ok=False).stdout[-300:])
                    time.sleep(.1)
            one=compose('run','--rm','hold-reserve',ok=False);expect('container_reserve_writes_entry',(one.returncode,one.stdout.strip(),count()),(0,'a13 hold: reserve replay',1))
            compose('up','-d','hold-desk');until(waiting=1,starts=1);box=compose('ps','-q','hold-desk').stdout.strip()
            see=json.loads(sh('docker','inspect',box).stdout)[0];h=see['HostConfig'];net=json.loads(sh('docker','network','inspect','smarton-hold-desk_database').stdout)[0]
            expect('container_closed',(see['Config']['User'],h['ReadonlyRootfs'],h['CapDrop'],h['SecurityOpt'],h['Memory'],h['PidsLimit'],h['PortBindings'] or {},h['Privileged'],list(see['NetworkSettings']['Networks']),net['Internal'],sorted(x['Destination'] for x in see['Mounts'] if x['RW'])),
                ('65534:65534',True,['ALL'],['no-new-privileges:true'],134217728,32,{},False,['smarton-hold-desk_database'],True,['/var/lib/smarton-holds/a13']))
            expect('container_no_secret_in_settings',any(pg.ROLES[r] in json.dumps(see) for r in ('a13_hold_writer','a13_hold_releaser')),False)
            other=compose('run','--rm','hold-desk',ok=False);expect('container_second_desk_refused',(other.returncode,other.stdout.strip()),(78,'a13 hold: HOLD (another desk runs)'))
            sh('sudo','tar','-C',place,'-cf',str(root/'copy.tar'),'.')
            # The process is killed from outside, not by Docker: the service starts again by itself and goes on.
            taken_back(c);sh('sudo','kill','-9',str(see['State']['Pid']));until(starts=2,released=1,waiting=0)
            expect('container_restarts_itself_and_gives_back_once',(json.loads(sh('docker','inspect',box).stdout)[0]['RestartCount'],count(),self.money(c)),(1,0,given));c.commit()
            compose('stop','hold-desk');expect('container_stops_cleanly',(json.loads(sh('docker','inspect',box).stdout)[0]['State']['ExitCode'],compose('logs','--no-log-prefix','hold-desk').stdout.strip()),(0,'a13 hold: desk stopped released=1 replay=0 settled=0 closed=0'))
            # The old copy is put back into an empty volume: the money was already given back and stays so.
            compose('rm','-f','hold-desk','hold-reserve');sh('docker','volume','rm',volume);compose('up','--no-start','hold-desk');sh('sudo','tar','-C',place,'-xpf',str(root/'copy.tar'));compose('start','hold-desk')
            until(replay=1,released=0,waiting=0);expect('container_old_copy_changes_no_money',(count(),self.money(c)),(0,given));c.commit()
        finally:
            sh('docker','network','disconnect','-f','smarton-hold-desk_database','role055-pg16',ok=False);compose('down','-v','--timeout','3',ok=False);sh('sudo','rm','-r',str(root))
        put_back()
    def after_claim(self,name,attempt=False):
        """The real claim is done: a consent taken back now stops the job but returns no money."""
        k=self.key
        with self.admin() as c:
            c.execute('SET session_replication_role=replica');c.execute('INSERT INTO snapshot_v1.a13_consent_revocation SELECT tenant_id,subject,job_id,generation FROM snapshot_v1.a13_provider_consent');before=self.money(c);c.commit()
            self.expect('a13_'+name+'_hold_not_released',(self.release(),self.money(c)),('claimed',before));c.commit()
            if attempt:
                job='WHERE tenant_id=%s AND subject=%s AND request_key=%s';where=(k.tenant,k.subject,k.job_id);was=c.execute('SELECT state,generation,lease_owner,lease_until FROM snapshot_v1.queue_job '+job,where).fetchone()
                c.execute("UPDATE snapshot_v1.queue_job SET state='PLANNED',generation=0,lease_owner=NULL,lease_until=NULL "+job,where);c.commit()
                self.expect('a13_'+name+'_attempt_alone_refuses',(self.release(),self.money(c)),('claimed',before));c.execute('UPDATE snapshot_v1.queue_job SET state=%s,generation=%s,lease_owner=%s,lease_until=%s '+job,(*was,*where))
            c.execute('DELETE FROM snapshot_v1.a13_consent_revocation');c.commit()
def authority_digest(a):
    from internal.skills.role_attempts import _digest
    return _digest(a)
def downstream(db,admin,expect,name,use,closed,sending=False,provider=True):
    """The customer takes the A13 consent back: this use is closed. The row is removed again."""
    if not EARLY:return
    with admin() as c:
        rows=c.execute('SELECT tenant_id,subject,job_id,generation FROM snapshot_v1.a13_provider_consent').fetchall();c.commit()
        assert len(rows)==1
        with db('a13_consent_approver') as r:expect(name+'_revoked',r.execute('SELECT snapshot_v1.a13_revoke_provider(%s,%s,%s,%s)',rows[0]).fetchone()[0],True)
        expect(name+'_closed',use(),closed);c.execute('DELETE FROM snapshot_v1.a13_consent_revocation');c.commit()
        if sending:
            c.execute('SET session_replication_role=replica');until=c.execute('SELECT consent_until FROM snapshot_v1.a13_provider_consent').fetchone()[0]
            c.execute('UPDATE snapshot_v1.a13_provider_consent SET consent_until=1');c.commit();expect(name+'_ended_closed',use(),closed)
            c.execute('UPDATE snapshot_v1.a13_provider_consent SET consent_until=%s',(until,));c.commit()
            # The receiving job keeps its own valid approval; only the A13 consent names the other provider.
            if not provider:return # an internal receipt; the receiving job has no provider yet
            if c.execute('SELECT count(*) FROM snapshot_v1.a13_result_consent').fetchone()[0]:
                for what,change in (('no_second_consent',"target_job='other-job'"),('second_consent_other_result',"output_sha256=repeat('0',64)"),('second_consent_other_model',"model='gpt-other-model'"),('second_consent_other_generation','target_generation=2'),('second_consent_ended','consent_until=1')):
                    c.execute('CREATE TEMP TABLE kept AS SELECT * FROM snapshot_v1.a13_result_consent');c.execute('UPDATE snapshot_v1.a13_result_consent SET '+change);c.commit()
                    expect(name+'_'+what+'_closed',use(),closed);c.execute('DELETE FROM snapshot_v1.a13_result_consent');c.execute('INSERT INTO snapshot_v1.a13_result_consent SELECT * FROM kept');c.execute('DROP TABLE kept');c.commit()
            else:
                was=c.execute('SELECT provider FROM snapshot_v1.a13_provider_consent').fetchone()[0];c.execute("UPDATE snapshot_v1.a13_provider_consent SET provider=CASE provider WHEN 'openai' THEN 'deepseek' ELSE 'openai' END");c.commit()
                expect(name+'_other_provider_closed',use(),closed);c.execute('UPDATE snapshot_v1.a13_provider_consent SET provider=%s',(was,));c.commit()
def second_consent(db,admin,expect,gm_job,model,hold,held):
    """A13 on OpenAI, the strategy job on DeepSeek: closed until the customer says so for this result and job."""
    if os.getenv('GM_CASE')!='deepseek-first':return
    with admin() as c:key=c.execute('SELECT c.tenant_id,c.subject,c.job_id,c.generation,l.output_sha256 FROM snapshot_v1.a13_provider_consent c JOIN snapshot_v1.a13_ga4_lineage l ON (l.tenant_id,l.subject,l.job_id,l.lease_generation)=(c.tenant_id,c.subject,c.job_id,c.generation)').fetchone()
    before=held();expect('a13_openai_consent_no_deepseek_strategy',(hold(),held()),('stopped',before))
    def approve(**kw):
        v=dict(tenant=key[0],subject=key[1],job=key[2],gen=key[3],digest=key[4],role='GM',target=gm_job,target_gen=1,model=model,until=3600,attested=True);v.update(kw)
        with db('a13_consent_approver') as c:return c.execute('SELECT snapshot_v1.a13_approve_result(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*[v[k] for k in ('tenant','subject','job','gen','digest','role','target','target_gen','model')],int(time.time())+v['until'],v['attested'])).fetchone()[0]
    for name,kw in (('not_attested',{'attested':False}),('unknown_model',{'model':'other-model'}),('no_model',{'model':None}),('unknown_role',{'role':'A02'}),('no_first_consent',{'job':'other-job'}),('past',{'until':-1}),('too_long',{'until':90000})):
        expect('a13_second_consent_'+name+'_refused',approve(**kw),False)
    expect('a13_second_consent_given_once',(approve(),approve()),(True,False))
def a13_revoked(db,expect,tenant,subject,jobid):
    if not EARLY:return
    with db('a13_consent_approver') as c:
        call=lambda s:c.execute('SELECT snapshot_v1.a13_revoke_provider(%s,%s,%s,1)',(tenant,s,jobid)).fetchone()[0]
        expect('a13_consent_revoked_once',(call('other'),call(subject),call(subject)),(False,True,False));c.rollback()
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
