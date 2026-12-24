"""The customer's one write: asking for a new strategy draft. First the database alone, then the page.

Every person here is a fixture. The request is only queued; no worker, provider or budget runs.
"""
import secrets,threading,time
import w07_service_harness as pg
from psycopg import sql
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.runtime.customer_strategy_request import CustomerStrategyRequest
from internal.runtime.customer_strategy_dispatch import CustomerStrategyDispatch,CustomerStrategyStart
ROLE='customer_strategy_requester';ASKER='Çam';LIMITS='customer_strategy_limit_admin'
def read(name):return (pg.ROOT/'internal/db'/name).read_text()
def fresh():return secrets.token_hex(24)

def install(shared,expect):
    with shared['admin']() as c:
        try:c.execute(read('customer_strategy_request_v1.proposal.sql'),prepare=False)
        except Exception as exc:expect('request_refused_without_its_login',exc.diag.message_primary,'customer strategy request prerequisites');c.rollback()
        else:raise AssertionError('installed without its login')
        for role in (ROLE,LIMITS):
            pg.ROLES[role]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.commit()
        # There, back and there again while nobody has asked yet.
        for name in ('','_down',''):c.execute(read('customer_strategy_request_v1'+name+'.proposal.sql'),prepare=False);c.commit()
    expect('limit_first_version',limit(shared),1)

def limit(shared,most=1,day=3,until='1 day',tenant=ASKER):
    with shared['factory'](LIMITS)() as c:n=c.execute('SELECT snapshot_v1.set_customer_strategy_limit(%s,%s,%s,clock_timestamp()+%s::interval)',(tenant,most,day,until)).fetchone()[0];c.commit();return n

def older(shared,minutes=10,hours=0,borrowed=None):
    """Test administrator only: the requests of the fixture customer were made earlier.
    While the customer program runs, the same database has the deployed name."""
    if borrowed:
        usual,pg.DB=pg.DB,borrowed
        try:return older(shared,minutes,hours)
        finally:pg.DB=usual
    with shared['admin']() as c:
        c.execute('SET session_replication_role=replica');by=str(minutes)+' minutes '+str(hours)+' hours'
        c.execute("UPDATE snapshot_v1.queue_job j SET created_at=created_at-%s::interval,deadline=deadline-%s::interval FROM snapshot_v1.customer_strategy_request r WHERE (r.tenant_id,r.subject,r.request_key)=(j.tenant_id,j.subject,j.request_key)",(by,by))
        c.execute("UPDATE snapshot_v1.customer_strategy_request SET requested_at=requested_at-%s::interval,valid_until=requested_at-%s::interval+interval '5 minutes'",(by,by));c.commit()

def rows(shared):
    with shared['admin']() as c:
        return c.execute("SELECT r.tenant_id,r.subject,coalesce(j.state,'WISH'),j.revision,j.generation,j.predecessor,j.producer,round(extract(epoch FROM j.deadline-j.created_at)),(SELECT count(*) FROM snapshot_v1.queue_event e WHERE (e.tenant_id,e.subject,e.request_key)=(j.tenant_id,j.subject,j.request_key)) FROM snapshot_v1.customer_strategy_request r LEFT JOIN snapshot_v1.queue_job j USING(tenant_id,subject,request_key) ORDER BY r.requested_at").fetchall()

def work(c,subject,key,state):
    """Test administrator only: queue work of one request in a given state."""
    c.execute('SET session_replication_role=replica');c.execute("INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,created_at,deadline) VALUES(%s,%s,%s,%s,clock_timestamp(),clock_timestamp()+interval '5 minutes')",(ASKER,subject,key,state));c.commit()

def everybody_else(shared):
    """The queue and the approved drafts of every other customer, row by row."""
    with shared['admin']() as c:
        return [c.execute('SELECT to_jsonb(x) FROM snapshot_v1.'+t+' x WHERE tenant_id<>%s ORDER BY to_jsonb(x)::text',(ASKER,)).fetchall() for t in ('queue_job','queue_event','queue_grant','membership','gm_customer_draft_projection')]

def counts(shared):
    """Everything a click must never touch: claims, money, artifacts."""
    with shared['admin']() as c:
        names=[x[0] for x in c.execute("SELECT relname FROM pg_class k JOIN pg_namespace n ON n.oid=k.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND relkind='r' AND relname NOT IN ('customer_strategy_request','customer_strategy_end','customer_strategy_limit','queue_job','queue_event','customer_session','oidc_challenge') AND relname NOT LIKE 'browser%' ORDER BY 1").fetchall()]
        spaces={x[0]:x[1] for x in c.execute("SELECT relname,nspname FROM pg_class k JOIN pg_namespace n ON n.oid=k.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND relkind='r'").fetchall()}
        return {x:c.execute(sql.SQL('SELECT count(*) FROM {}.{}').format(sql.Identifier(spaces[x]),sql.Identifier(x))).fetchone()[0] for x in names}

def waiting(shared,expect,ask,issue):
    """Two real sessions: something changes while the click waits for the customer's queue row."""
    admin,factory,subject=(shared[k] for k in ('admin','factory','subject'))
    grant="UPDATE snapshot_v1.queue_grant SET {} WHERE tenant_id='"+ASKER+"' AND subject=%s"
    def blocked(role,many=1):
        """Until that login really waits for a lock."""
        for _ in range(100):
            with admin() as w:
                if w.execute("SELECT count(*) FROM pg_stat_activity WHERE usename=%s AND wait_event_type='Lock'",(role,)).fetchone()[0]>=many:return
            time.sleep(.02)
        raise AssertionError(role+' does not wait')
    def start(use):
        got=[];t=threading.Thread(target=lambda:got.append(use()));t.start();return t,got
    def during(name,change,wanted,table,where,digest):
        with admin() as c:
            c.execute('SET session_replication_role=replica');c.execute('CREATE TEMP TABLE kept AS SELECT * FROM snapshot_v1.'+table+' WHERE '+where[0],where[1]);c.commit()
            c.execute(change,where[1]);t,got=start(lambda:ask(digest,fresh()));blocked(ROLE);c.commit();t.join()
            try:expect('request_'+name+'_while_waiting',(got,rows(shared)),([wanted],[]))
            finally:c.execute('DELETE FROM snapshot_v1.'+table+' WHERE '+where[0],where[1]);c.execute('INSERT INTO snapshot_v1.'+table+' SELECT * FROM kept');c.execute('DROP TABLE kept');c.commit()
    own=("tenant_id='"+ASKER+"' AND subject=%s",(subject,))
    during('right_taken_back',grant.format('active=false'),403,'queue_grant',own,issue(ASKER,subject))
    during('right_run_out',grant.format("expires_at=clock_timestamp()-interval '1 second'"),403,'queue_grant',own,issue(ASKER,subject))
    during('member_stopped',"UPDATE snapshot_v1.membership SET active=false WHERE tenant_id='"+ASKER+"' AND subject=%s",401,'membership',own,issue(ASKER,subject))
    d=issue(ASKER,subject);during('signed_out','UPDATE snapshot_v1.customer_session SET revoked_at=clock_timestamp() WHERE token_digest=%s',401,'customer_session',('token_digest=%s',(d,)),d)
    # The session ends by its own clock while the click waits.
    d=issue(ASKER,subject)
    with admin() as c,admin() as hold:
        c.execute('SET session_replication_role=replica');c.execute("UPDATE snapshot_v1.customer_session SET expires_at=clock_timestamp()+interval '1500 milliseconds' WHERE token_digest=%s",(d,));c.commit()
        hold.execute(grant.format('active=active'),(subject,));t,got=start(lambda:ask(d,fresh()));blocked(ROLE);time.sleep(1.6);hold.rollback();t.join()
    expect('request_session_time_over_while_waiting',(got,rows(shared)),([503],[]))

def limits(shared,expect,ask,issue):
    """What the owner allows one customer: all persons together, newest version only. Leaves no request behind."""
    import psycopg
    admin,factory,tenant,subject=(shared[k] for k in ('admin','factory','tenant','subject'));own="tenant_id='"+ASKER+"' AND subject="
    def clean():
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            for t in ('customer_strategy_end','queue_event','queue_job','customer_strategy_request'):c.execute('DELETE FROM snapshot_v1.'+t+" x WHERE tenant_id='"+ASKER+"'"+(' AND EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_request r WHERE (r.tenant_id,r.subject,r.request_key)=(x.tenant_id,x.subject,x.request_key))' if t!='customer_strategy_request' else ''))
            c.commit()
    with admin() as c:
        c.execute('SET session_replication_role=replica');from psycopg.types.json import Jsonb
        for t in ('membership','queue_grant'):expect('limit_second_person_'+t,c.execute('INSERT INTO snapshot_v1.'+t+' SELECT (jsonb_populate_record(x,%s)).* FROM snapshot_v1.'+t+' x WHERE '+own+'%s',(Jsonb({'subject':'second-person'}),subject)).rowcount,1)
        c.commit()
    one,two=issue(ASKER,subject),issue(ASKER,'second-person')
    def together():
        got=[];gate=threading.Barrier(2)
        def go(d):gate.wait();got.append(ask(d,fresh()))
        ts=[threading.Thread(target=go,args=(d,)) for d in (one,two)];[t.start() for t in ts];[t.join() for t in ts];return sorted(got)
    try:
        expect('limit_two_persons_share_one_open',together(),[202,429]);clean()
        limit(shared,2,3);expect('limit_two_open_allowed',(together(),ask(one,fresh()),ask(two,fresh())),([202,202],429,429))
        older(shared);expect('limit_third_of_the_day_is_shared',(ask(two,fresh()),),(202,));older(shared);expect('limit_day_reached_for_both',(ask(one,fresh()),ask(two,fresh())),(429,429))
        # An unknown end of the other person's work keeps its place, however old it is.
        with admin() as c:work(c,'second-person',c.execute("SELECT max(request_key) FROM snapshot_v1.customer_strategy_request WHERE subject='second-person'").fetchone()[0],'UNKNOWN_EXTERNAL')
        older(shared,0,48);limit(shared,1,10);expect('limit_unknown_end_of_another_person_counts',ask(one,fresh()),429);clean()
        limit(shared,0,3);expect('limit_zero_closes',ask(one,fresh()),403)
        limit(shared,1,3);last=limit(shared,1,3,'400 milliseconds');time.sleep(.6);expect('limit_ended_version_does_not_wake_the_older_one',(ask(one,fresh()),last>2),(403,True))
        with admin() as c:
            c.execute('SET session_replication_role=replica');c.execute('CREATE TEMP TABLE kept AS SELECT * FROM snapshot_v1.customer_strategy_limit');c.execute('DELETE FROM snapshot_v1.customer_strategy_limit');c.commit()
            limit(shared,1,3,tenant='somebody-else');expect('limit_missing_or_of_another_customer',ask(one,fresh()),403)
            c.execute('DELETE FROM snapshot_v1.customer_strategy_limit');c.execute('INSERT INTO snapshot_v1.customer_strategy_limit SELECT * FROM kept');c.execute('DROP TABLE kept');c.commit()
        # The owner closes it while a click waits.
        limit(shared,1,3)
        with factory(LIMITS)() as c:
            c.execute("SELECT snapshot_v1.set_customer_strategy_limit(%s,0,0,clock_timestamp()+interval '1 day')",(ASKER,));got=[];t=threading.Thread(target=lambda:got.append(ask(one,fresh())));t.start()
            for _ in range(100):
                with admin() as w:
                    if w.execute("SELECT count(*) FROM pg_stat_activity WHERE usename=%s AND wait_event_type='Lock' AND wait_event='advisory'",(ROLE,)).fetchone()[0]:break
                time.sleep(.02)
            else:raise AssertionError('the click does not wait for the limit')
            c.commit();t.join()
        expect('limit_closed_while_waiting',(got,rows(shared)),([403],[]))
        for name,values in (('four_open',(4,3,'1 day')),('eleven_a_day',(1,11,'1 day')),('negative',(-1,3,'1 day')),('over_90_days',(1,3,'91 days')),('already_over',(1,3,'-1 second'))):
            try:limit(shared,*values);raise AssertionError(name)
            except psycopg.errors.CheckViolation:expect('limit_refused_'+name,True,True)
        for role,q in ((LIMITS,"INSERT INTO snapshot_v1.customer_strategy_limit(tenant_id,version,max_open,max_day,valid_until) VALUES('x',1,1,1,clock_timestamp()+interval '1 day')"),(LIMITS,'SELECT * FROM snapshot_v1.customer_strategy_request'),(LIMITS,"SELECT snapshot_v1.request_customer_strategy('x','y')"),(ROLE,"SELECT snapshot_v1.set_customer_strategy_limit('x',1,1,clock_timestamp()+interval '1 day')"),(ROLE,'SELECT * FROM snapshot_v1.customer_strategy_limit')):
            with factory(role)() as c:
                try:c.execute(q);raise AssertionError(q)
                except psycopg.errors.InsufficientPrivilege:expect('limit_denied_'+role.rsplit('_',1)[1]+'_'+q.split('(')[0].split('.')[-1],True,True)
                c.rollback()
    finally:
        clean()
        with admin() as c:
            c.execute('SET session_replication_role=replica')
            for t in ('customer_session','queue_grant','membership'):c.execute('DELETE FROM snapshot_v1.'+t+" WHERE tenant_id=%s AND subject='second-person'",(ASKER,))
            c.commit()
    limit(shared);expect('limit_left_no_request',rows(shared),[])

DISPATCHER='customer_strategy_dispatcher';STARTER='customer_strategy_starter'
def dispatch(shared,expect):
    """What becomes of a queued request; all requests of the fixture are long over at this point."""
    factory,admin,tenant,subject=(shared[k] for k in ('factory','admin','tenant','subject'))
    def refused(name,file,message):
        with admin() as c:
            try:c.execute(read(file),prepare=False)
            except Exception as exc:expect('dispatch_'+name,exc.diag.message_primary,message);c.rollback()
            else:raise AssertionError(name)
    up,down='customer_strategy_dispatch_v1.proposal.sql','customer_strategy_dispatch_v1_down.proposal.sql'
    refused('needs_its_login',up,'customer strategy dispatch prerequisites')
    with admin() as c:
        for role in (DISPATCHER,STARTER):
            pg.ROLES[role]='fixture_'+secrets.token_hex(24)
            c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        c.commit()
        shape=lambda:shape_of(c)
        was=shape();c.commit();c.execute(read(up),prepare=False);c.commit();c.execute(read(down),prepare=False);c.commit();expect('dispatch_there_and_back',shape(),was);c.commit();c.execute(read(up),prepare=False);c.commit()
    one=lambda t=ASKER,s=subject:CustomerStrategyDispatch(factory(DISPATCHER),expected_database=pg.DB,tenant=t,subject=s)
    mine=one();expect('dispatch_login_has_one_function_only',mine.ready(),True)
    with admin() as c:c.execute('GRANT SELECT ON snapshot_v1.queue_job TO '+DISPATCHER);c.commit()
    expect('dispatch_closed_with_another_right',(mine.ready(),mine.round()),(False,('UNCLEAR',None)))
    with admin() as c:c.execute('REVOKE SELECT ON snapshot_v1.queue_job FROM '+DISPATCHER);c.commit()
    quiet=counts(shared);others=everybody_else(shared);old=[r for r in rows(shared)];expect('dispatch_four_old_requests',[r[2] for r in old],['WISH']*4)
    # Work nobody asked for through the page is not seen, even when it has run out.
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute("INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,created_at,deadline) VALUES(%s,%s,'operator-work',clock_timestamp()-interval '3 days',clock_timestamp()-interval '2 days')",(ASKER,subject))
        c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,'operator-work',0,'PLANNED')",(ASKER,subject));c.commit()
    expect('dispatch_other_customer_has_none',(one(tenant).round(),one(ASKER,'nobody').round()),(('NONE',None),('NONE',None)))
    # The connection breaks before the commit: nothing happened, the next round does it once.
    with factory(DISPATCHER)() as c:broken=c.execute('SELECT * FROM snapshot_v1.step_customer_strategy(%s,%s)',(ASKER,subject)).fetchall();c.rollback()
    expect('dispatch_broken_step_changed_nothing',(broken[0][0],[r[2] for r in rows(shared)]),('EXPIRED',['WISH']*4))
    got=[];gate=threading.Barrier(2)
    def go():gate.wait();got.append(mine.round())
    both=[threading.Thread(target=go) for _ in range(2)];[t.start() for t in both];[t.join() for t in both]
    expect('dispatch_two_at_once_two_different',([x[0] for x in got],len({x[1] for x in got})),(['EXPIRED']*2,2))
    expect('dispatch_the_rest',[mine.round()[0] for _ in range(4)],['EXPIRED','EXPIRED','NONE','NONE'])
    def ends():
        with admin() as c:return c.execute("SELECT j.state,j.revision,j.generation,e.reason,(SELECT string_agg(v.state,',' ORDER BY v.revision) FROM snapshot_v1.queue_event v WHERE (v.tenant_id,v.subject,v.request_key)=(j.tenant_id,j.subject,j.request_key)) FROM snapshot_v1.customer_strategy_end e LEFT JOIN snapshot_v1.queue_job j USING(tenant_id,subject,request_key) ORDER BY e.ended_at").fetchall()
    expect('dispatch_closed_as_expired',ends(),[(None,None,None,'EXPIRED',None)]*4)
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    api=CustomerStrategyRequest(factory(ROLE),expected_database=pg.DB);digest=_digest(authority.issue(VerifiedIdentity(ASKER,subject,True)))
    def click():k=fresh();return api.ask(digest,k).status,k
    told=lambda d=digest:(lambda r:(r.status,r.body.get('state')))(api.status(d))
    expect('state_after_the_step_closed_it',told(),(200,'EXPIRED'))
    expect('state_is_only_for_the_person_who_asked',(told(_digest(authority.issue(VerifiedIdentity(tenant,subject,True)))),told(b'x'*32),told(None)),((200,'NONE'),(401,None),(401,None)))
    status,key=click();expect('dispatch_new_request_waits',(status,mine.round(),mine.round()),(202,('WAITING',key),('WAITING',key)));expect('state_wish',told(),(200,'QUEUED'))
    begin=lambda k,t=ASKER,s=subject:CustomerStrategyStart(factory(STARTER),expected_database=pg.DB,tenant=t,subject=s).start(k)
    expect('start_login_has_one_function_only',CustomerStrategyStart(factory(STARTER),expected_database=pg.DB,tenant=ASKER,subject=subject).ready(),True)
    with admin() as c:ended=c.execute('SELECT request_key FROM snapshot_v1.customer_strategy_end LIMIT 1').fetchone()[0]
    expect('start_refused',(begin(fresh()),begin('operator-work'),begin(ended),begin(key,tenant),begin(key,ASKER,'nobody'),rows(shared)[-1][2]),('REFUSED',)*5+('WISH',))
    got=[];gate=threading.Barrier(2)
    def both_start():gate.wait();got.append(begin(key))
    both=[threading.Thread(target=both_start) for _ in range(2)];[t.start() for t in both];[t.join() for t in both]
    expect('start_two_at_once_one_job',(sorted(got),rows(shared)[-1],begin(key),mine.round()),(['ALREADY','STARTED'],(ASKER,subject,'PLANNED',0,0,None,None,300,1),'ALREADY',('STARTED',key)))
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute('CREATE TEMP TABLE kept AS SELECT * FROM snapshot_v1.queue_job WHERE request_key=%s',(key,))
        now=",created_at=clock_timestamp()-interval '1 minute',deadline=clock_timestamp()+interval '4 minutes'";past=",created_at=clock_timestamp()-interval '9 minutes',deadline=clock_timestamp()-interval '4 minutes'"
        for state,extra,wanted in (('PLANNED',now,'QUEUED'),('PLANNED',past,'EXPIRED'),('RUNNING',now+",generation=1,lease_owner='w',lease_until=clock_timestamp()+interval '1 minute'",'WORKING'),('RUNNING',past+",generation=1,lease_owner='w',lease_until=clock_timestamp()-interval '5 minutes'",'UNKNOWN'),
            ('RETRY_WAIT',now+',generation=1,retry_at=deadline','WORKING'),('RETRY_WAIT',past+',generation=1,retry_at=deadline','UNKNOWN'),('REVIEW_PENDING',now+",generation=1,producer='w',draft_sha256=repeat('a',64)",'REVIEW'),('REVIEW_PENDING',past+",generation=1,producer='w',draft_sha256=repeat('a',64)",'EXPIRED'),
            ('ACCEPTED',now+",generation=1,producer='w',reviewer='r',draft_sha256=repeat('a',64)",'READY'),('FAILED',now,'FAILED'),('UNKNOWN_EXTERNAL',now+',generation=1','UNKNOWN')):
            c.execute('DELETE FROM snapshot_v1.queue_job WHERE request_key=%s',(key,));c.execute('INSERT INTO snapshot_v1.queue_job SELECT * FROM kept')
            c.execute('UPDATE snapshot_v1.queue_job SET state=%s'+extra+' WHERE request_key=%s',(state,key));c.commit()
            expect('state_'+state.lower()+('_over' if extra.startswith(past) else ''),told(),(200,wanted));c.commit()
        c.execute('DELETE FROM snapshot_v1.queue_job WHERE request_key=%s',(key,));c.execute('INSERT INTO snapshot_v1.queue_job SELECT * FROM kept');c.execute('DROP TABLE kept')
        for name,change,back in (('member_stopped','UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s','UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject=%s'),('right_ended','UPDATE snapshot_v1.queue_grant SET active=false WHERE tenant_id=%s AND subject=%s','UPDATE snapshot_v1.queue_grant SET active=true WHERE tenant_id=%s AND subject=%s')):
            c.execute(change,(ASKER,subject));c.commit()
            try:expect('state_when_'+name,told(),(401,None) if name=='member_stopped' else (200,'QUEUED'))
            finally:c.execute(back,(ASKER,subject));c.commit()
        c.execute("UPDATE snapshot_v1.recovery_control SET state='QUARANTINED',quarantined_at=clock_timestamp()");c.commit()
        try:expect('state_closed_during_recovery',told(),(401,None))
        finally:c.execute("UPDATE snapshot_v1.recovery_control SET state='OPEN',quarantined_at=NULL");c.commit()
    with admin() as c:
        # A copied approval of the finished fixture draft, renamed to this request; only the test administrator can do this.
        c.execute('SET session_replication_role=replica');future=int(time.time())+300
        new={'tenant_id':ASKER,'subject':subject,'job_id':key,'generation':1,'reservation_id':'dispatch-fixture','grant_expiry':future,'reservation_expiry':future,'lease_until':future,'scope_id':'dispatch-fixture'}
        from psycopg.types.json import Jsonb
        for table in ('gm_hold_approval','gm_hold_binding'):expect('dispatch_copied_'+table,c.execute('INSERT INTO snapshot_v1.'+table+' SELECT (jsonb_populate_record(x,%s)).* FROM snapshot_v1.'+table+' x WHERE tenant_id=%s LIMIT 1',(Jsonb(new),tenant)).rowcount,1);c.commit()
        expect('dispatch_approved_work_is_ready',(mine.round(),mine.round()),(('READY',key),)*2)
        c.execute("UPDATE snapshot_v1.gm_hold_approval SET lease_until=1 WHERE job_id=%s",(key,));c.commit();expect('dispatch_old_approval_is_not_ready',mine.round(),('STARTED',key))
        for state in ('RUNNING','UNKNOWN_EXTERNAL'):
            lease=",lease_owner='w',lease_until=deadline" if state=='RUNNING' else ',lease_owner=NULL,lease_until=NULL'
            c.execute('UPDATE snapshot_v1.queue_job SET state=%s,generation=1'+lease+' WHERE request_key=%s',(state,key));c.commit();expect('dispatch_'+state.lower()+'_is_left_alone',(mine.round(),mine.round()[0],c.execute('SELECT state FROM snapshot_v1.queue_job WHERE request_key=%s',(key,)).fetchone()),(('UNKNOWN' if state=='UNKNOWN_EXTERNAL' else 'WORKING',key),'UNKNOWN' if state=='UNKNOWN_EXTERNAL' else 'WORKING',(state,)));c.commit()
        expect('dispatch_unknown_blocks_a_new_click',click()[0],429)
        c.execute("UPDATE snapshot_v1.queue_job SET state='PLANNED',generation=0,lease_owner=NULL,lease_until=NULL WHERE request_key=%s",(key,));c.execute('DELETE FROM snapshot_v1.gm_hold_binding WHERE job_id=%s',(key,));c.execute('DELETE FROM snapshot_v1.gm_hold_approval WHERE job_id=%s',(key,))
        c.execute("UPDATE snapshot_v1.queue_grant SET active=false WHERE tenant_id=%s AND subject=%s",(ASKER,subject));c.commit()
        try:expect('dispatch_right_taken_back_ends_it',(mine.round(),mine.round(),ends()[-1][3]),(('RIGHT_ENDED',key),('NONE',None),'RIGHT_ENDED'));expect('state_right_ended',told(),(200,'RIGHT_ENDED'))
        finally:c.execute("UPDATE snapshot_v1.queue_grant SET active=true WHERE tenant_id=%s AND subject=%s",(ASKER,subject));c.commit()
        expect('dispatch_ended_request_makes_room_and_is_not_reused',(api.ask(digest,key).status,begin(key)),(409,'REFUSED'));status,second=click()
        # A wish whose right ends is refused by the start and ended by the step.
        c.execute("UPDATE snapshot_v1.queue_grant SET active=false WHERE tenant_id=%s AND subject=%s",(ASKER,subject));c.commit()
        try:expect('wish_right_taken_back',(status,begin(second),mine.round(),told(),begin(second)),(202,'REFUSED',('RIGHT_ENDED',second),(200,'RIGHT_ENDED'),'REFUSED'))
        finally:c.execute("UPDATE snapshot_v1.queue_grant SET active=true WHERE tenant_id=%s AND subject=%s",(ASKER,subject));c.commit()
        # Started, but nobody took it in its five minutes.
        status,third=click();expect('start_third',(status,begin(third)),(202,'STARTED'));c.execute("UPDATE snapshot_v1.queue_job SET created_at=created_at-interval '9 minutes',deadline=deadline-interval '9 minutes' WHERE request_key=%s",(third,));c.commit()
        expect('started_work_expires',(mine.round(),mine.round(),ends()[-1],begin(third)),(('EXPIRED',third),('NONE',None),('FAILED',1,0,'EXPIRED','PLANNED,FAILED'),'REFUSED'))
        expect('dispatch_operator_work_untouched',c.execute("SELECT state,revision FROM snapshot_v1.queue_job WHERE request_key='operator-work'").fetchone(),('PLANNED',0));c.commit()
    expect('dispatch_no_claim_money_or_artifact',{k:(quiet[k],v) for k,v in counts(shared).items() if v!=quiet[k]},{});expect('dispatch_other_customers_same',everybody_else(shared)==others,True)
    import psycopg
    for i,q in enumerate(('SELECT * FROM snapshot_v1.customer_strategy_end','SELECT * FROM snapshot_v1.customer_strategy_request',"UPDATE snapshot_v1.queue_job SET state='FAILED'","SELECT snapshot_v1.request_customer_strategy('x','y')")):
        with factory(DISPATCHER)() as c:
            try:c.execute(q);raise AssertionError(q)
            except psycopg.errors.InsufficientPrivilege:expect('dispatch_direct_'+str(i)+'_denied',True,True)
            c.rollback()
    for i,q in enumerate(('SELECT * FROM snapshot_v1.customer_strategy_request',"INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,deadline) VALUES('x','y','z',clock_timestamp())","SELECT * FROM snapshot_v1.step_customer_strategy('x','y')")):
        with factory(STARTER)() as c:
            try:c.execute(q);raise AssertionError(q)
            except psycopg.errors.InsufficientPrivilege:expect('start_direct_'+str(i)+'_denied',True,True)
            c.rollback()
    for _ in range(50):
        with admin() as c:left=c.execute('SELECT count(*) FROM pg_stat_activity WHERE usename=ANY(%s)',([DISPATCHER,STARTER],)).fetchone()[0]
        if not left:break
        time.sleep(.1)
    refused('must_leave_first','customer_strategy_request_v1_down.proposal.sql','customer strategy dispatch is still installed')
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute("DELETE FROM snapshot_v1.queue_event WHERE request_key='operator-work'");c.execute("DELETE FROM snapshot_v1.queue_job WHERE request_key='operator-work'")
        c.execute('RESET session_replication_role');c.commit();c.execute(read(down),prepare=False);c.commit();expect('dispatch_down_same_shape',shape_of(c),was);expect('dispatch_down_keeps_the_reasons',c.execute('SELECT count(*) FROM snapshot_v1.customer_strategy_end').fetchone(),(7,));c.commit()
    older(shared)

def shape_of(c):
    return c.execute("SELECT (SELECT encode(sha256(convert_to(string_agg(x::text,'' ORDER BY x.tablename,x.policyname),'UTF8')),'hex') FROM pg_policies x WHERE x.schemaname='snapshot_v1'),(SELECT count(*) FROM pg_proc WHERE pronamespace='snapshot_v1'::regnamespace),(SELECT count(*) FROM pg_class WHERE relnamespace='snapshot_v1'::regnamespace)").fetchone()

def database(shared,expect):
    factory,admin,tenant,subject=(shared[k] for k in ('factory','admin','tenant','subject'))
    from customer_strategy_recovery_race import verify as verify_recovery_race
    verify_recovery_race(ASKER,subject,expect)
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    issue=lambda t,s:_digest(authority.issue(VerifiedIdentity(t,s,True)))
    api=CustomerStrategyRequest(factory(ROLE),expected_database=pg.DB);ask=lambda d,k:api.ask(d,k).status
    expect('request_login_has_its_two_functions_only',api.ready(),True)
    for grant,back in (('GRANT SELECT ON snapshot_v1.queue_job TO '+ROLE,'REVOKE SELECT ON snapshot_v1.queue_job FROM '+ROLE),('GRANT queue_runtime TO '+ROLE,'REVOKE queue_runtime FROM '+ROLE),('GRANT EXECUTE ON FUNCTION snapshot_v1.read_customer_strategy_request(bytea) TO queue_runtime','REVOKE EXECUTE ON FUNCTION snapshot_v1.read_customer_strategy_request(bytea) FROM queue_runtime'),('GRANT EXECUTE ON FUNCTION snapshot_v1.request_customer_strategy(bytea,text) TO queue_runtime','REVOKE EXECUTE ON FUNCTION snapshot_v1.request_customer_strategy(bytea,text) FROM queue_runtime')):
        with admin() as c:c.execute(grant);c.commit()
        expect('request_not_ready_after_'+grant[6:12].strip(),(api.ready(),ask(issue(ASKER,subject),fresh())),(False,503))
        with admin() as c:c.execute(back);c.commit()
    with admin() as c:
        text=c.execute("SELECT pg_get_functiondef('snapshot_v1.request_customer_strategy(bytea,text)'::regprocedure)").fetchone()[0];assert text.count('>=l.max_day THEN')==1
        c.execute(text.replace('>=l.max_day THEN','>=9 THEN'),prepare=False);c.commit()
        try:expect('request_not_ready_with_another_body',(api.ready(),ask(issue(ASKER,subject),fresh())),(False,503))
        finally:c.execute(text,prepare=False);c.commit()
    expect('request_ready_again',api.ready(),True)
    before=counts(shared);mine=issue(ASKER,subject)
    for name,digest,key,wanted in (('unknown_session',b'x'*32,fresh(),401),('no_session',None,fresh(),401),('no_queue_right',issue(tenant,'Other'),fresh(),403),('short_key',mine,'a'*47,400),('upper_key',mine,'A'*48,400),('no_key',mine,None,400)):
        expect('request_'+name,ask(digest,key),wanted)
    # Another login that knows the function gets nothing, even with a good session.
    import psycopg
    with factory('gm_customer_draft_reader')() as c:
        try:c.execute('SELECT snapshot_v1.request_customer_strategy(%s,%s)',(mine,fresh()));raise AssertionError('other login')
        except psycopg.errors.InsufficientPrivilege:expect('request_other_login_refused',True,True)
        c.rollback()
    def changed(name,table,change,wanted,where="tenant_id='"+ASKER+"' AND subject=%s"):
        with admin() as c:
            c.execute('SET session_replication_role=replica');c.execute('CREATE TEMP TABLE kept AS SELECT * FROM snapshot_v1.'+table+' WHERE '+where,(subject,));c.execute('UPDATE snapshot_v1.'+table+' SET '+change+' WHERE '+where,(subject,));c.commit()
            try:expect('request_'+name,ask(mine,fresh()),wanted)
            finally:c.execute('DELETE FROM snapshot_v1.'+table+' WHERE '+where,(subject,));c.execute('INSERT INTO snapshot_v1.'+table+' SELECT * FROM kept');c.execute('DROP TABLE kept');c.commit()
    changed('member_not_active','membership','active=false',401);changed('owner_side_role','membership',"member_role='artifact_evidence'",401)
    changed('queue_right_taken_back','queue_grant','active=false',403);changed('queue_right_run_out','queue_grant',"expires_at=clock_timestamp()-interval '1 second'",403)
    changed('session_run_out','customer_session',"issued_at=issued_at-interval '20 minutes',expires_at=expires_at-interval '20 minutes'",401);changed('session_revoked','customer_session','revoked_at=clock_timestamp()',401)
    with admin() as c:
        c.execute('SET session_replication_role=replica');was=c.execute('SELECT state FROM snapshot_v1.recovery_control').fetchone()[0];c.execute("UPDATE snapshot_v1.recovery_control SET state='QUARANTINED',quarantined_at=clock_timestamp()");c.commit()
        try:expect('request_closed_during_recovery',(was,ask(mine,fresh())),('OPEN',401))
        finally:c.execute('UPDATE snapshot_v1.recovery_control SET state=%s,quarantined_at=NULL',(was,));c.commit()
    waiting(shared,expect,ask,issue);limits(shared,expect,ask,issue)
    expect('request_refusals_left_nothing',rows(shared),[])
    # Two clicks at the same moment, each with its own key: one is queued.
    with admin() as c:nothing=[c.execute('SELECT (SELECT count(*) FROM snapshot_v1.queue_job)+(SELECT count(*) FROM snapshot_v1.queue_event)').fetchone()[0]]
    got=[];gate=threading.Barrier(2);keys=[fresh(),fresh()]
    def click(key):gate.wait();got.append((ask(mine,key),key))
    both=[threading.Thread(target=click,args=(k,)) for k in keys];[t.start() for t in both];[t.join() for t in both]
    expect('request_two_clicks_one_queued',sorted(x[0] for x in got),[202,429]);first=next(k for s,k in got if s==202)
    with admin() as c:queued=[c.execute('SELECT (SELECT count(*) FROM snapshot_v1.queue_job)+(SELECT count(*) FROM snapshot_v1.queue_event)').fetchone()[0]]
    expect('request_creates_no_queue_work',(rows(shared),queued),([(ASKER,subject,'WISH',None,None,None,None,None,0)],nothing))
    expect('request_same_key_again',(ask(mine,first),ask(issue(ASKER,subject),first)),(409,409));expect('request_one_open_at_a_time',ask(mine,fresh()),429)
    with admin() as c:taken=c.execute('SELECT request_key FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s LIMIT 1',(tenant,subject)).fetchone()[0]
    expect('request_other_customers_key_says_nothing',ask(mine,taken),400 if len(taken)!=48 else 429)
    older(shared);expect('request_second_after_the_first_ended',ask(mine,fresh()),202);older(shared);expect('request_third',ask(mine,fresh()),202);older(shared)
    expect('request_fourth_in_a_day',ask(mine,fresh()),429);older(shared,0,24);expect('request_next_day',ask(mine,fresh()),202)
    # The end of an earlier request is unknown: nothing new until somebody has looked.
    with admin() as c:
        work(c,subject,first,'UNKNOWN_EXTERNAL')
    older(shared,0,48);expect('request_waits_for_an_unknown_end',ask(mine,fresh()),429)
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute("DELETE FROM snapshot_v1.queue_job WHERE request_key=%s",(first,));c.commit()
    expect('request_no_claim_money_or_artifact',{k:(before[k],v) for k,v in counts(shared).items() if v!=before[k]},{})
    with admin() as c:
        try:c.execute(read('customer_strategy_request_v1_down.proposal.sql'),prepare=False)
        except Exception as exc:expect('request_down_keeps_the_record',exc.diag.message_primary,'customer strategy requests are recorded');c.rollback()
        else:raise AssertionError('record lost')
    expect('request_works_after_refused_down',(len(rows(shared)),api.ready()),(4,True))

def remove(shared,expect):
    with shared['admin']() as c:
        c.execute('SET session_replication_role=replica')
        c.execute('DELETE FROM snapshot_v1.queue_event e USING snapshot_v1.customer_strategy_request r WHERE (r.tenant_id,r.subject,r.request_key)=(e.tenant_id,e.subject,e.request_key)')
        c.execute('DELETE FROM snapshot_v1.queue_job j USING snapshot_v1.customer_strategy_request r WHERE (r.tenant_id,r.subject,r.request_key)=(j.tenant_id,j.subject,j.request_key)')
        c.execute('DELETE FROM snapshot_v1.customer_strategy_end');c.execute('DELETE FROM snapshot_v1.customer_strategy_request');c.execute('RESET session_replication_role');c.commit()
        try:c.execute(read('customer_strategy_request_v1_down.proposal.sql'),prepare=False)
        except Exception as exc:expect('request_down_keeps_the_limits',exc.diag.message_primary,'customer strategy limits are recorded');c.rollback()
        else:raise AssertionError('limits lost')
        c.execute('SET session_replication_role=replica');c.execute('DELETE FROM snapshot_v1.customer_strategy_limit');c.execute('RESET session_replication_role');c.commit()
        c.execute(read('customer_strategy_request_v1_down.proposal.sql'),prepare=False);c.commit()
        expect('request_down_leaves_nothing',c.execute("SELECT (SELECT count(*) FROM pg_policies WHERE policyname LIKE 'customer_request%'),to_regclass('snapshot_v1.customer_strategy_request'),to_regprocedure('snapshot_v1.request_customer_strategy(bytea,text)'),to_regprocedure('snapshot_v1.read_customer_strategy_request(bytea)'),to_regclass('snapshot_v1.customer_strategy_end'),to_regclass('snapshot_v1.customer_strategy_limit'),has_schema_privilege('customer_strategy_requester','snapshot_v1','USAGE') OR has_schema_privilege('customer_strategy_limit_admin','snapshot_v1','USAGE')").fetchone(),(0,None,None,None,None,None,False))
