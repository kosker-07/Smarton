"""The customer's one write: asking for a new strategy draft. First the database alone, then the page.

Every person here is a fixture. The request is only queued; no worker, provider or budget runs.
"""
import secrets,threading
import w07_service_harness as pg
from psycopg import sql
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.runtime.customer_strategy_request import CustomerStrategyRequest
ROLE='customer_strategy_requester';ASKER='Çam'
def read(name):return (pg.ROOT/'internal/db'/name).read_text()
def fresh():return secrets.token_hex(24)

def install(shared,expect):
    with shared['admin']() as c:
        try:c.execute(read('customer_strategy_request_v1.proposal.sql'),prepare=False)
        except Exception as exc:expect('request_refused_without_its_login',exc.diag.message_primary,'customer strategy request prerequisites');c.rollback()
        else:raise AssertionError('installed without its login')
        pg.ROLES[ROLE]='fixture_'+secrets.token_hex(24)
        c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(ROLE),sql.Literal(pg.ROLES[ROLE])))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(ROLE)));c.commit()
        # There, back and there again while nobody has asked yet.
        for name in ('','_down',''):c.execute(read('customer_strategy_request_v1'+name+'.proposal.sql'),prepare=False);c.commit()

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
        c.execute('UPDATE snapshot_v1.customer_strategy_request SET requested_at=requested_at-%s::interval',(by,));c.commit()

def rows(shared):
    with shared['admin']() as c:
        return c.execute("SELECT r.tenant_id,r.subject,j.state,j.revision,j.generation,j.predecessor,j.producer,round(extract(epoch FROM j.deadline-j.created_at)),(SELECT count(*) FROM snapshot_v1.queue_event e WHERE (e.tenant_id,e.subject,e.request_key)=(j.tenant_id,j.subject,j.request_key)) FROM snapshot_v1.customer_strategy_request r JOIN snapshot_v1.queue_job j USING(tenant_id,subject,request_key) ORDER BY r.requested_at").fetchall()

def everybody_else(shared):
    """The queue and the approved drafts of every other customer, row by row."""
    with shared['admin']() as c:
        return [c.execute('SELECT to_jsonb(x) FROM snapshot_v1.'+t+' x WHERE tenant_id<>%s ORDER BY to_jsonb(x)::text',(ASKER,)).fetchall() for t in ('queue_job','queue_event','queue_grant','membership','gm_customer_draft_projection')]

def counts(shared):
    """Everything a click must never touch: claims, money, artifacts."""
    with shared['admin']() as c:
        names=[x[0] for x in c.execute("SELECT relname FROM pg_class k JOIN pg_namespace n ON n.oid=k.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND relkind='r' AND relname NOT IN ('customer_strategy_request','queue_job','queue_event','customer_session','oidc_challenge') AND relname NOT LIKE 'browser%' ORDER BY 1").fetchall()]
        spaces={x[0]:x[1] for x in c.execute("SELECT relname,nspname FROM pg_class k JOIN pg_namespace n ON n.oid=k.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND relkind='r'").fetchall()}
        return {x:c.execute(sql.SQL('SELECT count(*) FROM {}.{}').format(sql.Identifier(spaces[x]),sql.Identifier(x))).fetchone()[0] for x in names}

def database(shared,expect):
    factory,admin,tenant,subject=(shared[k] for k in ('factory','admin','tenant','subject'))
    from customer_strategy_recovery_race import verify as verify_recovery_race
    verify_recovery_race(ASKER,subject,expect)
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    issue=lambda t,s:_digest(authority.issue(VerifiedIdentity(t,s,True)))
    api=CustomerStrategyRequest(factory(ROLE),expected_database=pg.DB);ask=lambda d,k:api.ask(d,k).status
    expect('request_login_has_one_function_only',api.ready(),True)
    for grant,back in (('GRANT SELECT ON snapshot_v1.queue_job TO '+ROLE,'REVOKE SELECT ON snapshot_v1.queue_job FROM '+ROLE),('GRANT queue_runtime TO '+ROLE,'REVOKE queue_runtime FROM '+ROLE)):
        with admin() as c:c.execute(grant);c.commit()
        expect('request_not_ready_after_'+grant[6:12].strip(),(api.ready(),ask(issue(ASKER,subject),fresh())),(False,503))
        with admin() as c:c.execute(back);c.commit()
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
    expect('request_refusals_left_nothing',rows(shared),[])
    # Two clicks at the same moment, each with its own key: one is queued.
    got=[];gate=threading.Barrier(2);keys=[fresh(),fresh()]
    def click(key):gate.wait();got.append((ask(mine,key),key))
    both=[threading.Thread(target=click,args=(k,)) for k in keys];[t.start() for t in both];[t.join() for t in both]
    expect('request_two_clicks_one_queued',sorted(x[0] for x in got),[202,429]);first=next(k for s,k in got if s==202)
    planned=(ASKER,subject,'PLANNED',0,0,None,None,300,1)
    expect('request_only_planned',rows(shared),[planned])
    expect('request_same_key_again',(ask(mine,first),ask(issue(ASKER,subject),first)),(409,409));expect('request_one_open_at_a_time',ask(mine,fresh()),429)
    with admin() as c:taken=c.execute('SELECT request_key FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s LIMIT 1',(tenant,subject)).fetchone()[0]
    expect('request_other_customers_key_says_nothing',ask(mine,taken),400 if len(taken)!=48 else 429)
    older(shared);expect('request_second_after_the_first_ended',ask(mine,fresh()),202);older(shared);expect('request_third',ask(mine,fresh()),202);older(shared)
    expect('request_fourth_in_a_day',ask(mine,fresh()),429);older(shared,0,24);expect('request_next_day',ask(mine,fresh()),202)
    # The end of an earlier request is unknown: nothing new until somebody has looked.
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute("UPDATE snapshot_v1.queue_job j SET state='UNKNOWN_EXTERNAL' FROM snapshot_v1.customer_strategy_request r WHERE (r.tenant_id,r.subject,r.request_key)=(j.tenant_id,j.subject,j.request_key) AND j.request_key=%s",(first,));c.commit()
    older(shared,0,48);expect('request_waits_for_an_unknown_end',ask(mine,fresh()),429)
    with admin() as c:
        c.execute('SET session_replication_role=replica');c.execute("UPDATE snapshot_v1.queue_job SET state='PLANNED' WHERE request_key=%s",(first,));c.commit()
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
        c.execute('DELETE FROM snapshot_v1.customer_strategy_request');c.execute('RESET session_replication_role');c.commit()
        c.execute(read('customer_strategy_request_v1_down.proposal.sql'),prepare=False);c.commit()
        expect('request_down_leaves_nothing',c.execute("SELECT (SELECT count(*) FROM pg_policies WHERE policyname LIKE 'customer_request%'),to_regclass('snapshot_v1.customer_strategy_request'),to_regprocedure('snapshot_v1.request_customer_strategy(bytea,text)'),has_schema_privilege('customer_strategy_requester','snapshot_v1','USAGE')").fetchone(),(0,None,None,False))
