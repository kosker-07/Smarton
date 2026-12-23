"""Additive isolated PG16/TLS checks after exact 82-check SEO baseline.
Never changes candidate SQL or migrations. Final recovery quarantine is terminal.
"""
import os, hashlib, json, time, threading
from pathlib import Path
from datetime import timedelta
from psycopg import errors
ROLES=('seo_aso_source_approver','seo_aso_source_importer','seo_aso_review_reader')
TABLES=('seo_aso_membership_epoch','seo_aso_source_revision','seo_aso_source_snapshot','seo_aso_source_revocation','seo_aso_review_attempt_pin','seo_aso_review_grant_binding')
P='snapshot_v1.seo_aso_'
FUNCTIONS={
 'review_member_lock(text,text,text)':(),
 'review_grant_candidate(text,text,text,bigint,text,text,bigint)':(),
 'bind_review_grant(text,text,text,bigint,text,text,bigint)':(ROLES[2],),
 'review_grant_current(text,text,text,bigint,text,text,bigint,text)':(ROLES[2],),
 'member_epoch_trigger()':(),
 'member_epoch(text,text)':(),
 'scope_lock(text,text,text)':(),
 'approve_revision(text,text,text,bigint,text,text,timestamptz)':(ROLES[0],),
 'revision_current(text,text,text,bigint)':(),
 'append_source(text,text,text,bigint,text,text,text,bigint,bytea,text)':(ROLES[1],),
 'revoke_revision(text,text,text,bigint,text)':(ROLES[0],),
 'source_set_sha(text,text,text,bigint)':(),
 'review_current(text,text,text,bigint)':(ROLES[2],),
 'pin_review_attempt(text,text,text,bigint,text,text,bigint,text,bigint,text,text,text)':(ROLES[2],),
 'review_pin_current(text,text,text,bigint,text,text,bigint,text,bigint,text,text,text)':(ROLES[2],),
}
h=lambda b:hashlib.sha256(b).hexdigest()
def run_race_checks(admin,tls,expect,*,ca,ledger):
    wanted=('127.0.0.1',55432,'smarton_seo_aso_review_fixture');ca=Path(ca).resolve()
    if (os.environ.get('SMARTON_SEO_ASO_DISPOSABLE_ONLY'),os.environ.get('SMARTON_SEO_ASO_RACE_ONLY'),os.environ.get('SMARTON_SEO_ASO_TEST_CA'))!=('yes','yes',str(ca)) or not ca.is_file():raise ValueError('fixture only')
    def guard(c,actor,secure=False):
        if (c.info.host,c.info.port,c.info.dbname)!=wanted or c.info.user!=actor or c.autocommit:raise ValueError('fixture connection')
        if c.execute("SELECT current_database(),session_user,current_user,current_setting('server_version_num')::int/10000").fetchone()!=(wanted[2],actor,actor,16):raise ValueError('fixture server')
        params=c.info.get_parameters()
        if secure and (c.execute('SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone()!=(True,) or params.get('sslmode')!='verify-full' or Path(params.get('sslrootcert','')).resolve()!=ca):raise ValueError('fixture TLS')
    def settings(c,t,s):
        for k,v in (('smarton.tenant',t),('smarton.seo_aso_subject',s)):c.execute('SELECT set_config(%s,%s,true)',(k,v))
    def run(c,name,args):
        marks=['%s']*len(args)
        if name=='approve_revision':marks[-1]='%s::timestamptz'
        return c.execute('SELECT '+P+name+'('+','.join(marks)+')',args).fetchone()
    def call(actor,t,s,name,args):
        with tls(actor) as c:guard(c,actor,True);settings(c,t,s);return run(c,name,args)
    with admin() as c:
        guard(c,'smarton_ci');expect('race_ledger_initial',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('race_recovery_initial',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('OPEN',))
        # Exclude trusted owner/admin and built-in predefined roles; all other
        # actual ordinary fixture roles are included, not an external Python list.
        ordinary=[x[0] for x in c.execute("SELECT rolname FROM pg_roles WHERE NOT rolsuper AND NOT rolbypassrls AND rolname NOT IN ('snapshot_owner','smarton_ci') AND rolname NOT LIKE 'pg\\_%' ESCAPE '\\' ORDER BY rolname").fetchall()]
        expect('race_all_new_roles_seen',set(ROLES)<=set(ordinary),True)
        for role in ROLES:
            expect('race_least_role_'+role,c.execute("SELECT rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),has_schema_privilege(rolname,'snapshot_v1','USAGE'),has_schema_privilege(rolname,'snapshot_v1','CREATE') FROM pg_roles r WHERE rolname=%s",(role,)).fetchone(),(True,True,True,False))
        for table in TABLES:
            q='snapshot_v1.'+table
            expect('race_force_'+table,c.execute('SELECT pg_get_userbyid(relowner),relrowsecurity,relforcerowsecurity FROM pg_class WHERE oid=%s::regclass',(q,)).fetchone(),('snapshot_owner',True,True))
            expect('race_acl_owner_only_'+table,c.execute("SELECT DISTINCT CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END FROM pg_class x CROSS JOIN LATERAL aclexplode(coalesce(x.relacl,acldefault('r',x.relowner))) a WHERE x.oid=%s::regclass ORDER BY 1",(q,)).fetchall(),[('snapshot_owner',)])
            expect('race_column_acl_empty_'+table,c.execute('SELECT count(*) FROM pg_attribute WHERE attrelid=%s::regclass AND attnum>0 AND attacl IS NOT NULL',(q,)).fetchone(),(0,))
            for role in ordinary:
                expect('race_effective_table_'+role+'_'+table,c.execute("SELECT has_table_privilege(%s,%s,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),has_any_column_privilege(%s,%s,'SELECT,INSERT,UPDATE,REFERENCES')",(role,q,role,q)).fetchone(),(False,False))
        sql="SELECT proname,oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND starts_with(proname,'seo_aso_')"
        raw_installed=c.execute(sql.replace('proname,oid','p.proname,p.oid')).fetchall();installed={name:oid for name,oid in raw_installed}
        expect('race_exact_function_count',len(raw_installed),len(FUNCTIONS));expect('race_exact_function_names',set(installed),{'seo_aso_'+x.split('(')[0] for x in FUNCTIONS})
        expect('epoch_exact_membership_trigger',c.execute("SELECT tgtype::int,tgenabled,tgisinternal,tgfoid='snapshot_v1.seo_aso_member_epoch_trigger()'::regprocedure FROM pg_trigger WHERE tgrelid='snapshot_v1.membership'::regclass AND tgname='seo_aso_member_epoch'").fetchall(),[(29,'O',False,True)])
        for sig,allowed in FUNCTIONS.items():
            q=P+sig;name=sig.split('(')[0]
            expect('race_fn_identity_'+name,c.execute("SELECT pg_get_userbyid(proowner),prosecdef,provolatile,cardinality(proconfig),replace(proconfig[1],' ','') FROM pg_proc WHERE oid=%s::regprocedure",(q,)).fetchone(),('snapshot_owner',True,'v',2 if name=='review_member_lock' else 1,'search_path=pg_catalog,pg_temp'))
            expect('race_fn_exact_acl_'+name,c.execute("SELECT DISTINCT CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END FROM pg_proc x CROSS JOIN LATERAL aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) a WHERE x.oid=%s::regprocedure AND a.privilege_type='EXECUTE' ORDER BY 1",(q,)).fetchall(),[(r,) for r in sorted({'snapshot_owner',*allowed})])
            for role in ordinary:expect('race_effective_fn_'+role+'_'+name,c.execute("SELECT has_function_privilege(%s,%s,'EXECUTE')",(role,q)).fetchone(),(role in allowed,))
    for role in ROLES:
        with tls(role) as c:guard(c,role,True)
        for label,sql in (('table','SELECT count(*) FROM snapshot_v1.seo_aso_source_snapshot'),('epoch_table','SELECT count(*) FROM snapshot_v1.seo_aso_membership_epoch'),('epoch_helper','SELECT snapshot_v1.seo_aso_member_epoch(NULL,NULL)'),('helper','SELECT snapshot_v1.seo_aso_scope_lock(NULL,NULL,NULL)')):
            try:
                with tls(role) as c:guard(c,role,True);c.execute(sql)
            except errors.InsufficientPrivilege:expect('race_direct_denial_'+role+'_'+label,True,True)
            else:raise AssertionError('unexpected direct privilege')
    def make_fixture(name,short=False):
        t='seo-aso-race-'+name;s='fixture-subject';r='A07';kind='public_marketing_page_snapshot';ident='fixture-page';data=b'{"schema":1,"locale":"en","captured_date":"2026-01-01","title_present":false,"description_present":false,"crawl_status":"allowed","index_status":"indexed"}';origin=h(b'race-origin')
        with admin() as c:
            guard(c,'smarton_ci');c.execute('INSERT INTO snapshot_v1.tenant VALUES(%s)',(t,));c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'viewer',true)",(t,s))
            ds=c.execute("SELECT encode(sha256(convert_to((%s::jsonb)::text,'UTF8')),'hex')",(json.dumps([[kind,ident,origin,1,h(data)]]),)).fetchone()[0]
            expiry=c.execute("SELECT clock_timestamp()+%s::interval",('5 seconds' if short else '20 minutes',)).fetchone()[0]
        args=(t,s,r,1);expect(name+'_approve',call(ROLES[0],t,s,'approve_revision',(*args,h(b'approval'),ds,expiry)),(True,))
        expect(name+'_append',call(ROLES[1],t,s,'append_source',(*args,kind,ident,origin,1,data,h(data))),(True,))
        digest=call(ROLES[2],t,s,'review_current',args)[0];expect(name+'_digest',type(digest) is str and len(digest)==64,True)
        pin=(*args,'fixture-job','fixture-worker',1,'fixture-scope',1,h(b'job'),h(b'request'),digest)
        expect(name+'_pin',call(ROLES[2],t,s,'pin_review_attempt',pin),(True,));return t,s,r,args,pin,expiry
    def wait_case(f,holder_factory,holder_actor,action,label,*,name='review_pin_current',query_args=None,until=None):
        t,s,r,args,pin,expiry=f;query_args=query_args or pin
        result=[];pid=[];ready=threading.Event();done=threading.Event();th=None
        def worker():
            try:
                with tls(ROLES[2]) as c:
                    guard(c,ROLES[2],True);settings(c,t,s);c.execute("SET LOCAL lock_timeout='10s'");c.execute("SET LOCAL statement_timeout='12s'")
                    pid.append(c.execute('SELECT pg_backend_pid()').fetchone()[0]);ready.set();result.append(('row',run(c,name,query_args)))
            except Exception as e:result.append(('error',type(e).__name__))
            finally:ready.set();done.set()
        try:
            with holder_factory() as c:
                guard(c,holder_actor,holder_actor!='smarton_ci');settings(c,t,s);holder_pid=c.execute('SELECT pg_backend_pid()').fetchone()[0];action(c)
                th=threading.Thread(target=worker,daemon=True);th.start()
                if not ready.wait(3) or not pid:raise AssertionError(label+'_waiter_conn')
                observed=False;deadline=time.monotonic()+2
                with admin() as m:
                    guard(m,'smarton_ci')
                    while time.monotonic()<deadline and not done.is_set():
                        m.execute('SELECT pg_stat_clear_snapshot()')
                        state=m.execute('SELECT wait_event_type,pg_blocking_pids(pid) FROM pg_stat_activity WHERE pid=%s',(pid[0],)).fetchone()
                        if state is not None and state[0]=='Lock' and holder_pid in state[1]:observed=True;break
                        time.sleep(.02)
                    expect(label+'_intended_blocker',observed,True)
                    if until is not None:
                        while m.execute('SELECT clock_timestamp()<%s',(until,)).fetchone()==(True,):time.sleep(.025)
                        expect(label+'_expired_before_commit',m.execute('SELECT clock_timestamp()>=%s',(until,)).fetchone(),(True,))
                expect(label+'_blocked_until_holder_commit',done.is_set(),False)
            if not done.wait(13):raise AssertionError(label+'_waiter_timeout')
            expect(label+'_no_sql_error',[x[0] for x in result],['row']);return result[0][1]
        finally:
            if th is not None:th.join(13)
    # Actual source revocation serializes with same source-scope lock.
    f=make_fixture('revocation');t,s,r,args,pin,expiry=f
    out=wait_case(f,lambda:tls(ROLES[0]),ROLES[0],lambda c:expect('race_revoke_holder',run(c,'revoke_revision',(*args,h(b'revoke'))),(True,)),'race_source_revoke')
    expect('race_revoke_no_stale_pin',out,(False,));expect('race_revoke_no_stale_digest',call(ROLES[2],t,s,'review_current',args),(None,))
    # An actual admin transaction locks scope and waits for the DB clock to expire.
    f=make_fixture('expiry',short=True);t,s,r,args,pin,expiry=f
    def hold_scope(c):c.execute('SELECT pg_advisory_xact_lock(hashtextextended(jsonb_build_array(%s::text,%s::text,%s::text)::text,790711))',(t,s,r))
    out=wait_case(f,admin,'smarton_ci',hold_scope,'race_source_expiry',until=expiry+timedelta(milliseconds=40));expect('race_expiry_no_stale_pin',out,(False,))
    # Membership deactivation holds row UPDATE; receipt path must be blocked by SHARE.
    f=make_fixture('member');t,s,r,args,pin,expiry=f
    def deactivate(c):expect('race_member_holder',c.execute('UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s RETURNING active',(t,s)).fetchone(),(False,))
    out=wait_case(f,admin,'smarton_ci',deactivate,'race_member_deactivate');expect('race_member_no_stale_pin',out,(False,));expect('race_member_no_stale_digest',call(ROLES[2],t,s,'review_current',args),(None,))
    # Do not reactivate: current membership has no generation; repair remains HOLD.
    # Terminal recovery fixture, never reopen this disposable PG instance.
    f=make_fixture('recovery');t,s,r,args,pin,expiry=f
    def quarantine(c):expect('race_recovery_holder',c.execute("UPDATE snapshot_v1.recovery_control SET state='QUARANTINED',quarantined_at=clock_timestamp() WHERE singleton AND state='OPEN' RETURNING state").fetchone(),('QUARANTINED',))
    out=wait_case(f,admin,'smarton_ci',quarantine,'race_recovery_quarantine',name='review_current',query_args=args);expect('race_recovery_no_digest',out,(None,))
    with admin() as c:
        guard(c,'smarton_ci');expect('race_final_quarantined',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('QUARANTINED',));expect('race_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('race_no_provider_dispatch',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
