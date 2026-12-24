"""The separate display approval of the accepted draft, on the real rows of the finished flow. No network, no provider."""
import secrets,time
import w07_service_harness as pg
from psycopg import errors,sql
from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository
UP,DOWN='gm_accepted_display_v1','gm_accepted_display_v1_down'
PAST="clock_timestamp()-interval '1 second'"
def read(name):return (pg.ROOT/'internal/db'/(name+'.proposal.sql')).read_text()
def run(shared,*,key,parent,reviewer,digest,foreign,other,old_reader,projector,draft):
    db,factory,admin,expect,tenant,subject=(shared[k] for k in ('db','factory','admin','expect','tenant','subject'))
    job,gen=key.job_id,key.lease_generation
    new=GMCustomerDraftRepository(factory('gm_customer_draft_reader'),expected_database=pg.DB,accepted_display=True)
    def rows(q,v=()):
        with admin() as c:return c.execute(q,v).fetchall()
    def schema():
        return rows("""SELECT (SELECT encode(sha256(convert_to(string_agg(pg_get_functiondef(p.oid)||coalesce(p.proacl::text,''),'' ORDER BY p.oid::regprocedure::text),'UTF8')),'hex') FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.prokind='f'),
          (SELECT encode(sha256(convert_to(string_agg(x::text,'' ORDER BY x.tablename,x.policyname),'UTF8')),'hex') FROM pg_policies x WHERE x.schemaname='snapshot_v1'),
          (SELECT encode(sha256(convert_to(string_agg(k.relname::text||k.relkind::text||coalesce(k.relacl::text,''),'' ORDER BY k.relname),'UTF8')),'hex') FROM pg_class k WHERE k.relnamespace='snapshot_v1'::regnamespace)""")
    def originals():
        """Every function that was there before, body and settings; rights are compared by schema()."""
        return rows("""SELECT p.oid::regprocedure::text,encode(sha256(convert_to(pg_get_functiondef(p.oid),'UTF8')),'hex') FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.prokind='f'
          AND p.proname !~ '^(gm_shown_|read_gm_accepted_draft_v1$|approve_gm_display$|revoke_gm_display$)' ORDER BY 1""")
    def refused(name,file,message):
        with admin() as c:
            try:c.execute(read(file),prepare=False)
            except Exception as exc:expect('display_'+name+'_refused',exc.diag.message_primary,message)
            else:raise AssertionError(name)
    def shown():
        r=new.latest(digest);return (r.status,r.body==draft)
    refused('without_login',UP,'accepted display prerequisites');refused('down_before_up',DOWN,'accepted display is not installed')
    with admin() as c:
        role='gm_display_approver';pg.ROLES[role]='fixture_'+secrets.token_hex(24)
        c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
        for name,member,active in (('display-approver','gm_display_approver',True),('display-second-approver','gm_display_approver',True),('display-stopped','gm_display_approver',False),('display-wrong-role','artifact_evidence',True)):
            c.execute('INSERT INTO snapshot_v1.membership VALUES(%s,%s,%s,%s)',(tenant,name,member,active))
    # There and back with the finished jobs in place, then up again.
    before,functions=schema(),originals()
    with admin() as c:
        sig='snapshot_v1.artifact_admitted(text,text,text,bigint)';text=c.execute('SELECT pg_get_functiondef(%s::regprocedure)',(sig,)).fetchone()[0]
        c.execute(text.replace('RETURN false','RETURN  false'),prepare=False)
    refused('other_original',UP,'final draft rules differ from the reviewed ones')
    with admin() as c:c.execute(text,prepare=False)
    expect('display_refusals_changed_nothing',schema(),before)
    with admin() as c:c.execute(read(UP),prepare=False)
    expect('display_originals_byte_same',originals(),functions)
    refused('second_time',UP,'accepted display prerequisites')
    with admin() as c:c.execute(read(DOWN),prepare=False)
    expect('display_down_same_schema',schema(),before);expect('display_down_old_reader_works',old_reader.latest(digest).status,200)
    with admin() as c:c.execute(read(UP),prepare=False)
    expect('display_reader_has_one_function',(new.ready(),old_reader.ready()),(True,False))
    expect('display_nothing_without_approval',shown(),(404,False))
    projection=rows("SELECT encode(projection_sha256,'hex') FROM snapshot_v1.gm_customer_draft_projection WHERE tenant_id=%s AND subject=%s AND job_id=%s",(tenant,subject,job))[0][0]
    people=dict(rows("SELECT provenance,actor_id FROM snapshot_v1.artifact_receipt WHERE tenant_id=%s AND job_subject=%s AND job_key=%s",(tenant,subject,job)))
    right=dict(t=tenant,s=subject,j=job,g=gen,d=parent,p=projection,a='display-approver',u='4 minutes')
    def approve(**change):
        v=right|change
        with db('gm_display_approver') as c:return c.execute('SELECT snapshot_v1.approve_gm_display(%(t)s,%(s)s,%(j)s,%(g)s,%(d)s,%(p)s,%(a)s,clock_timestamp()+%(u)s::interval)',v).fetchone()[0]
    # No role-only approval: until offline one-person enrollment, even a valid
    # membership label supplied by the login is insufficient.
    expect('display_unbound_approval_refused',approve(),False)
    with db('gm_display_approver') as c:
        expect('display_unbound_revocation_refused',c.execute('SELECT snapshot_v1.revoke_gm_display(%s,%s,%s,%s,%s)',(tenant,subject,job,gen,'display-approver')).fetchone(),(False,))
    with db('snapshot_owner') as c:
        pg.bind(c,tenant)
        try:
            c.execute('INSERT INTO snapshot_v1.gm_display_principal(tenant_id,approver) VALUES(%s,%s)',(tenant,'display-wrong-role'))
        except errors.InsufficientPrivilege:
            expect('display_wrong_role_enrollment_refused',True,True);c.rollback()
        else:raise AssertionError('wrong member enrolled')
    with db('snapshot_owner') as c:
        pg.bind(c,tenant)
        expect('display_offline_principal_enrolled',c.execute('INSERT INTO snapshot_v1.gm_display_principal(tenant_id,approver) VALUES(%s,%s)',(tenant,'display-approver')).rowcount,1)
    refused('down_with_principal',DOWN,'display principal is enrolled')
    for name,change in (('other_customer',{'t':'Çam'}),('other_person',{'s':'Other'}),('other_job',{'j':'no-such-job'}),('source_job',{'j':rows("SELECT source_job FROM snapshot_v1.gm_evidence_handoff WHERE tenant_id=%s AND subject=%s AND job_id=%s AND kind='A13_attribution_evidence'",(tenant,subject,job))[0][0]}),
        ('other_generation',{'g':3-gen}),('other_draft',{'d':'0'*64}),('other_projection',{'p':'0'*64}),('customer_self',{'a':subject}),('producer',{'a':key.worker_actor}),('reviewer',{'a':reviewer}),
        ('tester',{'a':people['VERIFIED_TEST_EVIDENCE']}),('other_active_approver',{'a':'display-second-approver'}),('stopped_approver',{'a':'display-stopped'}),('wrong_role',{'a':'display-wrong-role'}),('over_a_day',{'u':'25 hours'}),('already_over',{'u':'-1 second'}),('beyond_queue_grant',{'u':'23 hours 50 minutes'})):
        if name=='beyond_queue_grant' and rows("SELECT expires_at>clock_timestamp()+interval '23 hours 50 minutes' FROM snapshot_v1.queue_grant WHERE tenant_id=%s AND subject=%s",(tenant,subject))[0][0]:continue
        expect('display_approval_'+name+'_refused',approve(**change),False)
    expect('display_still_nothing',(shown(),rows('SELECT count(*) FROM snapshot_v1.gm_accepted_display')),((404,False),[(0,)]))
    expect('display_approved',approve(),True);expect('display_approved_once',approve(),False);expect('display_shown',shown(),(200,True))
    # Even another active, otherwise legitimate approver label cannot revoke this
    # decision using the one-person private DB login.
    with db('gm_display_approver') as c:
        expect('display_bound_login_cannot_revoke_as_other_approver',c.execute('SELECT snapshot_v1.revoke_gm_display(%s,%s,%s,%s,%s)',(tenant,subject,job,gen,'display-second-approver')).fetchone(),(False,))
    # Operator can disable the identity; neither old approval nor new approval
    # is then usable. The normal owner cannot re-enable a disabled enrollment.
    with db('snapshot_owner') as c:
        pg.bind(c,tenant);expect('display_offline_principal_disabled',c.execute('UPDATE snapshot_v1.gm_display_principal SET active=false').rowcount,1)
    expect('display_disabled_principal_denies_read_and_approve',(shown(),approve()),((404,False),False))
    with db('snapshot_owner') as c:
        pg.bind(c,tenant);expect('display_principal_cannot_reenable',c.execute('UPDATE snapshot_v1.gm_display_principal SET active=true').rowcount,0)
    # Disposable test admin only: restore the fixture to exercise existing
    # expiry/revocation cases. No production role has this re-enable path.
    with admin() as c:c.execute('UPDATE snapshot_v1.gm_display_principal SET active=true')
    expect('display_exact_fixture_principal_restored',shown(),(200,True))

    for _ in range(50):
        if not rows("SELECT 1 FROM pg_stat_activity WHERE usename='gm_display_approver'"):break
        time.sleep(.1)
    refused('down_with_decision',DOWN,'display decisions are recorded')
    # The run time of all finished work is over. The old rules close everywhere; only the approved display stays.
    jobs=[job]+[r[0] for r in rows('SELECT source_job FROM snapshot_v1.gm_evidence_handoff WHERE tenant_id=%s AND subject=%s AND job_id=%s ORDER BY kind',(tenant,subject,job))]
    kept=rows('SELECT request_key,deadline FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=ANY(%s)',(tenant,subject,jobs));expect('display_five_finished_jobs',len(kept),5)
    with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET deadline=greatest(created_at+interval '1 millisecond',"+PAST+') WHERE tenant_id=%s AND subject=%s AND request_key=ANY(%s)',(tenant,subject,jobs))
    expect('display_run_time_over_shown',shown(),(200,True))
    def old():
        """The unchanged reader, its right lent for one call."""
        with admin() as c:c.execute('GRANT EXECUTE ON FUNCTION snapshot_v1.read_gm_customer_draft(bytea) TO gm_customer_draft_reader')
        try:
            with db('gm_customer_draft_reader') as c:return c.execute('SELECT status FROM snapshot_v1.read_gm_customer_draft(%s)',(digest,)).fetchone()[0]
        finally:
            with admin() as c:c.execute('REVOKE EXECUTE ON FUNCTION snapshot_v1.read_gm_customer_draft(bytea) FROM gm_customer_draft_reader')
    expect('display_run_time_over_old_reader_closed',old(),404)
    expect('display_run_time_over_old_009_closed',[rows('SELECT snapshot_v1.artifact_admitted(%s,%s,%s,(SELECT generation FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s))',(tenant,subject,x,tenant,subject,x))[0][0] for x in jobs],[False]*5)
    expect('display_run_time_over_no_new_projection',projector.project(key,parent,reviewer),False)
    expect('display_other_customer',new.latest(foreign).status,404);expect('display_other_person',new.latest(other).status,403);expect('display_no_session',new.latest(b'x'*32).status,401)
    source=dict(rows('SELECT kind,source_job FROM snapshot_v1.gm_evidence_handoff WHERE tenant_id=%s AND subject=%s AND job_id=%s',(tenant,subject,job)))
    v={'t':tenant,'s':subject,'f':job,'a13':source['A13_attribution_evidence'],'a14':source['A14_performance_report'],'a02':source['A02_market_matrix'],'r':reviewer}
    final="job_subject=%(s)s AND job_key=%(f)s AND kind="
    for name,table,column,value,where,count in (
        ('result_handoff_over','a14_aggregate_handoff','expires_at',PAST,'subject=%(s)s AND source_job=%(a13)s',1),
        ('campaign_consent_over','a14_history_approval','consent_until','1',"subject=%(s)s AND kind='campaign_receipts'",1),
        ('experiment_consent_over','a14_history_approval','consent_until','1',"subject=%(s)s AND kind='experiment_definitions'",1),
        ('audience_consent_over','a02_source_approval','consent_until','1',"subject=%(s)s AND kind='adult_audience_aggregate'",1),
        ('evidence_approval_over','gm_evidence_bundle','expires_at',PAST,'subject=%(s)s AND job_id=%(f)s',1),
        ('queue_grant_over','queue_grant','expires_at',PAST,'subject=%(s)s',1),
        ('queue_grant_off','queue_grant','active','false','subject=%(s)s',1),
        ('ga4_binding_over','ga4_live_binding','expires_at',PAST,'subject=%(s)s',1),
        ('ga4_grant_over','connector_grant','expires_at','1',"subject=%(s)s AND source='ga4_firebase'",1),
        ('ga4_grant_off','connector_grant','active','false',"subject=%(s)s AND source='ga4_firebase'",1),
        ('ga4_data_too_old','ga4_live_observation','as_of','as_of-172801','subject=%(s)s',1),
        ('a13_result_a_day_old','artifact_receipt','issued_at',"issued_at-interval '24 hours'","job_subject=%(s)s AND job_key=%(a13)s AND kind='A13_attribution_evidence'",1),
        ('final_draft_a_day_old','artifact_receipt','issued_at',"issued_at-interval '24 hours'",final+"'GM_strategy'",1),
        ('a13_other_generation','queue_job','generation','2','subject=%(s)s AND request_key=%(a13)s',1),
        ('a13_other_result','queue_job','draft_sha256',"repeat('0',64)",'subject=%(s)s AND request_key=%(a13)s',1),
        ('a14_not_accepted','queue_job','state',"'REVIEW_PENDING',reviewer=NULL",'subject=%(s)s AND request_key=%(a14)s',1),
        ('final_not_accepted','queue_job','state',"'REVIEW_PENDING',reviewer=NULL",'subject=%(s)s AND request_key=%(f)s',1),
        ('verdict_failed','artifact_receipt','verdict',"'FAIL'",final+"'A15_exact_artifact_verdict'",1),
        ('test_proof_changed','artifact_receipt','digest',"repeat('0',64)",final+"'exact_test_evidence'",1),
        ('reviewer_gone','membership','active','false','subject=%(r)s',1),
        ('customer_gone','membership','active','false','subject=%(s)s',1),
        ('approver_gone','membership','active','false',"subject='display-approver'",1),
        ('display_over','gm_accepted_display','expires_at',"approved_at+interval '1 millisecond'",'subject=%(s)s',1),
        ('display_revoked','gm_accepted_display','revoked_at','clock_timestamp()','subject=%(s)s',1),
        ('display_other_content','gm_accepted_display','projection_sha256',"sha256('x')",'subject=%(s)s',1),
        ('display_other_draft','gm_accepted_display','artifact_sha256',"repeat('0',64)",'subject=%(s)s',1),
        ('display_other_reviewer','gm_accepted_display','reviewer',"'someone-else'",'subject=%(s)s',1),
        ('content_changed','gm_customer_draft_projection','projection',"projection||'{\"extra\":1}'",'subject=%(s)s AND job_id=%(f)s',1)):
        where=' WHERE tenant_id=%(t)s AND '+where
        with admin() as c:
            c.execute('SET session_replication_role=replica') # some of these rows can never be changed; only this test does
            old_value=c.execute(f'SELECT {column} FROM snapshot_v1.{table}'+where,v).fetchall()
            if len(old_value)!=count:raise AssertionError(name+' rows '+str(len(old_value)))
            c.execute('CREATE TEMP TABLE kept_row AS SELECT * FROM snapshot_v1.'+table+where,v)
            c.execute(f'UPDATE snapshot_v1.{table} SET {column}={value}'+where,v);c.commit()
            try:r=new.latest(digest);expect('display_closed_'+name,(r.status in (401,403,404),r.body),(True,{}))
            finally:c.execute(f'UPDATE snapshot_v1.{table} SET {column}=(SELECT {column} FROM kept_row)'+(',reviewer=(SELECT reviewer FROM kept_row)' if column=='state' else '')+where,v);c.execute('DROP TABLE kept_row');c.commit()
        expect('display_open_after_'+name,shown(),(200,True))
    with admin() as c:
        c.execute('SET session_replication_role=replica')
        for name,put,away in (
            ('source_revoked',"INSERT INTO snapshot_v1.a02_source_revocation(tenant_id,subject,receipt_id,kind) SELECT tenant_id,subject,receipt_id,kind FROM snapshot_v1.a02_source_approval WHERE tenant_id=%(t)s AND subject=%(s)s AND job_id=%(a02)s AND kind='approved_market_priorities'",'DELETE FROM snapshot_v1.a02_source_revocation WHERE tenant_id=%(t)s AND subject=%(s)s'),
('newer_draft_without_right',"WITH j AS (INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,deadline) VALUES(%(t)s,%(s)s,'display-newer-job',clock_timestamp()+interval '5 minutes') RETURNING 1) INSERT INTO snapshot_v1.gm_accepted_display SELECT tenant_id,subject,'display-newer-job',generation,artifact_sha256,projection_sha256,reviewer,approver,consumer,approved_at,expires_at,clock_timestamp() FROM snapshot_v1.gm_accepted_display","DELETE FROM snapshot_v1.gm_accepted_display WHERE job_id='display-newer-job' AND tenant_id=%(t)s;")):
            if name=='source_revoked':expect('display_no_revocation_yet',c.execute('SELECT count(*) FROM snapshot_v1.a02_source_revocation WHERE tenant_id=%(t)s AND subject=%(s)s',v).fetchone(),(0,))
            expect('display_'+name+'_row',c.execute(put,v).rowcount,1);c.commit();expect('display_closed_'+name,shown(),(404,False));c.execute(away,v);c.commit();expect('display_open_after_'+name,shown(),(200,True))
        # A new request of the customer is queued: the earlier approved draft stays. The row left by the check above becomes that request.
        c.execute("UPDATE snapshot_v1.queue_job SET created_at=clock_timestamp(),deadline=clock_timestamp()+interval '5 minutes' WHERE request_key='display-newer-job'");c.commit()
        expect('display_new_request_does_not_hide_it',(shown(),old()),((200,True),404));c.execute("DELETE FROM snapshot_v1.queue_job WHERE request_key='display-newer-job'");c.commit()
        c.execute(text.replace('RETURN false','RETURN  false'),prepare=False);c.commit();expect('display_closed_original_rule_changed',shown(),(404,False))
        c.execute(text,prepare=False);c.commit();expect('display_open_after_original_rule_back',shown(),(200,True))
    # Neither login reaches a table or the other one's function.
    table='SELECT * FROM snapshot_v1.gm_accepted_display';call='SELECT * FROM snapshot_v1.'
    for role,queries in (('gm_customer_draft_reader',(table,'SELECT * FROM snapshot_v1.gm_display_principal',"UPDATE snapshot_v1.gm_accepted_display SET revoked_at=NULL",'SELECT * FROM snapshot_v1.gm_customer_draft_projection',call+"read_gm_customer_draft('x')",call+"gm_shown_current('a','b','c',1,'d','e')",call+"gm_shown_source_rows('a','b','c',1,'d')",call+"approve_gm_display('a','b','c',1,'d','e','f',now())",call+"revoke_gm_display('a','b','c',1,'d')")),
        ('gm_display_approver',(table,'SELECT * FROM snapshot_v1.gm_display_principal','UPDATE snapshot_v1.gm_display_principal SET active=false',"INSERT INTO snapshot_v1.gm_accepted_display DEFAULT VALUES",'SELECT * FROM snapshot_v1.gm_customer_draft_projection','SELECT * FROM snapshot_v1.artifact_receipt',call+"read_gm_accepted_draft_v1('x')",call+"gm_shown_admitted('a','b','c',1)"))):
        for i,q in enumerate(queries):
            with db(role) as c:
                try:c.execute(q)
                except errors.InsufficientPrivilege:expect(f'display_direct_{role}_{i}_denied',True,True);c.rollback()
                else:raise AssertionError(role+' '+q)
    def revoke(who):
        with db('gm_display_approver') as c:return c.execute('SELECT snapshot_v1.revoke_gm_display(%s,%s,%s,%s,%s)',(tenant,subject,job,gen,who)).fetchone()[0]
    expect('display_revoke_wrong_person',(revoke('display-stopped'),revoke(reviewer),shown()),(False,False,(200,True)))
    expect('display_revoked_for_good',(revoke('display-approver'),shown(),revoke('display-approver'),approve(),shown()),(True,(404,False),False,False,(404,False)))
    def where(): # while the customer program runs, the same database has the deployed name
        class Name:
            def __enter__(self):
                self.usual=pg.DB
                with pg.admin_connect() as c:pg.DB=c.execute("SELECT datname FROM pg_database WHERE datname IN (%s,'smarton')",(self.usual,)).fetchone()[0]
            def __exit__(self,*_):pg.DB=self.usual
        return Name()
    class Display:
        """The approved draft while the real customer program is asked for it."""
        def times(self,value):
            with where(),admin() as c:c.execute('UPDATE snapshot_v1.queue_job SET deadline='+value+' WHERE tenant_id=%s AND subject=%s AND request_key=ANY(%s)',(tenant,subject,jobs))
        def renew(self):self.times("clock_timestamp()+interval '5 minutes'") # the other views still use the run time; this keeps a slow runner out of it
        def over(self):self.times("greatest(created_at+interval '1 millisecond',"+PAST+')')
        def approve(self):
            with admin() as c:c.execute('DELETE FROM snapshot_v1.gm_accepted_display')
            expect('display_approved_for_the_program',(approve(u='14 minutes'),shown()),(True,(200,True)))
        def asked(self):
            with where(),admin() as c:c.execute('SET session_replication_role=replica');c.execute("INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,deadline) VALUES(%s,%s,'display-newer-job',clock_timestamp()+interval '5 minutes')",(tenant,subject))
        def revoke(self):
            with where():return revoke('display-approver')
        def close(self):
            with admin() as c:c.execute('SET session_replication_role=replica');c.execute("DELETE FROM snapshot_v1.queue_job WHERE request_key='display-newer-job'")
            for _ in range(50):
                if not rows("SELECT 1 FROM pg_stat_activity WHERE usename='gm_display_approver'"):break
                time.sleep(.1)
            # Back to the state before.
            with admin() as c:
                c.execute('DELETE FROM snapshot_v1.gm_accepted_display');c.execute('DELETE FROM snapshot_v1.gm_display_principal');c.execute(read(DOWN),prepare=False)
                c.execute("DELETE FROM snapshot_v1.membership WHERE tenant_id=%s AND subject LIKE 'display-%%'",(tenant,))
            self.renew();expect('display_end_same_schema',schema(),before);expect('display_end_old_reader_works',old_reader.latest(digest).status,200)
    return Display()
