"""Disposable fixture-only actual canonical grant + immutable source pin binding.
No claim, production activation, provider interaction, or external spend.
Run after 088 baseline and before terminal quarantine.
"""
import hashlib,json,os,time,threading
from pathlib import Path
from psycopg import errors
from datetime import datetime,timezone,timedelta
ROLES=('seo_aso_source_approver','seo_aso_source_importer','seo_aso_review_reader')
h=lambda x:hashlib.sha256(x if isinstance(x,bytes) else x.encode()).hexdigest()
def run_review_grant_binding_checks(admin,tls,expect,*,ca,ledger):
    db='smarton_seo_aso_review_fixture'; ca=Path(ca).resolve()
    if os.environ.get('SMARTON_SEO_ASO_DISPOSABLE_ONLY')!='yes' or os.environ.get('SMARTON_SEO_ASO_GRANT_BINDING_ONLY')!='yes' or os.environ.get('SMARTON_SEO_ASO_GRANT_RACE_ONLY')!='yes' or not ca.is_file() or os.environ.get('SMARTON_SEO_ASO_TEST_CA')!=str(ca): raise ValueError('fixture only')
    def guard(c,u):
        if (c.info.host,c.info.port,c.info.dbname,c.info.user,c.autocommit)!=('127.0.0.1',55432,db,u,False):raise ValueError('wrong fixture')
        if c.execute("SELECT current_database(),session_user,current_user,current_setting('server_version_num')::int/10000").fetchone()!=(db,u,u,16):raise ValueError('wrong server')
        if u!='smarton_ci' and (c.info.get_parameters().get('sslmode')!='verify-full' or Path(c.info.get_parameters().get('sslrootcert','')).resolve()!=ca or c.execute('SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone()!=(True,)):raise ValueError('wrong TLS')
    with admin() as c:
        guard(c,'smarton_ci')
        if c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()!=ledger:raise ValueError('canonical changed')
    for a in ROLES:
        with tls(a) as c:guard(c,a)
    pins={'A07':('marketing-seo-audit','5ec0893f676e98ae4e877236d53b858b4bc385e5a65d01c7cfaafdb8b5521fba','b7274628a81a59a7d4b499880f0660a65e77c1260b82aa616445e229215bea40'),
    'A08':('marketing-aso','78862870da726c04bd5df37c1aa05c18c76ca62c2077f41489dad493ad65454d','47a6874adb84a5d42b42a1379ce131fdb290ece8c636b2309be777275b726053')}
    rows={'A07':[('public_marketing_page_snapshot','page',b'{"schema":1,"locale":"en","captured_date":"2026-01-01","title_present":false,"description_present":false,"crawl_status":"allowed","index_status":"indexed"}')],
    'A08':[('public_apple_google_listing_snapshot','listing',b'{"schema":1,"locale":"en","captured_date":"2026-01-01","apple_title_present":false,"google_title_present":true}'),('authorized_app_store_aggregate','aggregate',b'{"schema":1,"locale":"en","period_start":"2025-12-01","period_end":"2025-12-31","product_views":100,"installs":5}'),('approved_product_facts','facts',b'{"schema":1,"approved_locale":"en","metadata_draft_permitted":true}')]}
    def call(actor,name,args,scope=None):
        with tls(actor) as c:
            guard(c,actor)
            t,s=scope or args[:2]
            for k,v in (('smarton.tenant',t),('smarton.seo_aso_subject',s)):c.execute('SELECT set_config(%s,%s,true)',(k,v))
            placeholders=['%s']*len(args)
            if name=='approve_revision':placeholders[-1]='%s::timestamptz'
            v=c.execute('SELECT snapshot_v1.seo_aso_'+name+'('+','.join(placeholders)+')',args).fetchone()[0]
            expect('review_scope_restored_'+name,c.execute("SELECT current_setting('smarton.seo_aso_subject',true)").fetchone()[0],s)
            return v
    def seed(role,suffix,wrong=None,missing_grant=False):
        t='seo-aso-binding-'+suffix;s='viewer';w='worker' if role=='A07' else 'actor';j='job';scope='scope';hold='hold';gen=1
        cols=('tenant_id','subject','job_id','worker_actor','lease_generation','role','skill','version','skill_sha256','envelope_sha256','manifest_sha256','role_job_sha256','authority_sha256','policy_version','scope_grant_id','scope_generation','reservation_id','reservation_generation','reserved_microusd','model','route','idempotency_key','deadline','lease_until','grant_expires_at','reservation_expires_at','max_input_tokens','max_output_tokens','fixture_only','active','kill_switch_clear','inputs_reviewed')
        origin=h('origin'); desc=sorted([[k,i,origin,1,h(b)] for k,i,b in rows[role]],key=lambda x:x[0])
        with admin() as c:
            guard(c,'smarton_ci');c.execute('INSERT INTO snapshot_v1.tenant VALUES(%s)',(t,))
            c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'viewer',true),(%s,%s,%s,true)",(t,s,t,w,'artifact_producer_'+role))
            period,now=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date,floor(extract(epoch FROM clock_timestamp()))::bigint").fetchone()
            c.execute("INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES(%s,%s,true,to_timestamp(%s))",(t,s,now+1200))
            c.execute("INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,revision,generation,lease_owner,lease_until,deadline) VALUES(%s,%s,%s,'RUNNING',1,1,%s,to_timestamp(%s),to_timestamp(%s))",(t,s,j,w,now+600,now+900))
            c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'RUNNING')",(t,s,j))
            c.execute("INSERT INTO snapshot_v1.budget(tenant_id,kind,period_start,currency,cap,held) VALUES(%s,'operating',%s,'USD',1000,1)",(t,period))
            c.execute("INSERT INTO snapshot_v1.reservation(tenant_id,request_key,kind,period_start,currency,amount) VALUES(%s,%s,'operating',%s,'USD',1)",(t,hold,period))
            c.execute("INSERT INTO snapshot_v1.outbox(tenant_id,request_key,state) VALUES(%s,%s,'HELD')",(t,hold))
            descriptor=c.execute("SELECT encode(sha256(convert_to((%s::jsonb)::text,'UTF8')),'hex')",(json.dumps(desc),)).fetchone()[0]
            skill,sh,env=pins[role]
            values=[t,s,j,w,1,role,skill,'w10-v1',sh,env,'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590',h('job'),h('authority'),'seo-aso-review-v1',scope,1,hold,1,10000,'gpt-fixture-only','gpt-primary','idem',now+900,now+600,now+600,now+600,1000,1000,True,True,True,True]
            if wrong:
                for key,value in wrong.items():values[cols.index(key)]=value
            if not missing_grant:c.execute('INSERT INTO snapshot_v1.role_attempt_grant('+','.join(cols)+') VALUES('+','.join(['%s']*len(cols))+')',values)
        a=(t,s,role,rev:=1)
        expect('binding_approve_'+suffix,call(ROLES[0],'approve_revision',(*a,h('approval'),descriptor,datetime.now(timezone.utc)+timedelta(minutes=10))),True)
        for k,i,b in rows[role]:expect('binding_source_'+suffix+'_'+k,call(ROLES[1],'append_source',(*a,k,i,origin,1,b,h(b))),True)
        source=call(ROLES[2],'review_current',a)
        expect('binding_pin_'+suffix,call(ROLES[2],'pin_review_attempt',(*a,j,w,gen,scope,1,h('job'),h('request'),source)),True)
        return (*a,j,w,gen)
    for role in ('A07','A08'):
        a=seed(role,role.lower()); t,s,r,rev,j,w,g=a
        request=call(ROLES[2],'bind_review_grant',a)
        expect('binding_exact_'+role,isinstance(request,str) and len(request)==64,True)
        expect('binding_current_'+role,call(ROLES[2],'review_grant_current',(*a,request)),True)
        expect('binding_one_shot_'+role,call(ROLES[2],'bind_review_grant',a),None)
        expect('binding_wrong_digest_'+role,call(ROLES[2],'review_grant_current',(*a,h('wrong'))),False)
        expect('binding_wrong_actor_'+role,call(ROLES[2],'review_grant_current',(*a[:5],s,g,request)),False)
        expect('binding_cross_scope_'+role,call(ROLES[2],'review_grant_current',(*a,request),scope=(t,w)),False)
        if role=='A07':
            with admin() as c:c.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s",(t,w))
            expect('binding_worker_deactivated',call(ROLES[2],'review_grant_current',(*a,request)),False)
            with admin() as c:c.execute("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject=%s",(t,w))
            expect('binding_worker_reactivation_no_replay',call(ROLES[2],'review_grant_current',(*a,request)),False)
        else:
            expect('binding_source_revoke',call(ROLES[0],'revoke_revision',(*a[:4],h('revoke'))),True)
            expect('binding_source_revoked_no_replay',call(ROLES[2],'review_grant_current',(*a,request)),False)
    a=seed('A07','grant-revoke');t,s,r,rev,j,w,g=a
    req=call(ROLES[2],'bind_review_grant',a)
    expect('binding_grant_before_revoke',call(ROLES[2],'review_grant_current',(*a,req)),True)
    with admin() as c:c.execute("UPDATE snapshot_v1.role_attempt_grant SET active=false,kill_switch_clear=false WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(t,s,j,g))
    expect('binding_grant_after_revoke_denied',call(ROLES[2],'review_grant_current',(*a,req)),False)
    for suffix,wrong,missing in [('missing',None,True),('policy',{'policy_version':'role-artifact-v2'},False),('skill',{'skill_sha256':h('wrong')},False),('job',{'role_job_sha256':h('other')},False),('scope',{'scope_generation':2},False),('inactive',{'active':False,'kill_switch_clear':False},False)]:
        a=seed('A07',suffix,wrong,missing)
        expect('binding_deny_'+suffix,call(ROLES[2],'bind_review_grant',a),None)
    # Separate transactions use current, actual PostgreSQL row locks. A
    # revocation transaction must be the observed blocking PID; neither a
    # sleep nor a timeout/error qualifies as a denial or evidence.
    def concurrent_denial(role,phase,revocation):
        label='binding_race_'+phase+'_'+revocation
        a=seed(role,'race-'+phase+'-'+revocation); t,s,r,rev,j,w,g=a
        req=None
        if phase=='current':
            req=call(ROLES[2],'bind_review_grant',a)
            expect(label+'_prebound',isinstance(req,str) and len(req)==64,True)
            expect(label+'_before',call(ROLES[2],'review_grant_current',(*a,req)),True)
        name='review_grant_current' if phase=='current' else 'bind_review_grant'
        args=(*a,req) if phase=='current' else a
        result=[]; waiter_pid=[]; ready=threading.Event(); done=threading.Event(); th=None
        def waiter():
            try:
                with tls(ROLES[2]) as c:
                    guard(c,ROLES[2])
                    c.execute("SET LOCAL lock_timeout='10s'")
                    c.execute("SET LOCAL statement_timeout='12s'")
                    for k,v in (('smarton.tenant',t),('smarton.seo_aso_subject',s)):c.execute('SELECT set_config(%s,%s,true)',(k,v))
                    waiter_pid.append(c.execute('SELECT pg_backend_pid()').fetchone()[0]);ready.set()
                    row=c.execute('SELECT snapshot_v1.seo_aso_'+name+'('+','.join(['%s']*len(args))+')',args).fetchone()
                    restored=c.execute("SELECT current_setting('smarton.seo_aso_subject',true)").fetchone()[0]
                    result.append(('row',row,restored))
            except Exception as e:result.append(('error',type(e).__name__,getattr(e,'sqlstate',None)))
            finally:ready.set();done.set()
        try:
            with admin() as holder:
                guard(holder,'smarton_ci')
                holder_pid=holder.execute('SELECT pg_backend_pid()').fetchone()[0]
                if revocation=='worker':
                    expect(label+'_holder',holder.execute("UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=%s AND subject=%s RETURNING active",(t,w)).fetchone(),(False,))
                else:
                    expect(label+'_holder',holder.execute("UPDATE snapshot_v1.role_attempt_grant SET active=false,kill_switch_clear=false WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s RETURNING active,kill_switch_clear",(t,s,j,g)).fetchone(),(False,False))
                th=threading.Thread(target=waiter,daemon=True);th.start()
                if not ready.wait(3) or not waiter_pid:raise AssertionError(label+'_waiter_connection')
                observed=False;deadline=time.monotonic()+3
                with admin() as monitor:
                    guard(monitor,'smarton_ci')
                    while time.monotonic()<deadline and not done.is_set():
                        monitor.execute('SELECT pg_stat_clear_snapshot()')
                        state=monitor.execute('SELECT wait_event_type,pg_blocking_pids(pid) FROM pg_stat_activity WHERE pid=%s',(waiter_pid[0],)).fetchone()
                        if state is not None and state[0]=='Lock' and holder_pid in state[1]:observed=True;break
                        time.sleep(.02)
                    expect(label+'_intended_blocker',observed,True)
                    expect(label+'_blocked_until_commit',done.is_set(),False)
            if not done.wait(13):raise AssertionError(label+'_waiter_timeout')
            expect(label+'_actual_denial',result,[('row',(False if phase=='current' else None,),s)])
        finally:
            if th is not None:th.join(13)
        with admin() as c:
            guard(c,'smarton_ci')
            expect(label+'_binding_rows',c.execute("SELECT count(*) FROM snapshot_v1.seo_aso_review_grant_binding WHERE tenant_id=%s AND subject=%s AND job_id=%s AND lease_generation=%s",(t,s,j,g)).fetchone()[0],1 if phase=='current' else 0)
            expect(label+'_attempt_rows',c.execute("SELECT count(*) FROM snapshot_v1.role_attempt WHERE tenant_id=%s AND subject=%s AND job_id=%s",(t,s,j)).fetchone()[0],0)
            expect(label+'_dispatch_rows',c.execute("SELECT count(*) FROM snapshot_v1.production_dispatch WHERE tenant_id=%s AND subject=%s AND job_id=%s",(t,s,j)).fetchone()[0],0)
            if revocation=='worker':
                c.execute("UPDATE snapshot_v1.membership SET active=true WHERE tenant_id=%s AND subject=%s",(t,w))
        if phase=='current' and revocation=='worker':
            expect(label+'_reactivation_denied',call(ROLES[2],'review_grant_current',(*a,req)),False)
        elif phase=='bind' and revocation=='grant':
            expect(label+'_fresh_binding_still_denied',call(ROLES[2],'bind_review_grant',a),None)
    with admin() as c:
        guard(c,'smarton_ci')
        expect('binding_exact_three_rows',c.execute('SELECT count(*) FROM snapshot_v1.seo_aso_review_grant_binding').fetchone()[0],3)
    # Both sorted membership orders tested (A07 viewer<worker; A08 actor<viewer).
    concurrent_denial('A07','bind','worker')
    concurrent_denial('A08','bind','grant')
    concurrent_denial('A08','current','worker')
    concurrent_denial('A07','current','grant')
    with admin() as c:
        guard(c,'smarton_ci')
        expect('binding_exact_five_rows',c.execute('SELECT count(*) FROM snapshot_v1.seo_aso_review_grant_binding').fetchone()[0],5)
        expect('binding_no_role_attempt',c.execute("SELECT count(*) FROM snapshot_v1.role_attempt WHERE tenant_id LIKE 'seo-aso-binding-%'").fetchone()[0],0)
        expect('binding_canonical_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        for role in ROLES:
            expect('binding_no_direct_table_'+role,c.execute("SELECT has_table_privilege(%s,'snapshot_v1.seo_aso_review_grant_binding','SELECT,INSERT,UPDATE,DELETE'),has_any_column_privilege(%s,'snapshot_v1.seo_aso_review_grant_binding','SELECT,INSERT,UPDATE,REFERENCES')",(role,role)).fetchone(),(False,False))
            expect('binding_private_member_'+role,c.execute("SELECT has_function_privilege(%s,'snapshot_v1.seo_aso_review_member_lock(text,text,text)','EXECUTE')",(role,)).fetchone(),(False,))
