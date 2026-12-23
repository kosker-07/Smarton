"""Additive actual PG16/TLS race and privilege checks; no provider or live data.

Run only AFTER original 230 baseline and reviewed vault overlay checks. Final
recovery test quarantines this disposable database; no later open recovery work.
No mutation of existing candidate files or canonical migration ledger.
"""
from datetime import datetime,timezone,timedelta
from hashlib import sha256
from uuid import uuid4
from contextlib import closing
import os,time,threading
from psycopg import errors
from internal.skills.higgsfield_transport import MediaScope,Brief,MODEL_VIDEO,_make_binding
from internal.skills.media_postgres import MediaPostgresRepository
from internal.vault.media_credentials_proposal import AccountBinding,FixtureMediaCipher,WireClaim,envelope_sha256,wire_sha256,parse_resolution,match_presend
from cr18_media_vault_pg_checks import ROLES,TABLES

# Exact reviewed overlay signature inventory. No dynamically expanded privileges.
FUNCTIONS={
 'media_vault_scope_ok(text,text,text)':(),
 'media_vault_register_account(text,text,text,text,text,timestamptz)':('media_account_verifier',),
 'media_vault_revoke_account(text,text)':('media_account_verifier',),
 'media_vault_grant_admin(text,text,text,text,timestamptz)':('media_vault_admin_issuer',),
 'media_vault_revoke_admin(text,text,text)':('media_vault_admin_issuer',),
 'media_vault_admin_current(text,text,text)':(),
 'media_vault_status(text,text,text)':('media_vault_writer',),
 'media_vault_approve_order(text,text,text,uuid,text,bigint,text,text,timestamptz)':('media_vault_admin_issuer',),
 'media_vault_apply_order(text,text,text,uuid,text,text,bytea,bytea)':('media_vault_writer',),
 'media_wire_policy_metadata(text,text,text,text,text)':('media_wire_policy_reviewer',),
 'media_wire_policy_approve(text,text,text,text,text,text,text,text,bigint,text,timestamptz)':('media_wire_policy_reviewer',),
 'media_wire_policy_revoke(text,text,text,text,text,bigint)':('media_wire_policy_reviewer',),
 'media_vault_claim_check(text,text,text,text,text,text,text,bigint,bigint,uuid,uuid,text,text)':(),
 'resolve_media_cipher(text,text,text,text,text,text,text,bigint,bigint,uuid,uuid,text,text,text)':('media_runtime',),
 'media_apply_vault_internal(text,text,text,text,text,text,text,bigint,text,text,bigint,uuid,uuid,uuid,text,text,bytea,boolean,text,integer,timestamptz)':(),
 'media_apply(text,text,text,text,text,text,text,bigint,text,text,bigint,uuid,uuid,uuid,text,text,bytea,boolean,text,integer,timestamptz)':('media_runtime','media_reconciler'),
 'media_vault_presend(text,text,text,text,text,text,text,bigint,bigint,uuid,uuid,text,text,text)':('media_runtime',),
}
RESOLVE='SELECT snapshot_v1.resolve_media_cipher(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s::uuid,%s,%s,%s)'
PRESEND='SELECT snapshot_v1.media_vault_presend(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s::uuid,%s,%s,%s)'
APPROVE_ORDER='SELECT snapshot_v1.media_vault_approve_order(%s,%s,%s,%s::uuid,%s,%s,%s,%s,%s)'
APPLY_ORDER='SELECT snapshot_v1.media_vault_apply_order(%s,%s,%s,%s::uuid,%s,%s,%s,%s)'
POLICY_META='SELECT snapshot_v1.media_wire_policy_metadata(%s,%s,%s,%s,%s)'
POLICY_APPROVE='SELECT snapshot_v1.media_wire_policy_approve(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)'

def run_vault_race_checks(pg,admin,tls,expect,ca,ledger):
    guard=(pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.environ.get('SMARTON_CR18_DISPOSABLE_ONLY'),os.environ.get('SMARTON_CR18_VAULT_FIXTURE_ONLY'),os.environ.get('SMARTON_CR18_VAULT_RACE_ONLY'))
    if guard!=('127.0.0.1','55432','smarton_ci','cr18_disposable_test_only','yes','yes','yes'):raise AssertionError('vault_race_fixture_only')
    with admin() as c:
        expect('vault_race_actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        expect('vault_race_overlay_present',c.execute("SELECT to_regclass('snapshot_v1.media_vault_current') IS NOT NULL").fetchone(),(True,))
        expect('vault_race_ledger_before',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('vault_race_recovery_initial_open',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('OPEN',))
    def digest(value):return sha256(('cr18-race-fixture-'+value).encode('ascii')).hexdigest()
    now=lambda:int(time.time()*1000)
    expiry=lambda minutes:datetime.now(timezone.utc)+timedelta(minutes=minutes)
    def settings(c,s,worker):
        for k,v in (('smarton.tenant',s.tenant),('smarton.media_subject',s.subject),('smarton.media_account',s.account_ref),('smarton.media_worker',worker)):
            c.execute('SELECT set_config(%s,%s,true)',(k,v))
    def call(role,s,worker,query,args):
        with tls(role) as c:
            settings(c,s,worker);return c.execute(query,args).fetchone()
    def make_fixture(name):
        s=MediaScope('vault-race-'+name+'-tenant','vault-race-subject','vault-race-job','vault-race-intent','vault-race-account','A05')
        worker='vault-race-worker';period=datetime.now(timezone.utc).date().replace(day=1)
        account=AccountBinding(s.tenant,s.account_ref,digest(name+'-account'),digest(name+'-proof'),digest(name+'-config'))
        brief=Brief(MODEL_VIDEO,'Synthetic race fixture only',5,'9:16');binding=_make_binding(s,brief,frozenset({MODEL_VIDEO}),None,3600)
        with admin() as c:
            c.execute('INSERT INTO snapshot_v1.tenant VALUES(%s)',(s.tenant,))
            for subject in (s.subject,worker):c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'operator',true)",(s.tenant,subject))
            c.execute("INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(s.tenant,s.subject))
            c.execute("INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,revision,generation,lease_owner,lease_until,deadline) VALUES(%s,%s,%s,'RUNNING',1,1,%s,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')",(s.tenant,s.subject,s.job,worker))
            c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'RUNNING')",(s.tenant,s.subject,s.job))
            c.execute('INSERT INTO snapshot_v1.media_cap(tenant_id,period_start,owner_cap_sha256,cap,stopped) VALUES(%s,%s,%s,100,false)',(s.tenant,period,digest(name+'-cap')))
            c.execute("INSERT INTO snapshot_v1.media_prepaid(tenant_id,account_ref,account_sha256,balance_evidence_sha256,owner_ceiling_sha256,available_ceiling,valid_until,stopped) VALUES(%s,%s,%s,%s,%s,100,clock_timestamp()+interval '1 hour',false)",(s.tenant,s.account_ref,account.account_sha256,digest(name+'-balance'),digest(name+'-ceiling')))
            c.execute("INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,period_start,model,retention_seconds,replay_seconds,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,20,%s,%s,3600,300,clock_timestamp()+interval '1 hour')",(s.tenant,s.subject,s.job,s.intent,s.account_ref,s.role,worker,binding.fingerprint,period,MODEL_VIDEO))
        ids=(s.tenant,s.account_ref,s.subject);jobids=(s.tenant,s.subject,s.job,s.intent,s.account_ref)
        def f(role,query,args):return call(role,s,worker,query,args)
        expect(name+'_account_enroll',f('media_account_verifier','SELECT snapshot_v1.media_vault_register_account(%s,%s,%s,%s,%s,%s)',(s.tenant,s.account_ref,account.account_sha256,account.account_evidence_sha256,account.configuration_sha256,expiry(30))),(True,))
        expect(name+'_admin_enroll',f('media_vault_admin_issuer','SELECT snapshot_v1.media_vault_grant_admin(%s,%s,%s,%s,%s)',(*ids,digest(name+'-mfa'),expiry(20))),(True,))
        key_loads=[]
        def fixture_key(version):key_loads.append(version);return b'k'*32
        cipher=FixtureMediaCipher(key_loader=fixture_key,version='fixture-race-v1',fixture_enabled=True);secret=b'CR18-FIXTURE-ONLY:race-synthetic'
        def prepare_rotate(gen):
            e=cipher.seal(account,gen+1,secret);ord=str(uuid4())
            expect(name+'_approve_rotate_'+str(gen),f('media_vault_admin_issuer',APPROVE_ORDER,(*ids,ord,'rotate',gen,envelope_sha256(e),digest(name+'-rotate-'+str(gen)),expiry(10))),(True,))
            return e,(*ids,ord,e.ref,e.version,e.nonce,e.ciphertext)
        e1,order=prepare_rotate(0);expect(name+'_rotate_one',f('media_vault_writer',APPLY_ORDER,order),(True,))
        for kind,role in (('owner','media_owner_approver'),('quote','media_quote_reviewer'),('rights','media_rights_reviewer'),('a15_preflight','media_a15_reviewer')):
            with tls(role) as c:
                settings(c,s,worker);ids4=jobids[:4];d=c.execute('SELECT snapshot_v1.media_binding_digest(%s,%s,%s,%s)',ids4).fetchone()[0]
                expect(name+'_original_'+kind,c.execute('SELECT snapshot_v1.media_approve(%s,%s,%s,%s,%s,%s,%s,%s)',(*ids4,kind,d,digest(name+'-'+kind),expiry(15))).fetchone(),(True,))
        def policy(gen):
            m=f('media_wire_policy_reviewer',POLICY_META,jobids)[0];expect(name+'_policy_gen_'+str(gen),m['generation'],gen)
            expect(name+'_policy_approved_'+str(gen),f('media_wire_policy_reviewer',POLICY_APPROVE,(*jobids,m['grant'],m['account'],m['config'],gen,digest(name+'-policy-'+str(gen)),expiry(10))),(True,))
        policy(1)
        repo=MediaPostgresRepository(runtime=lambda:tls('media_runtime'),expected_database=pg.DB,expected_tls_ca=str(ca),scope=s,worker_actor=worker,lease_generation=1,seal_locator=lambda aad,raw:b'fixture-race-private-locator'*2)
        r=repo.prepare(binding);expect(name+'_hold_created',r is not None,True)
        def claim(short=False):
            if short:
                with admin() as c:c.execute("UPDATE snapshot_v1.queue_job SET lease_until=clock_timestamp()+interval '2.2 seconds' WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(s.tenant,s.subject,s.job))
            expect(name+'_claim',repo.authorize_io(r,'submit'),True)
            token,p=repo._claims[(r.idempotency_key,r.revision)];w=WireClaim(p,worker,1,token)
            return (s.tenant,s.subject,s.job,s.intent,s.account_ref,s.role,worker,1,r.revision,r.idempotency_key,token,'submit',r.fingerprint,wire_sha256(w)),w
        return dict(s=s,worker=worker,period=period,account=account,cipher=cipher,key_loads=key_loads,secret=secret,repo=repo,record=r,claim=claim,f=f,prepare_rotate=prepare_rotate,e1=e1)

    def check_held(f,label):
        s=f['s']
        with admin() as c:
            expect(label+'_cap_hold',c.execute('SELECT held,settled FROM snapshot_v1.media_cap WHERE (tenant_id,period_start)=(%s,%s)',(s.tenant,f['period'])).fetchone(),(20,0))
            expect(label+'_prepaid_hold',c.execute('SELECT held,settled FROM snapshot_v1.media_prepaid WHERE (tenant_id,account_ref)=(%s,%s)',(s.tenant,s.account_ref)).fetchone(),(20,0))
            expect(label+'_no_consumed_presend',c.execute('SELECT presend_at FROM snapshot_v1.media_intent WHERE (tenant_id,subject,job_id,intent)=(%s,%s,%s,%s)',(s.tenant,s.subject,s.job,s.intent)).fetchone(),(None,))
            expect(label+'_immutable_consumed_history_zero',c.execute('SELECT count(*) FROM snapshot_v1.media_vault_claim_binding WHERE (tenant_id,subject,job_id,intent)=(%s,%s,%s,%s) AND consumed_at IS NOT NULL',(s.tenant,s.subject,s.job,s.intent)).fetchone(),(0,))
    def deny_release(f,resolved,row,label):
        count=len(f['key_loads'])
        try:f['cipher'].release_fixture_after_presend(f['account'],resolved,row,now_ms=now())
        except ValueError:pass
        else:raise AssertionError(label+'_release_allowed')
        expect(label+'_no_key_load',len(f['key_loads']),count)

    def execute_wait(f,args,query,holder_factory,hold_action,label,*,wait_until_ms=None):
        """Actual second DB session lock wait; require observed pg_stat_activity Lock.

        Holder commits after observed waiter. Never pass by query cancellation,
        lock_timeout, deadlock or generic exception; require returned SQL row.
        """
        result=[];pid=[];ready=threading.Event();done=threading.Event();thread=None
        def worker():
            try:
                with tls('media_runtime') as c:
                    settings(c,f['s'],f['worker']);c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='5s'")
                    pid.append(c.execute('SELECT pg_backend_pid()').fetchone()[0]);ready.set()
                    result.append(('row',c.execute(query,args).fetchone()))
            except Exception as e:result.append(('error',type(e).__name__))
            finally:ready.set();done.set()
        try:
            with holder_factory() as holder:
                holder_pid=holder.execute('SELECT pg_backend_pid()').fetchone()[0]
                hold_action(holder)
                thread=threading.Thread(target=worker,daemon=True);thread.start()
                if not ready.wait(2) or not pid:raise AssertionError(label+'_waiter_connection')
                wait_deadline=time.monotonic()+1.5;observed=False
                with admin() as monitor:
                    while time.monotonic()<wait_deadline and not done.is_set():
                        monitor.execute('SELECT pg_stat_clear_snapshot()')
                        state=monitor.execute('SELECT wait_event_type,pg_blocking_pids(pid) FROM pg_stat_activity WHERE pid=%s',(pid[0],)).fetchone()
                        if state is not None and state[0]=='Lock' and set(state[1])=={holder_pid}:observed=True;break
                        time.sleep(.02)
                expect(label+'_observed_intended_holder_lock_wait',observed,True)
                if wait_until_ms is not None:
                    # Absolute DATABASE-clock expiry, no host-clock offset
                    # assumption; waiter must still return a row, not timeout.
                    holder.execute("SELECT pg_sleep(GREATEST(0,(%s::numeric-extract(epoch FROM clock_timestamp())*1000)/1000)::double precision)",(wait_until_ms,))
                    db_now=holder.execute("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint").fetchone()[0]
                    expect(label+'_expired_db_clock_before_holder_commit',db_now>=wait_until_ms,True)
                expect(label+'_blocked_until_commit',done.is_set(),False)
            # Holder committed: query must return rather than hit lock timeout.
            if not done.wait(6):raise AssertionError(label+'_waiter_timeout')
            expect(label+'_no_query_failure',[x[0] for x in result],['row'])
            return result[0][1]
        finally:
            if thread is not None:thread.join(6)

    # Actual cluster role inventory, including roles independently provisioned
    # by A13 migrations and non-login application group roles. Trusted schema
    # owner, disposable superuser/admin and built-in PostgreSQL roles are not
    # claimed to be unprivileged; test no application membership in broad roles.
    with admin() as c:
        roles=[r[0] for r in c.execute("SELECT rolname FROM pg_roles WHERE NOT rolsuper AND rolname NOT IN ('snapshot_owner','smarton_ci') AND rolname !~ '^pg_' ORDER BY rolname").fetchall()]
        expect('vault_race_actual_role_inventory_contains_fixture',set(pg.ROLES)-{'snapshot_owner','smarton_ci'}<=set(roles),True)
        expect('vault_race_schema_owner',c.execute("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='snapshot_v1'").fetchone(),('snapshot_owner',))
        expect('vault_race_schema_no_public_acl',c.execute("SELECT count(*) FROM pg_namespace n CROSS JOIN LATERAL aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a WHERE n.nspname='snapshot_v1' AND a.grantee=0").fetchone(),(0,))
        for role in roles:
            expect('vault_race_schema_no_nonowner_create_'+role,c.execute("SELECT has_schema_privilege(%s,'snapshot_v1','CREATE')",(role,)).fetchone(),(False,))
            expect('vault_race_no_broad_role_membership_'+role,c.execute("SELECT pg_has_role(%s,'snapshot_owner','MEMBER'),pg_has_role(%s,'pg_read_all_data','MEMBER'),pg_has_role(%s,'pg_write_all_data','MEMBER')",(role,role,role)).fetchone(),(False,False,False))
        for role in (*ROLES,'media_runtime','media_reconciler'):
            expect('vault_race_overlay_role_usage_only_'+role,c.execute("SELECT has_schema_privilege(%s,'snapshot_v1','USAGE'),has_schema_privilege(%s,'snapshot_v1','CREATE')",(role,role)).fetchone(),(True,False))
            expect('vault_race_overlay_role_no_memberships_'+role,c.execute('SELECT NOT EXISTS(SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member WHERE r.rolname=%s)',(role,)).fetchone(),(True,))
        # Detect additional overloads/functions instead of only validating the
        # known signatures. OIDs avoid aliases in type display/search_path.
        expected_oids=set()
        for signature in FUNCTIONS:
            oid=c.execute('SELECT to_regprocedure(%s)::oid',('snapshot_v1.'+signature,)).fetchone()[0]
            if oid is None:raise AssertionError('vault_race_missing_function_'+signature.split('(')[0])
            expected_oids.add(oid)
        actual_oids={r[0] for r in c.execute("SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND (p.proname LIKE 'media_vault_%' OR p.proname LIKE 'media_wire_policy_%' OR p.proname IN ('resolve_media_cipher','media_apply','media_apply_vault_internal'))").fetchall()}
        expect('vault_race_exact_function_inventory',actual_oids,expected_oids)
        for table in TABLES:
            qname='snapshot_v1.'+table
            row=c.execute("SELECT pg_get_userbyid(relowner),relrowsecurity,relforcerowsecurity FROM pg_class WHERE oid=%s::regclass",(qname,)).fetchone()
            expect('vault_race_table_owner_force_'+table,row,('snapshot_owner',True,True))
            grants=c.execute("SELECT DISTINCT CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END FROM pg_class x CROSS JOIN LATERAL aclexplode(coalesce(x.relacl,acldefault('r',x.relowner))) a WHERE x.oid=%s::regclass ORDER BY 1",(qname,)).fetchall()
            expect('vault_race_table_owner_only_'+table,grants,[('snapshot_owner',)])
            for role in roles:
                expect('vault_race_no_nonowner_table_'+role+'_'+table,c.execute("SELECT has_table_privilege(%s,%s,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),has_any_column_privilege(%s,%s,'SELECT,INSERT,UPDATE,REFERENCES')",(role,qname,role,qname)).fetchone(),(False,False))
        for signature,allowed in FUNCTIONS.items():
            qname='snapshot_v1.'+signature;name=signature.split('(')[0]
            owner,definer,volatile,config=c.execute("SELECT pg_get_userbyid(proowner),prosecdef,provolatile,proconfig FROM pg_proc WHERE oid=%s::regprocedure",(qname,)).fetchone()
            expect('vault_race_function_owner_definer_volatile_'+name,(owner,definer,volatile),('snapshot_owner',True,'v'))
            expect('vault_race_function_fixed_search_path_'+name,[x.replace(' ','') for x in (config or [])],['search_path=pg_catalog,pg_temp'])
            grants=c.execute("SELECT DISTINCT CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid=%s::regprocedure AND a.privilege_type='EXECUTE' ORDER BY 1",(qname,)).fetchall()
            expect('vault_race_function_exact_acl_'+name,grants,[(r,) for r in sorted(set(allowed)|{'snapshot_owner'})])
            for role in roles:
                expect('vault_race_nonowner_function_'+role+'_'+name,c.execute('SELECT has_function_privilege(%s,%s,\'EXECUTE\')',(role,qname)).fetchone(),(role in allowed,))
    # Actual direct-role attempts, not merely catalog ACL assertions.
    direct=(('table','SELECT count(*) FROM snapshot_v1.media_vault_current'),
            ('scope_helper','SELECT snapshot_v1.media_vault_scope_ok(NULL::text,NULL::text,NULL::text)'),
            ('admin_helper','SELECT snapshot_v1.media_vault_admin_current(NULL::text,NULL::text,NULL::text)'),
            ('claim_helper','SELECT snapshot_v1.media_vault_claim_check(NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::bigint,NULL::bigint,NULL::uuid,NULL::uuid,NULL::text,NULL::text)'),
            ('private_original','SELECT snapshot_v1.media_apply_vault_internal(NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::bigint,NULL::text,NULL::text,NULL::bigint,NULL::uuid,NULL::uuid,NULL::uuid,NULL::text,NULL::text,NULL::bytea,NULL::boolean,NULL::text,NULL::integer,NULL::timestamptz)'))
    for role in (*ROLES,'media_runtime','media_reconciler'):
        for label,query in direct:
            try:
                with tls(role) as c:c.execute(query)
            except errors.InsufficientPrivilege:expect('vault_race_direct_denied_'+role+'_'+label,True,True)
            else:raise AssertionError('vault_race_unexpected_direct_privilege')

    # Key rotation commits while exact prior resolved pre-send is blocked on current row.
    f=make_fixture('key');args,claim=f['claim']();resolved=parse_resolution(claim,f['account'],f['f']('media_runtime',RESOLVE,args)[0],now_ms=now())
    _,order=f['prepare_rotate'](1)
    def rotate_hold(c):
        settings(c,f['s'],f['worker']);expect('vault_race_rotate_holder',c.execute(APPLY_ORDER,order).fetchone(),(True,))
    denied=execute_wait(f,args,PRESEND,lambda:tls('media_vault_writer'),rotate_hold,'vault_race_key_rotation')
    expect('vault_race_key_stale_presend_denied',denied,(None,));deny_release(f,resolved,denied[0],'vault_race_key_rotation');check_held(f,'vault_race_key_rotation')
    # Ordinary schema owner SELECT is still subjected to FORCE RLS; owner is
    # trusted to administer DDL, so not a claim of protection from owner DDL.
    with tls('snapshot_owner') as c:
        settings(c,f['s'],f['worker'])
        for table in TABLES:expect('vault_race_owner_ordinary_rls_'+table,c.execute('SELECT count(*) FROM snapshot_v1.'+table).fetchone(),(0,))

    # Account revocation committed while a resolver waits; ciphertext must not return.
    f=make_fixture('account');args,claim=f['claim']()
    def revoke_account_hold(c):
        settings(c,f['s'],f['worker']);expect('vault_race_account_revoke_holder',c.execute('SELECT snapshot_v1.media_vault_revoke_account(%s,%s)',(f['s'].tenant,f['s'].account_ref)).fetchone(),(True,))
    denied=execute_wait(f,args,RESOLVE,lambda:tls('media_account_verifier'),revoke_account_hold,'vault_race_account_revoke')
    expect('vault_race_account_no_cipher_after_wait',denied,(None,));check_held(f,'vault_race_account_revoke')

    # Expiry during cap-row lock wait, both credential resolution and pre-send.
    for phase in ('resolve','presend'):
        f=make_fixture('expiry-'+phase);args,claim=f['claim'](short=True);resolved=None
        if phase=='presend':resolved=parse_resolution(claim,f['account'],f['f']('media_runtime',RESOLVE,args)[0],now_ms=now())
        def cap_hold(c):
            expect('vault_race_expiry_holder_'+phase,c.execute('SELECT held FROM snapshot_v1.media_cap WHERE (tenant_id,period_start)=(%s,%s) FOR UPDATE',(f['s'].tenant,f['period'])).fetchone(),(20,))
        denied=execute_wait(f,args,RESOLVE if phase=='resolve' else PRESEND,admin,cap_hold,'vault_race_expiry_'+phase,wait_until_ms=claim.permit.expiry_ms+80)
        expect('vault_race_expiry_denied_'+phase,denied,(None,))
        if resolved is not None:deny_release(f,resolved,denied[0],'vault_race_expiry_'+phase)
        check_held(f,'vault_race_expiry_'+phase)

    # MUST BE LAST: actual recovery shared-lock waiter sees committed irreversible
    # quarantine within this throwaway database. No restore/reopen or later work.
    f=make_fixture('recovery');args,claim=f['claim']()
    def quarantine_hold(c):
        expect('vault_race_quarantine_holder',c.execute("UPDATE snapshot_v1.recovery_control SET state='QUARANTINED',quarantined_at=clock_timestamp() WHERE singleton AND state='OPEN' RETURNING state").fetchone(),('QUARANTINED',))
    denied=execute_wait(f,args,RESOLVE,admin,quarantine_hold,'vault_race_recovery_quarantine')
    expect('vault_race_quarantine_no_cipher',denied,(None,));check_held(f,'vault_race_recovery_quarantine')
    with admin() as c:
        expect('vault_race_final_quarantined',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('QUARANTINED',))
        expect('vault_race_canonical_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('vault_race_no_gpt_spend',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
