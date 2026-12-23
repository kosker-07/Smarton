"""Actual disposable PG16-only proof. Run after runtime callback and before terminal quarantine."""
from datetime import datetime, timezone
from hashlib import sha256
import os,time,threading
from uuid import uuid4
from psycopg import errors
from pathlib import Path
from internal.skills.higgsfield_transport import MediaScope, Brief, MODEL_VIDEO, _make_binding
from internal.skills.higgsfield_https_fixture import FIXTURE_SCOPE
from internal.skills.media_postgres import MediaPostgresRepository

RELEASE="SELECT snapshot_v1.media_release_never_claimed(%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s)"
def run_no_send_release_race_checks(pg,admin,tls,expect,ca,ledger):
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB,os.environ.get('SMARTON_CR18_DISPOSABLE_ONLY'),os.environ.get('SMARTON_CR18_VAULT_FIXTURE_ONLY'),os.environ.get('SMARTON_CR18_RUNTIME_ONLY'),os.environ.get('SMARTON_CR18_RELEASE_ONLY'),os.environ.get('SMARTON_CR18_RELEASE_RACE_ONLY'))!=('127.0.0.1','55432','smarton_ci','cr18_disposable_test_only','smarton_w07_service','yes','yes','yes','yes','yes'):
        raise AssertionError('no_send_disposable_only')
    root=Path(__file__).resolve().parents[2]
    with admin() as c:
        expect('nosend_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        expect('nosend_recovery_open',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('OPEN',))
        expect('nosend_ledger_before',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('nosend_race_overlay_present',c.execute("SELECT to_regclass('snapshot_v1.media_no_send_release') IS NOT NULL").fetchone(),(True,))
    def settings(c,s,w):
        for k,v in (('smarton.tenant',s.tenant),('smarton.media_subject',s.subject),('smarton.media_account',s.account_ref),('smarton.media_worker',w)):
            c.execute('SELECT set_config(%s,%s,true)',(k,v))
    def call(role,s,w,query,args):
        with tls(role) as c:
            expect('nosend_actual_tls_'+role,c.execute('SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone(),(True,))
            settings(c,s,w);return c.execute(query,args).fetchone()
    def identity(s):return (s.tenant,s.subject,s.job,s.intent)
    def release_args(s,w,r):return (*identity(s),s.account_ref,w,1,r.revision,r.idempotency_key,r.fingerprint)
    def revoke(s,w):
        expect('nosend_authority_revoke',call('media_authority',s,w,"UPDATE snapshot_v1.media_grant SET active=false WHERE (tenant_id,subject,job_id,intent)=(%s,%s,%s,%s) RETURNING active",identity(s)),(False,))
    period=datetime.now(timezone.utc).date().replace(day=1)
    def fixture(suffix):
        s=MediaScope('nosend-race-'+suffix+'-tenant','nosend-race-subject','nosend-race-job','nosend-race-intent','nosend-race-account','A05');w='nosend-race-worker'
        h=lambda v:sha256(('nosend-race-'+suffix+'-'+v).encode()).hexdigest()
        binding=_make_binding(s,Brief(MODEL_VIDEO,'No-send review fixture',5,'9:16'),frozenset({MODEL_VIDEO}),None,3600)
        with admin() as c:
            c.execute('INSERT INTO snapshot_v1.tenant VALUES(%s)',(s.tenant,))
            for sub in (s.subject,w):c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'operator',true)",(s.tenant,sub))
            c.execute("INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(s.tenant,s.subject))
            c.execute("INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,revision,generation,lease_owner,lease_until,deadline) VALUES(%s,%s,%s,'RUNNING',1,1,%s,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')",(s.tenant,s.subject,s.job,w))
            c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'RUNNING')",(s.tenant,s.subject,s.job))
            c.execute('INSERT INTO snapshot_v1.media_cap(tenant_id,period_start,owner_cap_sha256,cap,stopped) VALUES(%s,%s,%s,100,false)',(s.tenant,period,h('cap')))
            c.execute("INSERT INTO snapshot_v1.media_prepaid(tenant_id,account_ref,account_sha256,balance_evidence_sha256,owner_ceiling_sha256,available_ceiling,valid_until,stopped) VALUES(%s,%s,%s,%s,%s,100,clock_timestamp()+interval '1 hour',false)",(s.tenant,s.account_ref,h('account'),h('balance'),h('ceiling')))
            c.execute("INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,period_start,model,retention_seconds,replay_seconds,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,20,%s,%s,3600,300,clock_timestamp()+interval '1 hour')",(*identity(s),s.account_ref,s.role,w,binding.fingerprint,period,MODEL_VIDEO))
        for kind,role in (('owner','media_owner_approver'),('quote','media_quote_reviewer'),('rights','media_rights_reviewer'),('a15_preflight','media_a15_reviewer')):
            with tls(role) as c:
                settings(c,s,w);digest=c.execute('SELECT snapshot_v1.media_binding_digest(%s,%s,%s,%s)',identity(s)).fetchone()[0]
                expect('nosend_'+suffix+'_approve_'+kind,c.execute("SELECT snapshot_v1.media_approve(%s,%s,%s,%s,%s,%s,%s,clock_timestamp()+interval '15 minutes')",(*identity(s),kind,digest,h(kind))).fetchone(),(True,))
        repo=MediaPostgresRepository(runtime=lambda:tls('media_runtime'),expected_database=pg.DB,expected_tls_ca=str(ca),scope=s,worker_actor=w,lease_generation=1,seal_locator=lambda aad,raw:b'fixture-no-send-private-locator'*2)
        r=repo.prepare(binding);expect('nosend_'+suffix+'_prepare',r is not None,True)
        return s,w,repo,r,binding
    def balances(s,amount,label):
        with admin() as c:
            expect(label+'_cap',c.execute('SELECT held,settled FROM snapshot_v1.media_cap WHERE (tenant_id,period_start)=(%s,%s)',(s.tenant,period)).fetchone(),(amount,0))
            expect(label+'_prepaid',c.execute('SELECT held,settled FROM snapshot_v1.media_prepaid WHERE (tenant_id,account_ref)=(%s,%s)',(s.tenant,s.account_ref)).fetchone(),(amount,0))
    claim_sql="""SELECT snapshot_v1.media_apply(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s::uuid,%s::uuid,%s,%s,%s,%s,%s,%s,%s)"""
    def claim_args(s,w,r):
        return (*identity(s),s.account_ref,s.role,w,1,'submit',r.fingerprint,r.revision,r.idempotency_key,str(uuid4()),None,None,None,None,None,None,None,None)
    def run_wait(s,w,holder_role,hold,waiter_role,query,args,label):
        """Only actual intended-holder lock then successfully returned row counts."""
        ready=threading.Event();done=threading.Event();pids=[];result=[];th=None
        def waiter():
            try:
                with tls(waiter_role) as c:
                    settings(c,s,w)
                    c.execute("SET LOCAL lock_timeout='3s'");c.execute("SET LOCAL statement_timeout='5s'")
                    pids.append(c.execute('SELECT pg_backend_pid()').fetchone()[0]);ready.set()
                    result.append(('row',c.execute(query,args).fetchone()))
            except Exception as e:result.append(('error',type(e).__name__))
            finally:ready.set();done.set()
        try:
            with tls(holder_role) as holder:
                settings(holder,s,w)
                expect(label+'_holder_tls',holder.execute('SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone(),(True,))
                pid=holder.execute('SELECT pg_backend_pid()').fetchone()[0]
                hold(holder)
                th=threading.Thread(target=waiter,daemon=True);th.start()
                if not ready.wait(2) or not pids:raise AssertionError(label+'_waiter_connection')
                end=time.monotonic()+1.5;observed=False
                with admin() as monitor:
                    while time.monotonic()<end and not done.is_set():
                        monitor.execute('SELECT pg_stat_clear_snapshot()')
                        row=monitor.execute('SELECT wait_event_type,pg_blocking_pids(pid) FROM pg_stat_activity WHERE pid=%s',(pids[0],)).fetchone()
                        if row and row[0]=='Lock' and set(row[1])=={pid}:observed=True; break
                        time.sleep(.02)
                expect(label+'_intended_holder_lock_wait',observed,True)
                expect(label+'_blocked_until_commit',done.is_set(),False)
            if not done.wait(6):raise AssertionError(label+'_waiter_timeout')
            expect(label+'_no_query_failure',[x[0] for x in result],['row'])
            return result[0][1]
        finally:
            if th is not None:th.join(6)
    def audit(s):
        with admin() as c:return c.execute('SELECT prior_revision,reserved,reason FROM snapshot_v1.media_no_send_release WHERE (tenant_id,subject,job_id,intent)=(%s,%s,%s,%s)',identity(s)).fetchall()
    def inspect_intent(s):
        with admin() as c:return c.execute('SELECT state,blocked,settled,request_id,submit_attempts,presend_at,revision FROM snapshot_v1.media_intent WHERE (tenant_id,subject,job_id,intent)=(%s,%s,%s,%s)',identity(s)).fetchone()

    # Real authority revocation locks the exact grant. Reconciler must wait,
    # then see the committed revocation and release the untouched reservation.
    s,w,repo,r,_=fixture('revocation')
    args=release_args(s,w,r)
    def revoke_holder(c):
        expect('nosend_race_revocation_holder',c.execute("UPDATE snapshot_v1.media_grant SET active=false WHERE (tenant_id,subject,job_id,intent)=(%s,%s,%s,%s) RETURNING active",identity(s)).fetchone(),(False,))
    expect('nosend_race_revoke_then_release',run_wait(s,w,'media_authority',revoke_holder,'media_reconciler',RELEASE,args,'nosend_race_revoke'),(True,))
    balances(s,0,'nosend_race_revoke_after')
    expect('nosend_race_revoke_audit',audit(s),[(r.revision,20,'grant_revoked')])

    # Claim starts first, while grant remains active. Its cap/intent locks
    # must block the concurrent release. A later real revoke cannot erase
    # monotonic submit_attempts even though no provider IO occurred.
    s,w,repo,r,_=fixture('claimfirst')
    args=release_args(s,w,r)
    def claim_holder(c):
        row=c.execute(claim_sql,claim_args(s,w,r)).fetchone()
        expect('nosend_race_claim_holder_accepted',isinstance(row[0],dict) and row[0].get('ok') is True,True)
    expect('nosend_race_claim_then_release_denied',run_wait(s,w,'media_runtime',claim_holder,'media_reconciler',RELEASE,args,'nosend_race_claim'),(False,))
    revoke(s,w)
    expect('nosend_race_claim_after_revoke_denied',call('media_reconciler',s,w,RELEASE,args),(False,))
    balances(s,20,'nosend_race_claim_after')
    expect('nosend_race_claim_no_audit',audit(s),[])
    expect('nosend_race_claim_monotonic_history',inspect_intent(s),('prepared',False,False,None,1,None,r.revision))

    # Release starts first after actual revoke. Pending claim must wait on
    # committed ledger/intent, never allocate or create provider authority.
    s,w,repo,r,binding=fixture('releasefirst')
    args=release_args(s,w,r)
    revoke(s,w)
    def release_holder(c):
        expect('nosend_race_release_holder_accepted',c.execute(RELEASE,args).fetchone(),(True,))
    expect('nosend_race_release_then_claim_denied',run_wait(s,w,'media_reconciler',release_holder,'media_runtime',claim_sql,claim_args(s,w,r),'nosend_race_release'),(None,))
    balances(s,0,'nosend_race_release_after')
    expect('nosend_race_release_audit',audit(s),[(r.revision,20,'grant_revoked')])
    expect('nosend_race_release_final_record',inspect_intent(s),('prepared',True,False,None,0,None,r.revision+1))
    expect('nosend_race_release_prepare_identity',repo.prepare(binding).idempotency_key,r.idempotency_key)
    balances(s,0,'nosend_race_release_after_prepare')

    # Two concurrent identical release decisions: only one ledger decrement
    # and one tombstone, while the second returns exact committed replay.
    s,w,repo,r,_=fixture('doublerelease')
    args=release_args(s,w,r);revoke(s,w)
    def first_release(c):
        expect('nosend_race_duplicate_holder',c.execute(RELEASE,args).fetchone(),(True,))
    expect('nosend_race_duplicate_waiter_exact_replay',run_wait(s,w,'media_reconciler',first_release,'media_reconciler',RELEASE,args,'nosend_race_duplicate'),(True,))
    balances(s,0,'nosend_race_duplicate_after')
    expect('nosend_race_duplicate_one_audit',audit(s),[(r.revision,20,'grant_revoked')])

    # Scope and identity attacks on an otherwise releasable exact reservation.
    s,w,repo,r,_=fixture('scope')
    args=release_args(s,w,r);revoke(s,w)
    for idx,value,label in ((0,'wrong-tenant','tenant'),(1,'wrong-subject','subject'),(2,'wrong-job','job'),(3,'wrong-intent','intent'),(4,'wrong-account','account'),(5,'wrong-worker','worker'),(6,2,'generation'),(7,r.revision+1,'revision'),(8,str(uuid4()),'uuid'),(9,'0'*64 if r.fingerprint!='0'*64 else '1'*64,'fingerprint')):
        changed=list(args);changed[idx]=value
        expect('nosend_race_wrong_'+label,call('media_reconciler',s,w,RELEASE,tuple(changed)),(False,))
    for guc in ('smarton.tenant','smarton.media_subject','smarton.media_account','smarton.media_worker'):
        with tls('media_reconciler') as c:
            settings(c,s,w);c.execute('SELECT set_config(%s,%s,true)',(guc,'wrong-scope'))
            expect('nosend_race_wrong_guc_'+guc,c.execute(RELEASE,args).fetchone(),(False,))
    expect('nosend_race_no_attack_audit',audit(s),[])
    balances(s,20,'nosend_race_scope_before')
    expect('nosend_race_scope_still_releasable',call('media_reconciler',s,w,RELEASE,args),(True,))
    balances(s,0,'nosend_race_scope_after')

    # Validate actual effective privileges, not just declared ACLs. Table
    # includes no public rights, owner policy is narrow and forced even owner.
    name='snapshot_v1.media_no_send_release'
    signature='snapshot_v1.media_release_never_claimed(text,text,text,text,text,text,bigint,bigint,uuid,text)'
    with admin() as c:
        expect('nosend_race_force_rls_owner',c.execute("SELECT relrowsecurity,relforcerowsecurity,pg_get_userbyid(relowner) FROM pg_class WHERE oid=%s::regclass",(name,)).fetchone(),(True,True,'snapshot_owner'))
        owner,definer,volatile,config=c.execute("SELECT pg_get_userbyid(proowner),prosecdef,provolatile,proconfig FROM pg_proc WHERE oid=to_regprocedure(%s)",(signature,)).fetchone()
        expect('nosend_race_function_owner_definer',(owner,definer,volatile),('snapshot_owner',True,'v'))
        expect('nosend_race_fixed_search_path',[x.replace(' ','') for x in (config or [])],['search_path=pg_catalog,pg_temp'])
        expect('nosend_race_public_table_acl',c.execute("SELECT count(*) FROM pg_class x CROSS JOIN LATERAL aclexplode(coalesce(x.relacl,acldefault('r',x.relowner))) a WHERE x.oid=%s::regclass AND a.grantee=0",(name,)).fetchone(),(0,))
        expect('nosend_race_public_function_acl',c.execute("SELECT count(*) FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid=to_regprocedure(%s) AND a.grantee=0",(signature,)).fetchone(),(0,))
        roles=[q[0] for q in c.execute("SELECT rolname FROM pg_roles WHERE NOT rolsuper AND rolname NOT IN ('snapshot_owner','smarton_ci') AND rolname !~ '^pg_' ORDER BY rolname").fetchall()]
        for role in roles:
            expect('nosend_race_effective_table_'+role,c.execute("SELECT has_table_privilege(%s,%s,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'),has_any_column_privilege(%s,%s,'SELECT,INSERT,UPDATE,REFERENCES')",(role,name,role,name)).fetchone(),(False,False))
            expect('nosend_race_effective_execute_'+role,c.execute("SELECT has_function_privilege(%s,%s,'EXECUTE')",(role,signature)).fetchone(),(role=='media_reconciler',))
        c.execute('SET LOCAL ROLE snapshot_owner')
        expect('nosend_race_forced_owner_no_rows',c.execute('SELECT count(*) FROM snapshot_v1.media_no_send_release').fetchone(),(0,))
    for role in ('media_reconciler','media_runtime','media_authority','media_receipt_issuer'):
        try:
            with tls(role) as c:
                settings(c,s,w);c.execute('SELECT count(*) FROM snapshot_v1.media_no_send_release').fetchone()
        except errors.InsufficientPrivilege:
            expect('nosend_race_direct_read_denied_'+role,True,True)
        else:raise AssertionError('nosend_race_direct_read_allowed_'+role)
    with admin() as c:
        expect('nosend_race_final_release_count',c.execute('SELECT count(*) FROM snapshot_v1.media_no_send_release').fetchone(),(5,))
        expect('nosend_race_no_receipt_for_released',c.execute('SELECT count(*) FROM snapshot_v1.media_no_send_release r JOIN snapshot_v1.media_verified_receipt m USING(tenant_id,subject,job_id,intent)').fetchone(),(0,))
        expect('nosend_race_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('nosend_race_no_gpt_dispatch',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
