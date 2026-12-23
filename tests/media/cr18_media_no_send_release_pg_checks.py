"""Actual disposable PG16-only proof. Run after runtime callback and before terminal quarantine."""
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
from internal.skills.higgsfield_transport import MediaScope, Brief, MODEL_VIDEO, _make_binding
from internal.skills.higgsfield_https_fixture import FIXTURE_SCOPE
from internal.skills.media_postgres import MediaPostgresRepository

RELEASE="SELECT snapshot_v1.media_release_never_claimed(%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s)"
def run_no_send_release_checks(pg,admin,tls,expect,ca,ledger):
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB,os.environ.get('SMARTON_CR18_DISPOSABLE_ONLY'),os.environ.get('SMARTON_CR18_VAULT_FIXTURE_ONLY'),os.environ.get('SMARTON_CR18_RUNTIME_ONLY'),os.environ.get('SMARTON_CR18_RELEASE_ONLY'))!=('127.0.0.1','55432','smarton_ci','cr18_disposable_test_only','smarton_w07_service','yes','yes','yes','yes'):
        raise AssertionError('no_send_disposable_only')
    root=Path(__file__).resolve().parents[2]
    with admin() as c:
        expect('nosend_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        expect('nosend_recovery_open',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('OPEN',))
        expect('nosend_ledger_before',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        c.execute((root/'internal/db/cr18_media_no_send_release.proposal.sql').read_text(),prepare=False)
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
        s=MediaScope('nosend-'+suffix+'-tenant','nosend-subject','nosend-job','nosend-intent','nosend-account','A05');w='nosend-worker'
        h=lambda v:sha256(('nosend-'+suffix+'-'+v).encode()).hexdigest()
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
    s,w,repo,r,binding=fixture('never')
    args=release_args(s,w,r)
    balances(s,20,'nosend_before')
    expect('nosend_current_denied',call('media_reconciler',s,w,RELEASE,args),(False,))
    revoke(s,w)
    wrong=(*args[:7],r.revision+1,*args[8:])
    expect('nosend_wrong_revision_denied',call('media_reconciler',s,w,RELEASE,wrong),(False,))
    expect('nosend_never_claimed_released',call('media_reconciler',s,w,RELEASE,args),(True,))
    expect('nosend_exact_idempotent',call('media_reconciler',s,w,RELEASE,args),(True,))
    balances(s,0,'nosend_after')
    current=repo.load(s)
    expect('nosend_old_record_claim_denied',repo.authorize_io(r,'submit'),False)
    expect('nosend_current_record_claim_denied',repo.authorize_io(current,'submit'),False)
    expect('nosend_prepare_no_new_hold',repo.prepare(binding).idempotency_key,r.idempotency_key)
    balances(s,0,'nosend_after_prepare')
    with admin() as c:
        expect('nosend_audit_exact',c.execute('SELECT prior_revision,reserved,reason FROM snapshot_v1.media_no_send_release WHERE (tenant_id,subject,job_id,intent)=(%s,%s,%s,%s)',identity(s)).fetchall(),[(r.revision,20,'grant_revoked')])
        expect('nosend_no_fake_terminal_receipt',c.execute('SELECT state,blocked,settled,request_id,submit_attempts,revision FROM snapshot_v1.media_intent WHERE (tenant_id,subject,job_id,intent)=(%s,%s,%s,%s)',identity(s)).fetchone(),('prepared',True,False,None,0,r.revision+1))
        for role in ('media_runtime','media_reconciler','media_authority','media_receipt_issuer'):
            expect('nosend_no_direct_table_'+role,c.execute("SELECT has_table_privilege(%s,'snapshot_v1.media_no_send_release','SELECT,INSERT,UPDATE,DELETE')",(role,)).fetchone(),(False,))
            expect('nosend_execute_role_'+role,c.execute("SELECT has_function_privilege(%s,'snapshot_v1.media_release_never_claimed(text,text,text,text,text,text,bigint,bigint,uuid,text)','EXECUTE')",(role,)).fetchone(),(role=='media_reconciler',))
    s2,w2,repo2,r2,_=fixture('claimed')
    expect('nosend_actual_claim',repo2.authorize_io(r2,'submit'),True)
    revoke(s2,w2)
    expect('nosend_claimed_no_bytes_still_held',call('media_reconciler',s2,w2,RELEASE,release_args(s2,w2,r2)),(False,))
    balances(s2,20,'nosend_claimed')
    # Previous real committed-ack-loss test (no HTTP or AES) still has an
    # immutable consumed binding. Revoke actual grant before release attempt.
    v=FIXTURE_SCOPE;vw='fixture-runtime-worker'
    with admin() as c:
        row=c.execute('SELECT revision,idempotency_key,fingerprint FROM snapshot_v1.media_intent WHERE (tenant_id,subject,job_id,intent)=(%s,%s,%s,%s)',identity(v)).fetchone()
        expect('nosend_ambiguous_consumed_history',c.execute('SELECT count(*) FROM snapshot_v1.media_vault_claim_binding WHERE (tenant_id,subject,job_id,intent)=(%s,%s,%s,%s) AND consumed_at IS NOT NULL',identity(v)).fetchone(),(1,))
    revoke(v,vw)
    expect('nosend_ambiguous_never_released',call('media_reconciler',v,vw,RELEASE,(*identity(v),v.account_ref,vw,1,*row)),(False,))
    balances(v,40,'nosend_ambiguous')
    with admin() as c:
        expect('nosend_single_release_audit',c.execute('SELECT count(*) FROM snapshot_v1.media_no_send_release').fetchone(),(1,))
        expect('nosend_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('nosend_no_gpt_dispatch',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
