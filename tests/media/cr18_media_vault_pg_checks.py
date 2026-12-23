"""Add-on to original d84 CR18 disposable PG16/TLS harness only.

Call run_vault_overlay_checks(pg,admin,tls,expect,ca,ledger) AFTER the original
230 checks and before its final JSON print. No independent invocation, provider
request, key files, account login or canonical migration.
"""
from datetime import datetime,timezone,timedelta
from uuid import uuid4,UUID
from contextlib import closing
import os,secrets,time
from psycopg import sql
from internal.skills.higgsfield_transport import MediaScope,Brief,MODEL_VIDEO,Observation,_make_binding
from internal.skills.media_postgres import MediaPostgresRepository
from internal.vault.media_credentials_proposal import AccountBinding,FixtureMediaCipher,WireClaim,envelope_sha256,wire_sha256,parse_resolution,match_presend

ROLES=('media_account_verifier','media_vault_admin_issuer','media_vault_writer','media_wire_policy_reviewer')
TABLES=('media_account_binding','media_vault_current','media_vault_admin_scope','media_vault_admin_order','media_vault_wire_grant','media_vault_claim_binding')

def run_vault_overlay_checks(pg,admin,tls,expect,ca,ledger):
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.environ.get('SMARTON_CR18_DISPOSABLE_ONLY'),os.environ.get('SMARTON_CR18_VAULT_FIXTURE_ONLY'))!=('127.0.0.1','55432','smarton_ci','cr18_disposable_test_only','yes','yes'):
        raise AssertionError('vault_fixture_only')
    with admin() as c:
        expect('vault_actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        expect('vault_before_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('vault_overlay_not_preexisting',c.execute("SELECT to_regclass('snapshot_v1.media_vault_current')").fetchone(),(None,))
    pg.ROLES.update({r:'fixture_cr18_media_vault_'+secrets.token_hex(24) for r in ROLES})
    pg.ensure_roles_and_database()
    with admin() as c:
        for role in ROLES:
            c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
            expect('vault_least_role_'+role,c.execute("""SELECT NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid),has_database_privilege(r.rolname,current_database(),'CONNECT'),has_database_privilege(r.rolname,current_database(),'CREATE'),has_database_privilege(r.rolname,current_database(),'TEMP') FROM pg_roles r WHERE r.rolname=%s""",(role,)).fetchone(),(True,True,False,False))
        c.execute((pg.ROOT/'internal/db/cr18_media_vault.proposal.sql').read_text(),prepare=False)
    s=MediaScope('vault-fixture-tenant','vault-fixture-subject','vault-fixture-job','vault-fixture-intent','vault-fixture-account','A05')
    actor='vault-fixture-worker';period=datetime.now(timezone.utc).date().replace(day=1)
    account=AccountBinding(s.tenant,s.account_ref,'a'*63+'0','b'*63+'0','c'*63+'0')
    brief=Brief(MODEL_VIDEO,'Synthetic fixture only',5,'9:16');binding=_make_binding(s,brief,frozenset({MODEL_VIDEO}),None,3600)
    now=lambda:int(time.time()*1000)
    expiry=lambda minutes:datetime.now(timezone.utc)+timedelta(minutes=minutes)
    # Fresh disposable tenant distinct from all original fixture rows.
    with admin() as c:
        c.execute('INSERT INTO snapshot_v1.tenant VALUES(%s)',(s.tenant,))
        for subject in (s.subject,actor):c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'operator',true)",(s.tenant,subject))
        c.execute("INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(s.tenant,s.subject))
        c.execute("INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,revision,generation,lease_owner,lease_until,deadline) VALUES(%s,%s,%s,'RUNNING',1,1,%s,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')",(s.tenant,s.subject,s.job,actor))
        c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'RUNNING')",(s.tenant,s.subject,s.job))
        c.execute('INSERT INTO snapshot_v1.media_cap(tenant_id,period_start,owner_cap_sha256,cap,stopped) VALUES(%s,%s,%s,100,false)',(s.tenant,period,'1'*64))
        c.execute("INSERT INTO snapshot_v1.media_prepaid(tenant_id,account_ref,account_sha256,balance_evidence_sha256,owner_ceiling_sha256,available_ceiling,valid_until,stopped) VALUES(%s,%s,%s,%s,%s,100,clock_timestamp()+interval '1 hour',false)",(s.tenant,s.account_ref,account.account_sha256,'2'*64,'3'*64))
        c.execute("INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,period_start,model,retention_seconds,replay_seconds,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,20,%s,%s,3600,300,clock_timestamp()+interval '1 hour')",(s.tenant,s.subject,s.job,s.intent,s.account_ref,s.role,actor,binding.fingerprint,period,MODEL_VIDEO))
    def settings(c,scope=s,worker=actor):
        for k,v in (('smarton.tenant',scope.tenant),('smarton.media_subject',scope.subject),('smarton.media_account',scope.account_ref),('smarton.media_worker',worker)):c.execute('SELECT set_config(%s,%s,true)',(k,v))
    def call(role,fn,args,scope=s,worker=actor):
        # All functions fixed by harness, no external/user supplied SQL text.
        with tls(role) as c:
            expect('vault_tls_'+role+'_'+str(fn)[:24],c.execute('SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone(),(True,))
            settings(c,scope,worker)
            return c.execute(fn,args).fetchone()
    ids=(s.tenant,s.account_ref,s.subject);jobids=(s.tenant,s.subject,s.job,s.intent,s.account_ref)
    register='SELECT snapshot_v1.media_vault_register_account(%s,%s,%s,%s,%s,%s)'
    expect('vault_wrong_account_proof_denied',call('media_account_verifier',register,(s.tenant,s.account_ref,'0'*64,account.account_evidence_sha256,account.configuration_sha256,expiry(30))),(False,))
    expect('vault_account_exact',call('media_account_verifier',register,(s.tenant,s.account_ref,account.account_sha256,account.account_evidence_sha256,account.configuration_sha256,expiry(30))),(True,))
    expect('vault_admin_granted',call('media_vault_admin_issuer','SELECT snapshot_v1.media_vault_grant_admin(%s,%s,%s,%s,%s)',(*ids,'4'*64,expiry(20))),(True,))
    status='SELECT * FROM snapshot_v1.media_vault_status(%s,%s,%s)'
    expect('vault_status_initial',call('media_vault_writer',status,ids),(False,0))
    # Real randomized AES-GCM, only fixed synthetic payload and fixture key.
    key_loads=[]
    def fixture_key(version):key_loads.append(version);return b'k'*32
    cipher=FixtureMediaCipher(key_loader=fixture_key,version='fixture-v1',fixture_enabled=True)
    secret=b'CR18-FIXTURE-ONLY:synthetic';e1=cipher.seal(account,1,secret)
    expect('vault_aes_storage_primitive_only',cipher.open_storage_fixture(account,e1),secret)
    order_sql='SELECT snapshot_v1.media_vault_approve_order(%s,%s,%s,%s::uuid,%s,%s,%s,%s,%s)'
    apply_sql='SELECT snapshot_v1.media_vault_apply_order(%s,%s,%s,%s::uuid,%s,%s,%s,%s)'
    def approve_order(act,gen,env):
        ord=str(uuid4());expect('vault_order_'+act+'_'+str(gen),call('media_vault_admin_issuer',order_sql,(*ids,ord,act,gen,env,'5'*64,expiry(10))),(True,));return ord
    def rotate(ord,e):return call('media_vault_writer',apply_sql,(*ids,ord,e.ref,e.version,e.nonce,e.ciphertext))
    ord=approve_order('rotate',0,envelope_sha256(e1));wrong=cipher.seal(account,1,secret)
    expect('vault_wrong_envelope_denied',rotate(ord,wrong),(False,));expect('vault_rotate_exact',rotate(ord,e1),(True,));expect('vault_rotate_replay_denied',rotate(ord,e1),(False,));expect('vault_status_generation_one',call('media_vault_writer',status,ids),(True,1))
    with admin() as c:
        v=c.execute('SELECT generation,credential_ref,ciphertext FROM snapshot_v1.media_vault_current WHERE (tenant_id,account_ref)=(%s,%s)',ids[:2]).fetchone()
        expect('vault_ciphertext_only',(v[0],v[1],v[2]),(1,e1.ref,e1.ciphertext));expect('vault_no_plaintext',secret in bytes(v[2]),False)
    for index,(kind,role) in enumerate((('owner','media_owner_approver'),('quote','media_quote_reviewer'),('rights','media_rights_reviewer'),('a15_preflight','media_a15_reviewer'))):
        with tls(role) as c:
            settings(c);args=jobids[:4];d=c.execute('SELECT snapshot_v1.media_binding_digest(%s,%s,%s,%s)',args).fetchone()[0]
            expect('vault_original_approval_'+kind,c.execute('SELECT snapshot_v1.media_approve(%s,%s,%s,%s,%s,%s,%s,%s)',(*args,kind,d,str(index+6)*64 if index<4 else '6'*64,expiry(15))).fetchone(),(True,))
    policy_meta='SELECT snapshot_v1.media_wire_policy_metadata(%s,%s,%s,%s,%s)'
    policy_approve='SELECT snapshot_v1.media_wire_policy_approve(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)'
    def approve_policy(gen):
        m=call('media_wire_policy_reviewer',policy_meta,jobids)[0]
        expect('vault_policy_metadata_only_'+str(gen),set(m),{'grant','account','config','generation','until'});expect('vault_policy_gen_'+str(gen),m['generation'],gen)
        expect('vault_policy_wrong_config_'+str(gen),call('media_wire_policy_reviewer',policy_approve,(*jobids,m['grant'],m['account'],'f'*64,gen,'6'*64,expiry(10))),(False,))
        expect('vault_policy_exact_'+str(gen),call('media_wire_policy_reviewer',policy_approve,(*jobids,m['grant'],m['account'],m['config'],gen,'6'*64,expiry(10))),(True,))
    repo=MediaPostgresRepository(runtime=lambda:tls('media_runtime'),expected_database=pg.DB,expected_tls_ca=str(ca),scope=s,worker_actor=actor,lease_generation=1,seal_locator=lambda aad,raw:b'vault-fixture-private-locator'*2)
    r=repo.prepare(binding);expect('vault_legacy_hold_created',r is not None,True)
    expect('vault_legacy_claim_created',repo.authorize_io(r,'submit'),True)
    def params(r,op):
        token,p=repo._claims[(r.idempotency_key,r.revision)];claim=WireClaim(p,actor,1,token);wire=wire_sha256(claim)
        return (s.tenant,s.subject,s.job,s.intent,s.account_ref,s.role,actor,1,r.revision,r.idempotency_key,token,op,r.fingerprint,wire),claim
    resolve_sql='SELECT snapshot_v1.resolve_media_cipher(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s::uuid,%s,%s,%s)'
    presend_sql='SELECT snapshot_v1.media_vault_presend(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::uuid,%s::uuid,%s,%s,%s)'
    args,claim=params(r,'submit')
    expect('vault_no_wire_policy_no_cipher',call('media_runtime',resolve_sql,args),(None,))
    approve_policy(1)
    for idx,bad in ((0,'wrong-tenant'),(4,'wrong-account'),(6,'wrong-worker'),(7,2),(8,99),(10,str(uuid4())),(13,'f'*64)):
        wrong_args=list(args);wrong_args[idx]=bad;expect('vault_wrong_binding_'+str(idx),call('media_runtime',resolve_sql,tuple(wrong_args)),(None,))
    # Same runtime role but GUC and argument changed in tandem must still have no other tenant/account claim.
    for new_scope in (MediaScope('other-tenant',s.subject,s.job,s.intent,s.account_ref,s.role),MediaScope(s.tenant,s.subject,s.job,s.intent,'other-account',s.role)):
        wrong_args=list(args);wrong_args[0]=new_scope.tenant;wrong_args[4]=new_scope.account_ref
        expect('vault_wrong_scope_guc_and_args_'+new_scope.tenant+'_'+new_scope.account_ref,call('media_runtime',resolve_sql,tuple(wrong_args),scope=new_scope),(None,))
    expect('vault_legacy_presend_denied',repo.presend(claim.permit),False)
    row=call('media_runtime',resolve_sql,args)[0];resolved=parse_resolution(claim,account,row,now_ms=now());expect('vault_exact_encrypted_envelope',resolved.envelope,e1)
    expect('vault_resolve_one_time',call('media_runtime',resolve_sql,args),(None,))
    # Rotate after successful resolution, before any credential-bound pre-send;
    # stale exact claim binding may no longer be consumed.
    e2=cipher.seal(account,2,secret);ord2=approve_order('rotate',1,envelope_sha256(e2));expect('vault_rotate_between_resolve_send',rotate(ord2,e2),(True,));denied=call('media_runtime',presend_sql,args)[0];expect('vault_stale_gen_presend_denied',denied,None)
    def deny_release(resolved,meta,label):
        count=len(key_loads)
        try:cipher.release_fixture_after_presend(account,resolved,meta,now_ms=now())
        except ValueError:pass
        else:raise AssertionError(label+'_release_permitted')
        expect(label+'_no_key_load',len(key_loads),count)
    deny_release(resolved,denied,'vault_stale_gen')
    expect('vault_status_generation_two',call('media_vault_writer',status,ids),(True,2))
    repo.record_reason(r,'submission_unconfirmed');r=repo.load(s);expect('vault_unknown_preserved',r.state,'unknown');expect('vault_new_claim_same_intent',repo.authorize_io(r,'submit'),True);args,claim=params(r,'submit')
    expect('vault_old_policy_cannot_resolve_rotated_key',call('media_runtime',resolve_sql,args),(None,));approve_policy(2)
    resolved=parse_resolution(claim,account,call('media_runtime',resolve_sql,args)[0],now_ms=now());expect('vault_rotated_generation_only',resolved.envelope.generation,2)
    expect('vault_current_generation_ciphertext',resolved.envelope,e2)
    wrong_args=list(args);wrong_args[-1]='f'*64;denied=call('media_runtime',presend_sql,tuple(wrong_args))[0];expect('vault_wrong_wire_presend_denied',denied,None);deny_release(resolved,denied,'vault_wrong_wire')
    # Independently stopped cap between resolution and pre-send must deny.
    with admin() as c:c.execute('UPDATE snapshot_v1.media_cap SET stopped=true WHERE (tenant_id,period_start)=(%s,%s)',(s.tenant,period))
    denied=call('media_runtime',presend_sql,args)[0];expect('vault_stop_between_resolve_send',denied,None);deny_release(resolved,denied,'vault_stop_between_resolve_send')
    with admin() as c:c.execute('UPDATE snapshot_v1.media_cap SET stopped=false WHERE (tenant_id,period_start)=(%s,%s)',(s.tenant,period))
    meta=call('media_runtime',presend_sql,args)[0];expect('vault_exact_presend_binding',match_presend(resolved,meta,now_ms=now()),True);count=len(key_loads);expect('vault_postcommit_fixture_release',cipher.release_fixture_after_presend(account,resolved,meta,now_ms=now()),secret);expect('vault_fixture_release_key_once',len(key_loads),count+1)
    expect('vault_bound_presend_replay_denied',call('media_runtime',presend_sql,args),(None,));expect('vault_legacy_presend_still_denied',repo.presend(claim.permit),False)
    # Synthetic receipt only proves durable control, no actual provider request.
    rid='a7e6c0f3-6699-4f6c-bb45-2ad7fd9158fa';q=repo.record(r,Observation(rid,'queued',body_sha256='9'*64));expect('vault_exact_synthetic_receipt',q.request_id,rid)
    # cancel_release retains exact state/revision but clears token. The new
    # claim must never accept previous token/metadata even on same revision.
    expect('vault_cancel_claim_one',repo.authorize_io(q,'cancel'),True);a1,c1=params(q,'cancel')
    b1=parse_resolution(c1,account,call('media_runtime',resolve_sql,a1)[0],now_ms=now());m1=call('media_runtime',presend_sql,a1)[0];expect('vault_cancel_presend_one',match_presend(b1,m1,now_ms=now()),True)
    repo.record_reason(q,'cancel_acknowledged');expect('vault_cancel_release_same_revision',repo.load(s),q)
    expect('vault_cancel_claim_two',repo.authorize_io(q,'cancel'),True);a2,c2=params(q,'cancel')
    expect('vault_cancel_token_differs',a1[10]!=a2[10],True);expect('vault_cancel_wire_differs',a1[-1]!=a2[-1],True)
    b2=parse_resolution(c2,account,call('media_runtime',resolve_sql,a2)[0],now_ms=now())
    expect('vault_previous_token_sql_denied',call('media_runtime',presend_sql,a1),(None,));deny_release(b2,m1,'vault_previous_cancel_token')
    forged={**m1,'wire':b2.wire_sha256};deny_release(b2,forged,'vault_previous_cancel_claim_metadata')
    m2=call('media_runtime',presend_sql,a2)[0];expect('vault_cancel_presend_two',match_presend(b2,m2,now_ms=now()),True);repo.record_reason(q,'cancel_acknowledged')
    ord3=approve_order('revoke',2,None);expect('vault_revoke',call('media_vault_writer',apply_sql,(*ids,ord3,None,None,None,None)),(True,));expect('vault_revoke_replay_denied',call('media_vault_writer',apply_sql,(*ids,ord3,None,None,None,None)),(False,));expect('vault_status_revoked_generation_three',call('media_vault_writer',status,ids),(False,3))
    expect('vault_known_request_claim_after_revoke',repo.authorize_io(q,'poll'),True);args,claim=params(q,'poll');expect('vault_revoked_key_no_cipher',call('media_runtime',resolve_sql,args),(None,));expect('vault_revoked_key_no_presend',call('media_runtime',presend_sql,args),(None,))
    with admin() as c:
        expect('vault_revocation_clears_ciphertext',c.execute('SELECT active,generation,credential_ref,key_version,nonce,ciphertext FROM snapshot_v1.media_vault_current WHERE (tenant_id,account_ref)=(%s,%s)',ids[:2]).fetchone(),(False,3,None,None,None,None))
        expect('vault_held_liability_retained',c.execute('SELECT held,settled FROM snapshot_v1.media_cap WHERE (tenant_id,period_start)=(%s,%s)',(s.tenant,period)).fetchone(),(20,0))
        expect('vault_prepaid_liability_retained',c.execute('SELECT held,settled FROM snapshot_v1.media_prepaid WHERE (tenant_id,account_ref)=(%s,%s)',ids[:2]).fetchone(),(20,0))
        expect('vault_canonical_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('vault_no_gpt_spend',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
    for role in (*ROLES,'media_runtime','media_reconciler','role_attempt_runtime'):
        with admin() as c:
            for table in TABLES:
                expect('vault_no_direct_acl_'+role+'_'+table,c.execute("SELECT has_table_privilege(%s,%s,'SELECT,INSERT,UPDATE,DELETE')",(role,'snapshot_v1.'+table)).fetchone(),(False,))
            expect('vault_hidden_original_no_exec_'+role,c.execute("SELECT has_function_privilege(%s,'snapshot_v1.media_apply_vault_internal(text,text,text,text,text,text,text,bigint,text,text,bigint,uuid,uuid,uuid,text,text,bytea,boolean,text,integer,timestamptz)','EXECUTE')",(role,)).fetchone(),(False,))
            expect('vault_resolver_role_exact_'+role,c.execute("SELECT has_function_privilege(%s,'snapshot_v1.resolve_media_cipher(text,text,text,text,text,text,text,bigint,bigint,uuid,uuid,text,text,text)','EXECUTE')",(role,)).fetchone(),(role=='media_runtime',))
            expect('vault_presend_role_exact_'+role,c.execute("SELECT has_function_privilege(%s,'snapshot_v1.media_vault_presend(text,text,text,text,text,text,text,bigint,bigint,uuid,uuid,text,text,text)','EXECUTE')",(role,)).fetchone(),(role=='media_runtime',))
