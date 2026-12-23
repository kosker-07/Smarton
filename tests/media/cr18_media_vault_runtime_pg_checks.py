"""Additive actual PG16 -> AES -> loopback TLS, before terminal race quarantine.
No standalone invocation. Uses the pre-existing disposable harness roles only.
"""
from datetime import datetime,timezone,timedelta
from hashlib import sha256
import os,secrets,time
from uuid import uuid4
from unittest.mock import patch
from internal.skills.higgsfield_transport import Brief,MODEL_VIDEO,MODEL_IMAGE,_make_binding,WireReply,HOST,_observe
from internal.skills.higgsfield_https_fixture import FIXTURE_SCOPE,FIXTURE_IMAGE_SCOPE,FIXTURE_HOST,FIXTURE_ACCOUNT_SHA,FIXTURE_OWNER_CAP_SHA,FIXTURE_AUTHORIZATION,FIXTURE_BODY,FIXTURE_IMAGE_BODY
from internal.skills.media_vault_runtime_fixture import FixtureVaultRepository,FixtureVaultTransport,FIXTURE_TOKEN
from internal.vault.media_credentials_proposal import AccountBinding,FixtureMediaCipher,envelope_sha256
from test_higgsfield_https_fixture import Server,ephemeral_tls
from test_higgsfield_transport import body
RID="f7e6c0f3-6699-4f6c-bb45-2ad7fd9158fe"

def run_vault_runtime_checks(pg,admin,tls,expect,ca,ledger):
    guard=(pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB,os.environ.get('SMARTON_CR18_DISPOSABLE_ONLY'),os.environ.get('SMARTON_CR18_VAULT_FIXTURE_ONLY'),os.environ.get('SMARTON_CR18_RUNTIME_ONLY'))
    if guard!=('127.0.0.1','55432','smarton_ci','cr18_disposable_test_only','smarton_w07_service','yes','yes','yes'):raise AssertionError('runtime_fixture_only')
    s=FIXTURE_SCOPE; image=FIXTURE_IMAGE_SCOPE;worker='fixture-runtime-worker';period=datetime.now(timezone.utc).date().replace(day=1)
    h=lambda x:sha256(('cr18-runtime-'+x).encode('ascii')).hexdigest()
    captured=datetime.now(timezone.utc)
    expiry=lambda minutes:captured+timedelta(minutes=minutes)
    a=AccountBinding(s.tenant,s.account_ref,FIXTURE_ACCOUNT_SHA,h('account-proof'),h('configuration'))
    video_b=_make_binding(s,Brief(MODEL_VIDEO,'CR18 synthetic fixture only',5,'9:16'),frozenset({MODEL_VIDEO}),None,3600)
    image_b=_make_binding(image,Brief(MODEL_IMAGE,'CR18 synthetic fixture image only'),frozenset({MODEL_IMAGE}),None,3600)
    with admin() as c:
        expect('runtime_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        expect('runtime_recovery_open',c.execute('SELECT state FROM snapshot_v1.recovery_control WHERE singleton').fetchone(),('OPEN',))
        expect('runtime_before_ledger',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        c.execute('INSERT INTO snapshot_v1.tenant VALUES(%s)',(s.tenant,))
        for sub in (s.subject,worker):c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'operator',true)",(s.tenant,sub))
        c.execute("INSERT INTO snapshot_v1.queue_grant(tenant_id,subject,active,expires_at) VALUES(%s,%s,true,clock_timestamp()+interval '1 hour')",(s.tenant,s.subject))
        c.execute("INSERT INTO snapshot_v1.queue_job(tenant_id,subject,request_key,state,revision,generation,lease_owner,lease_until,deadline) VALUES(%s,%s,%s,'RUNNING',1,1,%s,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')",(s.tenant,s.subject,s.job,worker))
        c.execute("INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(%s,%s,%s,1,'RUNNING')",(s.tenant,s.subject,s.job))
        c.execute('INSERT INTO snapshot_v1.media_cap(tenant_id,period_start,owner_cap_sha256,cap,stopped) VALUES(%s,%s,%s,100,false)',(s.tenant,period,FIXTURE_OWNER_CAP_SHA))
        c.execute("INSERT INTO snapshot_v1.media_prepaid(tenant_id,account_ref,account_sha256,balance_evidence_sha256,owner_ceiling_sha256,available_ceiling,valid_until,stopped) VALUES(%s,%s,%s,%s,%s,100,clock_timestamp()+interval '1 hour',false)",(s.tenant,s.account_ref,a.account_sha256,h('balance'),h('ceiling')))
        for scope,b,model in ((s,video_b,MODEL_VIDEO),(image,image_b,MODEL_IMAGE)):
            c.execute("INSERT INTO snapshot_v1.media_grant(tenant_id,subject,job_id,intent,account_ref,role,worker_actor,lease_generation,fingerprint,quote_microusd,period_start,model,retention_seconds,replay_seconds,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s,1,%s,20,%s,%s,3600,300,clock_timestamp()+interval '1 hour')",(scope.tenant,scope.subject,scope.job,scope.intent,scope.account_ref,scope.role,worker,b.fingerprint,period,model))
    def call(role,query,args):
        with tls(role) as c:
            expect('runtime_tls_'+role,c.execute('SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone(),(True,))
            for k,v in (('smarton.tenant',s.tenant),('smarton.media_subject',s.subject),('smarton.media_account',s.account_ref),('smarton.media_worker',worker)):
                c.execute('SELECT set_config(%s,%s,true)',(k,v))
            return c.execute(query,args).fetchone()
    ids=(s.tenant,s.account_ref,s.subject)
    expect('runtime_account',call('media_account_verifier','SELECT snapshot_v1.media_vault_register_account(%s,%s,%s,%s,%s,%s)',(s.tenant,s.account_ref,a.account_sha256,a.account_evidence_sha256,a.configuration_sha256,expiry(40))),(True,))
    expect('runtime_admin',call('media_vault_admin_issuer','SELECT snapshot_v1.media_vault_grant_admin(%s,%s,%s,%s,%s)',(*ids,h('mfa'),expiry(30))),(True,))
    key=secrets.token_bytes(32);loads=[];observe_open=[None]
    def loader(version):
        # Independent admin read after the resolver's worker transaction
        # committed, before AES decrypt and while peer received no HTTP bytes.
        pending=observe_open[0]
        if pending is not None:
            token,scope,srv=pending
            with admin() as c:
                row=c.execute('''SELECT b.consumed_at IS NOT NULL,i.presend_at IS NOT NULL
                    FROM snapshot_v1.media_vault_claim_binding b JOIN snapshot_v1.media_intent i
                    USING(tenant_id,subject,job_id,intent,account_ref)
                    WHERE b.claim_token=%s::uuid AND b.tenant_id=%s AND b.subject=%s AND b.job_id=%s AND b.intent=%s AND i.claim_token=b.claim_token''',
                    (token,scope.tenant,scope.subject,scope.job,scope.intent)).fetchone()
                expect('runtime_independent_committed_before_aes',row,(True,True))
            expect('runtime_no_http_before_aes',srv.data,b'')
        loads.append(version);return key
    cipher=FixtureMediaCipher(key_loader=loader,version='fixture-runtime-v1',fixture_enabled=True)
    def rotate(gen):
        e=cipher.seal(a,gen+1,FIXTURE_TOKEN);order=str(uuid4())
        expect('runtime_rotate_order_'+str(gen),call('media_vault_admin_issuer','SELECT snapshot_v1.media_vault_approve_order(%s,%s,%s,%s::uuid,%s,%s,%s,%s,%s)',(*ids,order,'rotate',gen,envelope_sha256(e),h('rotate-'+str(gen)),expiry(20))),(True,))
        expect('runtime_rotate_apply_'+str(gen),call('media_vault_writer','SELECT snapshot_v1.media_vault_apply_order(%s,%s,%s,%s::uuid,%s,%s,%s,%s)',(*ids,order,e.ref,e.version,e.nonce,e.ciphertext)),(True,))
    rotate(0)
    for scope in (s,image):
        j=(scope.tenant,scope.subject,scope.job,scope.intent)
        for kind,role in (('owner','media_owner_approver'),('quote','media_quote_reviewer'),('rights','media_rights_reviewer'),('a15_preflight','media_a15_reviewer')):
            d=call(role,'SELECT snapshot_v1.media_binding_digest(%s,%s,%s,%s)',j)[0]
            expect('runtime_approve_'+scope.role+'_'+kind,call(role,'SELECT snapshot_v1.media_approve(%s,%s,%s,%s,%s,%s,%s,%s)',(*j,kind,d,h(scope.role+kind),expiry(20))),(True,))
    def policy(scope,generation):
        j=(scope.tenant,scope.subject,scope.job,scope.intent,scope.account_ref)
        m=call('media_wire_policy_reviewer','SELECT snapshot_v1.media_wire_policy_metadata(%s,%s,%s,%s,%s)',j)[0]
        expect('runtime_policy_generation_'+scope.role,m['generation'],generation)
        expect('runtime_policy_'+scope.role,call('media_wire_policy_reviewer','SELECT snapshot_v1.media_wire_policy_approve(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',(*j,m['grant'],m['account'],m['config'],generation,h('policy'+scope.role+str(generation)),expiry(15))),(True,))
    def new_repo(scope):return FixtureVaultRepository(account=a,cipher=cipher,fixture_enabled=True,runtime=lambda:tls('media_runtime'),expected_database=pg.DB,expected_tls_ca=str(ca),scope=scope,worker_actor=worker,lease_generation=1,seal_locator=lambda aad,raw:b'fixture-runtime-private-locator'*2)
    ctx,fixture_ca=ephemeral_tls(FIXTURE_HOST)
    def exchange(repo,permit,model,payload,should_send):
        srv=Server(ctx,reply=WireReply(200,body(rid=RID)))
        try:
            if should_send:
                token,stored_permit=repo._claims[repo._claim_key(permit.record)]
                expect('runtime_exact_observe_permit',stored_permit,permit)
                observe_open[0]=(token,permit.record.scope,srv)
            tr=FixtureVaultTransport(repository=repo,fixture_port=srv.port,fixture_ca_pem=fixture_ca,fixture_enabled=True)
            headers={'Content-Type':'application/json','Idempotency-Key':permit.record.idempotency_key,'Hf-Expires-After':'3600'}
            try:reply=tr(permit.record.scope,'POST',HOST+'/'+model,headers,payload,permit,repo.presend)
            except TimeoutError:
                if should_send:raise
                reply=None
            srv.finish();expect('runtime_actual_tls',srv.handshake,True)
            expect('runtime_should_send',bool(srv.data),should_send)
            if should_send:
                expect('runtime_fixture_auth',FIXTURE_AUTHORIZATION.encode() in srv.data,True)
                expect('runtime_no_raw_secret',FIXTURE_TOKEN in srv.data,False)
            return reply
        finally:
            observe_open[0]=None
            srv.finish()
    policy(image,1);ir=new_repo(image);r=ir.prepare(image_b);expect('runtime_image_prepare',r is not None,True);expect('runtime_image_claim',ir.authorize_io(r,'submit'),True)
    loads.clear();p=ir.dispatch_permit(r,'submit');reply=exchange(ir,p,MODEL_IMAGE,FIXTURE_IMAGE_BODY,True)
    expect('runtime_image_response_fixture_only',reply.status,200);expect('runtime_image_key_once',len(loads),1);expect('runtime_image_no_reuse',ir.presend(p),False)
    # Controlled synthetic observation remains unsettled; cannot turn HTTP into invoice.
    expect('runtime_image_record',ir.record(r,_observe(reply.body,image,frozenset({'cdn.example.invalid'}),submission=True)).request_id,RID)
    policy(s,1);vr=new_repo(s);r=vr.prepare(video_b);expect('runtime_video_prepare',r is not None,True);expect('runtime_video_claim',vr.authorize_io(r,'submit'),True);p=vr.dispatch_permit(r,'submit')
    original=vr._vault_call;events=[]
    def rotate_after_resolve(claim,operation):
        v=original(claim,operation);events.append((operation,v is not None))
        if operation=='resolve':rotate(1);loads.clear()
        return v
    loads.clear()
    with patch.object(vr,'_vault_call',side_effect=rotate_after_resolve):exchange(vr,p,MODEL_VIDEO,FIXTURE_BODY,False)
    expect('runtime_rotation_actual_sql',events,[('resolve',True),('consume',False)]);expect('runtime_rotation_no_decrypt',len(loads),0);expect('runtime_rotation_no_reuse',vr.presend(p),False)
    with admin() as c:
        expect('runtime_rotation_not_consumed',c.execute('SELECT count(*) FROM snapshot_v1.media_vault_claim_binding WHERE tenant_id=%s AND intent=%s AND consumed_at IS NOT NULL',(s.tenant,s.intent)).fetchone(),(0,))
    # Explicit unknown recording, same idempotency UUID on newly authorized
    # claim; no silent local retry. New fixture then deliberately loses commit ack.
    vr.record_reason(r,'submission_unconfirmed');vr=new_repo(s);q=vr.load(s);expect('runtime_unknown_same_uuid',q.idempotency_key,r.idempotency_key);policy(s,2)
    expect('runtime_ambiguous_fresh_claim',vr.authorize_io(q,'submit'),True);p=vr.dispatch_permit(q,'submit');original=vr._vault_call;events=[]
    def lose_commit_ack(claim,operation):
        v=original(claim,operation);events.append((operation,v is not None))
        if operation=='consume':raise RuntimeError('fixture_lost_ack')
        return v
    loads.clear()
    with patch.object(vr,'_vault_call',side_effect=lose_commit_ack):exchange(vr,p,MODEL_VIDEO,FIXTURE_BODY,False)
    expect('runtime_ambiguous_actual_commit',events,[('resolve',True),('consume',True)]);expect('runtime_ambiguous_no_decrypt',len(loads),0);expect('runtime_ambiguous_no_reuse',vr.presend(p),False)
    with admin() as c:
        expect('runtime_ambiguous_consumed_once',c.execute('SELECT count(*) FROM snapshot_v1.media_vault_claim_binding WHERE tenant_id=%s AND intent=%s AND consumed_at IS NOT NULL',(s.tenant,s.intent)).fetchone(),(1,))
        expect('runtime_cap_held',c.execute('SELECT held,settled FROM snapshot_v1.media_cap WHERE tenant_id=%s AND period_start=%s',(s.tenant,period)).fetchone(),(40,0))
        expect('runtime_prepaid_held',c.execute('SELECT held,settled FROM snapshot_v1.media_prepaid WHERE tenant_id=%s AND account_ref=%s',(s.tenant,s.account_ref)).fetchone(),(40,0))
        expect('runtime_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('runtime_no_gpt_dispatch',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
