"""Real PG16 current OpenAI review metadata proof, no provider or source grant."""
from dataclasses import asdict, replace
from hashlib import sha256
import json,os,sys,time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'tests/postgres'))
import psycopg
from psycopg.types.json import Jsonb
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration
from internal.skills.role_execution import _json
import w07_service_harness as pg
from customer_run_case import _logins

ROLE='customer_strategy_openai_metadata_reader'
RPC='snapshot_v1.attest_managed_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint)'
SQL='SELECT snapshot_v1.attest_managed_openai_review_metadata(%s,%s,%s,%s,%s,%s,%s)'
TABLE='snapshot_v1.managed_openai_review_configuration'
BIND='snapshot_v1.managed_openai_review_binding'
MIGRATIONS=ROOT/'internal/db'

def h(s): return sha256(s.encode()).hexdigest()

def run(factory,admin,tenant,subject,key,jobs,login,owner):
    checks=[]
    def check(n,actual,wanted):
        assert n not in checks,n
        assert actual==wanted,(n,actual,wanted)
        checks.append(n)
    def call(role,stmt,args=()):
        with factory(role)() as c:return c.execute(stmt,args).fetchone()[0]
    def execute(c,file):
        c.execute((MIGRATIONS/file).read_text(),prepare=False);c.commit()
    def deny_execute(label,role,stmt,args=()):
        try:
            with factory(role)() as c:c.execute(stmt,args)
        except psycopg.errors.InsufficientPrivilege:check(label,True,True)
        else:raise AssertionError(label)
    def counts():
        with admin() as c:return tuple(c.execute('SELECT count(*) FROM snapshot_v1.'+table).fetchone()[0] for table in
          ('customer_strategy_manifest_used','role_attempt_grant','production_provider_approval','role_attempt','production_dispatch','production_usage_receipt','reservation','outbox'))
    with admin() as c:
        check('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
        _logins(c,(ROLE,))
        execute(c,'customer_strategy_manifest_v1.proposal.sql')
        execute(c,'customer_strategy_manifest_openai_metadata_v1.proposal.sql')
        execute(c,'customer_strategy_manifest_openai_metadata_v1_down.proposal.sql')
        check('empty_rollback_removed_review_only',c.execute("SELECT to_regclass(%s) IS NULL,to_regprocedure(%s) IS NULL,to_regclass('snapshot_v1.customer_strategy_manifest') IS NOT NULL",(TABLE,RPC)).fetchone(),(True,True,True))
        execute(c,'customer_strategy_manifest_openai_metadata_v1.proposal.sql')
        ref,generation,v_cap=c.execute('SELECT key_ref,generation,monthly_cap_minor FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s',(tenant,)).fetchone()
        check('actual_synthetic_openai_vault_active',c.execute('SELECT active FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s',(tenant,)).fetchone(),(True,))
        check('no_actual_provider_approval',c.execute('SELECT count(*) FROM snapshot_v1.production_provider_approval').fetchone(),(0,))
    baseline=counts()
    config=OpenAIReviewedConfiguration(tenant,'openai','gpt-review-model',h('independent reviewed synthetic tokenizer'),
          h('independent reviewed synthetic pricing'),120,20,1000000,2000000,int(time.time())+300)
    config_sha=config.commitment()
    source_sha=h('owner committed A13 source version, no source certification')
    cap=20000
    args=(config_sha,source_sha,config.model,generation,100,20,cap)
    def attest(values=args,role=ROLE):return call(role,SQL,values)
    check('unbound_metadata_reader_denied',attest(),False)
    stages=('A01','A02','A13','A14','GM')
    env={stage:dict(provider='openai',model=config.model,config_sha=config_sha,
        credential_ref=ref,credential_generation=generation,source_version_sha=source_sha if stage=='A13' else h('source-'+stage),
        purpose='strategy-draft:'+stage,cap_micro=cap) for stage in stages}
    env['A01']['execution_plan_sha']=h('fixture-a01-plan-pin')
    check('actual_owner_OpenAI_envelope_approval',call(owner,"SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+interval '3 minutes',%s,%s)",(subject,key,cap*5,Jsonb(env))),True)
    def scope(c):
        c.execute("SELECT set_config('smarton.openai_meta_tenant',%s,true),set_config('smarton.openai_meta_subject',%s,true),set_config('smarton.openai_meta_request',%s,true)",(tenant,subject,key))
    def add_config(cfg):
        body=_json({'domain':'smarton-managed-openai-config-v1-review','configuration':asdict(cfg)}).decode('ascii')
        sha=cfg.commitment()
        assert sha==h(body)
        with factory('snapshot_owner')() as c:
            scope(c);c.execute('INSERT INTO '+TABLE+'(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,%s)',(tenant,sha,body,'fixture-a15'))
        return sha
    deny_execute('reader_cannot_register_config',ROLE,'INSERT INTO '+TABLE+'(tenant_id,configuration_sha,config_body,reviewed_by) VALUES(%s,%s,%s,%s)',(tenant,config_sha,'{}','fixture-a15'))
    check('canonical_configuration_body_digest',add_config(config),config_sha)
    check('approved_config_but_unbound_reader_denied',attest(),False)
    vals=(ROLE,tenant,subject,key,jobs['A13'],'A13','fixture-a15',config_sha,source_sha,100,20,cap)
    insert='INSERT INTO '+BIND+' VALUES('+','.join(['%s']*len(vals))+')'
    deny_execute('reader_cannot_self_bind',ROLE,insert,vals)
    deny_execute('manifest_owner_cannot_bind_reviewer',owner,insert,vals)
    with factory('snapshot_owner')() as c:
        scope(c);c.execute(insert,vals)
    check('actual_independent_OpenAI_A13_metadata',attest(),True)
    check('repeat_is_snapshot_not_consumed_permit',attest(),True)
    try:
        with factory('snapshot_owner')() as c:scope(c);c.execute(insert,vals)
    except psycopg.errors.UniqueViolation:check('offline_binding_cannot_rebind',True,True)
    else:raise AssertionError('duplicate binding')
    for ix,wrong,label in ((0,h('other-config'),'configuration'),(1,h('other-source'),'source'),
        (2,'deepseek-flash','provider_model'),(3,generation+1,'generation'),(4,101,'input'),
        (5,21,'output'),(6,cap+1,'cap')):
        altered=list(args);altered[ix]=wrong
        check('wrong_'+label+'_denied',attest(tuple(altered)),False)
    deny_execute('owner_not_metadata_reader',owner,SQL,args)
    deny_execute('gate_not_metadata_reader',login,SQL,args)
    deny_execute('reader_no_manifest_select',ROLE,'SELECT count(*) FROM snapshot_v1.customer_strategy_manifest')
    deny_execute('reader_no_vault_metadata_direct',ROLE,'SELECT generation FROM snapshot_v1.customer_api_vault')
    deny_execute('reader_no_configuration_select',ROLE,'SELECT count(*) FROM '+TABLE)
    deny_execute('reader_no_config_update',ROLE,'UPDATE '+TABLE+' SET reviewed_at=clock_timestamp()')
    deny_execute('reader_no_binding_delete',ROLE,'DELETE FROM '+BIND)
    with admin() as c:
        c.execute('GRANT SELECT (generation) ON snapshot_v1.customer_api_vault TO '+ROLE)
    check('column_acl_drift_denied',attest(),False)
    with admin() as c:
        c.execute('REVOKE SELECT (generation) ON snapshot_v1.customer_api_vault FROM '+ROLE)
        c.execute('GRANT EXECUTE ON FUNCTION snapshot_v1.customer_strategy_manifest_valid(jsonb,bigint) TO '+ROLE)
    check('direct_function_acl_drift_denied',attest(),False)
    with admin() as c:c.execute('REVOKE EXECUTE ON FUNCTION snapshot_v1.customer_strategy_manifest_valid(jsonb,bigint) FROM '+ROLE)
    check('exact_acl_restored',attest(),True)
    # Actual current vault row changes in this disposable fixture only.
    def fixture_update(table,set_sql,where,values):
        with admin() as c:
            c.execute("SET session_replication_role=replica")
            c.execute('UPDATE snapshot_v1.'+table+' SET '+set_sql+' WHERE '+where,values)
    fixture_update('customer_api_vault','generation=generation+1','tenant_id=%s',(tenant,))
    check('actual_vault_rotation_denies_old_metadata',attest(),False)
    fixture_update('customer_api_vault','generation=%s','tenant_id=%s',(generation,tenant))
    # Existing canonical vault CHECK requires revoked row fields cleared.
    # Keep the exact synthetic encrypted row inside PG tempfile, never read
    # material into the reviewer or Python, and restore only in this fixture.
    with admin() as c:
        c.execute('CREATE TEMP TABLE fixture_openai_previous AS SELECT * FROM snapshot_v1.customer_api_vault WHERE tenant_id=%s',(tenant,))
        c.execute('SET session_replication_role=replica')
        c.execute("UPDATE snapshot_v1.customer_api_vault SET active=false,key_ref=NULL,encryption_key_version=NULL,nonce=NULL,ciphertext=NULL,monthly_cap_minor=NULL WHERE tenant_id=%s",(tenant,))
        c.commit()
        check('actual_vault_inactive_denied',attest(),False)
        c.execute("UPDATE snapshot_v1.customer_api_vault v SET active=p.active,key_ref=p.key_ref,encryption_key_version=p.encryption_key_version,nonce=p.nonce,ciphertext=p.ciphertext,monthly_cap_minor=p.monthly_cap_minor FROM fixture_openai_previous p WHERE v.tenant_id=p.tenant_id")
        c.execute('DROP TABLE fixture_openai_previous');c.commit()
    fixture_update('customer_api_vault','monthly_cap_minor=1','tenant_id=%s',(tenant,))
    check('actual_vault_cap_reduction_denied',attest(),False)
    fixture_update('customer_api_vault','monthly_cap_minor=%s','tenant_id=%s',(v_cap,tenant))
    fixture_update('membership','active=false','tenant_id=%s AND subject=%s',(tenant,'fixture-a15'))
    check('reviewer_membership_revoked_denied',attest(),False)
    fixture_update('membership','active=true','tenant_id=%s AND subject=%s',(tenant,'fixture-a15'))
    fixture_update('membership','active=false','tenant_id=%s AND subject=%s',(tenant,subject))
    check('viewer_membership_revoked_denied',attest(),False)
    fixture_update('membership','active=true','tenant_id=%s AND subject=%s',(tenant,subject))
    fixture_update('queue_grant','active=false','tenant_id=%s AND subject=%s',(tenant,subject))
    check('customer_queue_right_revoked_denied',attest(),False)
    fixture_update('queue_grant','active=true','tenant_id=%s AND subject=%s',(tenant,subject))
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.customer_strategy_limit(tenant_id,version,max_open,max_day,set_by,set_at,valid_until) SELECT tenant_id,version+1,max_open,max_day,set_by,set_at,valid_until FROM snapshot_v1.customer_strategy_limit WHERE tenant_id=%s",(tenant,))
    check('new_owner_limit_version_denies_old_envelope',attest(),False)
    with admin() as c:c.execute('DELETE FROM snapshot_v1.customer_strategy_limit WHERE tenant_id=%s AND version=2',(tenant,))
    # Repin a synthetic immutable review config in the disposable fixture
    # admin only to prove combined approved context, price and expiry checks;
    # no runtime login has the privilege to change these records.
    def repin(sha):
        fixture_update('managed_openai_review_binding','configuration_sha=%s','reader_login=%s',(sha,ROLE))
        fixture_update('customer_strategy_manifest',"envelope=jsonb_set(envelope,'{A13,config_sha}',to_jsonb(%s::text))",'tenant_id=%s AND subject=%s AND request_key=%s',(sha,tenant,subject,key))
    for cfg,label in ((replace(config,context_tokens=119),'combined_context'),
                      (replace(config,max_output_tokens=19),'max_output'),
                      (replace(config,input_rate_microusd_per_million=200000000),'worst_case_cost'),
                      (replace(config,expires_at=int(time.time())-1),'configuration_expiry')):
        sha=add_config(cfg);repin(sha)
        check(label+'_denied_even_with_repin',attest((sha,*args[1:])),False)
    repin(config_sha)
    check('actual_current_metadata_restored',attest(),True)
    with factory(ROLE)() as c:
        c.execute("SELECT set_config('smarton.openai_meta_tenant','foreign',true),set_config('smarton.openai_meta_subject','Other',true),set_config('smarton.openai_meta_request','unrelated',true)")
        check('caller_ambient_scope_not_authority',c.execute(SQL,args).fetchone()[0],True)
        wrong=(config_sha,h('foreign source'),*args[2:])
        check('caller_ambient_scope_cannot_substitute_source',c.execute(SQL,wrong).fetchone()[0],False)
    # Existing owner revocation and independent configuration revocation.
    check('actual_owner_manifest_revocation',call(owner,'SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)',(subject,key)),True)
    check('owner_manifest_revocation_denied',attest(),False)
    with admin() as c:c.execute("DELETE FROM snapshot_v1.customer_strategy_manifest_revoked WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,key))
    check('fixture_manifest_restored_for_config_revocation',attest(),True)
    deny_execute('reader_cannot_revoke_config',ROLE,'INSERT INTO snapshot_v1.managed_openai_review_config_revoked(tenant_id,configuration_sha) VALUES(%s,%s)',(tenant,config_sha))
    with factory('snapshot_owner')() as c:
        scope(c);c.execute('INSERT INTO snapshot_v1.managed_openai_review_config_revoked(tenant_id,configuration_sha) VALUES(%s,%s)',(tenant,config_sha))
    check('independent_config_revocation_denied',attest(),False)
    check('no_admission_grant_dispatch_attempt_hold_or_usage_change',counts(),baseline)
    with admin() as c:
        before=c.execute('SELECT (SELECT count(*) FROM '+TABLE+'),(SELECT count(*) FROM '+BIND+'),(SELECT count(*) FROM snapshot_v1.managed_openai_review_config_revoked)').fetchone()
        try:execute(c,'customer_strategy_manifest_openai_metadata_v1_down.proposal.sql')
        except psycopg.errors.RaiseException as exc:
            check('populated_rollback_refused',exc.diag.message_primary,'OpenAI metadata review evidence exists');c.rollback()
        else:raise AssertionError('populated rollback')
        check('rollback_preserves_exact_review_evidence',c.execute('SELECT (SELECT count(*) FROM '+TABLE+'),(SELECT count(*) FROM '+BIND+'),(SELECT count(*) FROM snapshot_v1.managed_openai_review_config_revoked)').fetchone(),before)
    print(json.dumps({'actual_pg16':True,'actual_owner_envelope':True,'actual_openai_vault_metadata':True,
        'actual_review_configuration':True,'actual_independent_metadata_login':True,'provider_calls':0,'external_provider_calls':0,
        'dispatch_authorized':False,'canonical_adopted':False,'passed':len(checks),'failed':0,'checks':checks}),flush=True)

if __name__=='__main__':
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('SMARTON_OPENAI_METADATA_DISPOSABLE_ONLY')!='yes' or os.getenv('CUSTOMER_RUN')!='yes' or os.getenv('MANIFEST_METADATA_ONLY')!='yes':
        raise SystemExit('disposable hosted fixture only')
    # Reuse the exact genuine customer request/owner window/START harness,
    # replacing its fixture hook only; the existing worker files are untouched.
    import customer_strategy_manifest_case as fixture
    fixture.run=run
    import full_chain_055_harness as harness
    harness.main()
    raise AssertionError('metadata-only fixture must exit before any worker')
