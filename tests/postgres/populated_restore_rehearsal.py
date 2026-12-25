"""Release-review logical backup/restore rehearsal: disposable PG16 clusters only.
No production backup, source fence activation, recovery-ledger adoption, private object
storage or production certificate/key transfer. Fixture passwords are not archived.
"""
import os,subprocess,tempfile,secrets,json, re
from pathlib import Path
from hashlib import sha256
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb
import w07_service_harness as pg
from internal.auth.session import PostgresSessionAuthority,VerifiedIdentity,_digest
from internal.contracts.service import Response
from internal.runtime.customer_strategy_request import CustomerStrategyRequest
from internal.runtime.customer_strategy_dispatch import CustomerStrategyStart
from internal.runtime.customer_budget_reader import CustomerBudgetReader
from internal.runtime.gm_customer_draft_repository import GMCustomerDraftRepository

APP=('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1','owner_password_v1')
FIXTURE='shared_role_union_disposable_test_only'
def safety():
    assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('SMARTON_POPULATED_RESTORE_ONLY')=='yes'
    assert (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,pg.DB)==('127.0.0.1','55432','smarton_ci',FIXTURE,'smarton_w07_service')
    assert os.getenv('RESTORE_PGPORT')=='55433'
    source_ca=Path(os.environ['ROLE052_TEST_CA']).resolve()
    target_ca=Path(os.environ['BACKUP_TARGET_CA']).resolve()
    assert source_ca.is_file() and target_ca.is_file() and source_ca!=target_ca and source_ca.read_bytes()!=target_ca.read_bytes()
    return source_ca,target_ca

def run_restore(label,source_admin,verify_target):
    source_ca,target_ca=safety()
    checks=[]
    def check(name,value,wanted=True):
        assert value==wanted,name
        checks.append(name)
    def connect(port,ca,role='smarton_ci',password=FIXTURE,dbname=None):
        return psycopg.connect(host='127.0.0.1',port=port,dbname=dbname or pg.DB,user=role,password=password,
            sslmode='verify-full',sslrootcert=str(ca),connect_timeout=5)
    source=lambda:connect(55432,source_ca)
    target=lambda:connect(55433,target_ca)
    def postgres(port,ca):return connect(port,ca,dbname='postgres')
    def cli(command,port,ca,*args,stdin=None):
        env={**os.environ,'PGPASSWORD':FIXTURE,'PGSSLMODE':'verify-full','PGSSLROOTCERT':str(ca)}
        p=subprocess.run(['/usr/lib/postgresql/16/bin/'+command,'--host=127.0.0.1','--port='+str(port),'--username=smarton_ci',*args],env=env,input=stdin,capture_output=True,timeout=180)
        if p.returncode:
            # command diagnostics only; never print dump/archive/password material
            raise AssertionError(command+' failed: '+p.stderr.decode(errors='replace')[-400:])
        return p.stdout
    ROLE_QUERY="""SELECT rolname::text,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls,rolconnlimit,coalesce(rolconfig::text,''),coalesce(rolvaliduntil::text,'')
      FROM pg_roles WHERE rolname NOT LIKE 'pg\\_%' ESCAPE '\\' ORDER BY 1"""
    MEMBERS="""SELECT r.rolname::text,m.rolname::text,g.rolname::text,a.admin_option,a.inherit_option,a.set_option FROM pg_auth_members a JOIN pg_roles r ON r.oid=a.roleid JOIN pg_roles m ON m.oid=a.member JOIN pg_roles g ON g.oid=a.grantor ORDER BY 1,2,3"""
    def roles(c):return c.execute(ROLE_QUERY).fetchall(),c.execute(MEMBERS).fetchall()
    def tls(c):return c.execute("SELECT ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone()
    def sid(c):return c.execute("SELECT system_identifier::text FROM pg_control_system()").fetchone()[0]
    with postgres(55432,source_ca) as c,postgres(55433,target_ca) as r:
        before_roles,members=roles(c)
        fixture=set(pg.ROLES)|{'smarton_ci','profile_owner'}|({'owner_password_runtime','recovery_operator'} if label in ('GATED','BROKER') else set())
        check('only_reviewed_fixture_cluster_roles',set(x[0] for x in before_roles)<=fixture)
        check('ordinary_fixture_roles_not_privileged',all(not any((x[1],x[3],x[4],x[6],x[7])) for x in before_roles if x[0]!='smarton_ci'))
        check('distinct_clusters',sid(c)!=sid(r))
        check('both_pg16',tuple(x.execute("SELECT current_setting('server_version_num')::int/10000").fetchone()[0] for x in (c,r)),(16,16))
        check('both_tls',all(tls(x)[0] for x in (c,r)))
        check('target_empty_database',r.execute("SELECT count(*) FROM pg_database WHERE datname=%s",(pg.DB,)).fetchone()[0],0)
        check('target_only_fixture_admin',set(row[0] for row in roles(r)[0]),{'smarton_ci'})
    def inventory(c):
        c.execute("SET LOCAL search_path=pg_catalog,pg_temp");c.execute("SET LOCAL TIME ZONE 'UTC'")
        schemas=tuple(r[0] for r in c.execute("SELECT nspname FROM pg_namespace WHERE nspname=ANY(%s) ORDER BY 1",(list(APP),)).fetchall())
        # No owner or ACL OIDs cross clusters: normalize by role name, and order ACL entries.
        acl=lambda n:"coalesce((SELECT array_agg(a::text ORDER BY a::text) FROM unnest("+n+") a),ARRAY[]::text[])"
        q={
        'schema':"SELECT nspname,pg_get_userbyid(nspowner),"+acl("coalesce(nspacl,acldefault('n',nspowner))")+" FROM pg_namespace WHERE nspname=ANY(%s) ORDER BY 1",
        'relations':"SELECT n.nspname,c.relname,c.relkind,pg_get_userbyid(c.relowner),c.relrowsecurity,c.relforcerowsecurity,"+acl("coalesce(c.relacl,CASE WHEN c.relkind='S' THEN acldefault('s',c.relowner) WHEN c.relkind IN ('r','p','v','m','f') THEN acldefault('r',c.relowner) ELSE ARRAY[]::aclitem[] END)")+" FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY(%s) ORDER BY 1,2",
        'columns':"SELECT n.nspname,c.relname,a.attnum,a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,a.attgenerated,pg_get_expr(d.adbin,d.adrelid),coalesce(co.collname,''),"+acl('a.attacl')+" FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_attrdef d ON (d.adrelid,d.adnum)=(a.attrelid,a.attnum) LEFT JOIN pg_collation co ON co.oid=a.attcollation WHERE n.nspname=ANY(%s) AND a.attnum>0 AND NOT a.attisdropped ORDER BY 1,2,3",
        'functions':"SELECT n.nspname,p.proname,pg_get_function_identity_arguments(p.oid),pg_get_userbyid(p.proowner),p.prokind,p.prosecdef,p.provolatile,p.proconfig,encode(sha256(convert_to(pg_get_functiondef(p.oid),'UTF8')),'hex'),"+acl("coalesce(p.proacl,acldefault('f',p.proowner))")+" FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=ANY(%s) AND p.prokind IN ('f','p') ORDER BY 1,2,3",
        'constraints':"SELECT n.nspname,coalesce(c.relname,''),p.conname,p.contype,CASE WHEN p.contype='c' THEN '' ELSE pg_get_constraintdef(p.oid) END,p.convalidated,p.condeferrable,p.condeferred,p.connoinherit FROM pg_constraint p LEFT JOIN pg_class c ON c.oid=p.conrelid JOIN pg_namespace n ON n.oid=p.connamespace WHERE n.nspname=ANY(%s) ORDER BY 1,2,3,4",
        'indexes':"SELECT n.nspname,c.relname,i.relname,pg_get_indexdef(x.indexrelid),x.indisunique,x.indisvalid,x.indisready FROM pg_index x JOIN pg_class c ON c.oid=x.indrelid JOIN pg_class i ON i.oid=x.indexrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY(%s) ORDER BY 1,2,3",
        'triggers':"SELECT n.nspname,c.relname,t.tgname,pg_get_triggerdef(t.oid),t.tgenabled FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY(%s) AND NOT t.tgisinternal ORDER BY 1,2,3",
        'policies':"SELECT schemaname,tablename,policyname,permissive,roles,cmd,qual,with_check FROM pg_policies WHERE schemaname=ANY(%s) ORDER BY 1,2,3",
        'sequences':"SELECT schemaname,sequencename,sequenceowner,data_type::text,start_value,min_value,max_value,increment_by,cycle,cache_size,last_value FROM pg_sequences WHERE schemaname=ANY(%s) ORDER BY 1,2",
        }
        got={name:c.execute(st,(list(schemas),)).fetchall() for name,st in q.items()}
        got['db']=c.execute("SELECT datname,pg_get_userbyid(datdba),encoding,datlocprovider,datcollate,datctype,daticulocale,datconnlimit,"+acl("coalesce(datacl,acldefault('d',datdba))")+" FROM pg_database WHERE datname=current_database()").fetchall()
        got['extensions']=c.execute("SELECT extname,extversion FROM pg_extension ORDER BY 1").fetchall()
        tables=c.execute("SELECT n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=ANY(%s) AND c.relkind IN ('r','p') ORDER BY 1,2",(list(schemas),)).fetchall()
        got['rows']={}
        for ns,table in tables:
            got['rows'][ns+'.'+table]=c.execute(sql.SQL("SELECT count(*),encode(sha256(convert_to(coalesce(string_agg(to_jsonb(x)::text,'' ORDER BY to_jsonb(x)::text),''),'UTF8')),'hex') FROM {}.{} x").format(sql.Identifier(ns),sql.Identifier(table))).fetchone()
        got['ledger']=c.execute("SELECT * FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()
        got['checks']=c.execute("""SELECT CASE WHEN x.conrelid<>0 THEN x.conrelid::regclass::text ELSE x.contypid::regtype::text END,
          x.conname,pg_get_constraintdef(x.oid),x.contypid<>0 FROM pg_constraint x JOIN pg_namespace n ON n.oid=x.connamespace
          WHERE n.nspname=ANY(%s) AND x.contype='c' ORDER BY 1,2,4""",(list(schemas),)).fetchall()
        return got
    with source() as c:
        check('source_db_verified_tls',tls(c)[0])
        source_before=inventory(c)
        check('source_populated_tables',sum(n>0 for n,d in source_before['rows'].values())>=8)
    # Role globals are not a DB archive. Export role definitions only, never password material.
    globals_bytes=cli('pg_dumpall',55432,source_ca,'--roles-only','--no-role-passwords')
    check('globals_no_passwords',b' PASSWORD ' not in globals_bytes.upper())
    check('global_admin_already_exists',globals_bytes.count(b'CREATE ROLE smarton_ci;')==1)
    globals_bytes=globals_bytes.replace(b'CREATE ROLE smarton_ci;\n',b'',1)
    cli('psql',55433,target_ca,'--dbname=postgres','--set=ON_ERROR_STOP=1','--quiet',stdin=globals_bytes)
    # Each login gets a fresh ephemeral target-only password. The production migration
    # is not being used to transfer source passwords or external provider credentials.
    target_passwords={}
    with postgres(55433,target_ca) as r:
        for entry in before_roles:
            name,login=entry[0],entry[5]
            if login and name!='smarton_ci':
                password=secrets.token_hex(24);target_passwords[name]=password
                r.execute(sql.SQL('ALTER ROLE {} PASSWORD {}').format(sql.Identifier(name),sql.Literal(password)))
        r.commit()
        check('role_definitions_and_memberships_exact',roles(r),(before_roles,members))
    with tempfile.TemporaryDirectory(prefix='smarton-fixture-restore-') as directory:
        path=Path(directory)/'db.dump'
        cli('pg_dump',55432,source_ca,'--dbname='+pg.DB,'--format=custom','--create','--file='+str(path))
        check('actual_custom_archive_bytes',path.stat().st_size>1024 and path.read_bytes()[:5]==b'PGDMP')
        cli('pg_restore',55433,target_ca,'--dbname=postgres','--create','--exit-on-error',str(path))
    with source() as c:check('source_unchanged_by_archive_and_restore',inventory(c),source_before)
    with target() as c:
        check('restored_db_verified_tls',tls(c)[0])
        after=inventory(c)
        check('exact_all_populated_and_empty_table_rows',after['rows'],source_before['rows'])
        check('exact_ledger',after['ledger'],source_before['ledger'])
        print('RESTORE_ROWS_AND_LEDGER_MATCH',label,len(after['rows']),sum(n for n,d in after['rows'].values()),flush=True)
        for part in source_before:
            if part in ('rows','ledger'):continue
            if part=='policies':
                before_policy={tuple(x[:3]):x[3:] for x in source_before[part]}
                after_policy={tuple(x[:3]):x[3:] for x in after[part]}
                check('exact_policy_identities_and_roles',
                      {k:(v[0],tuple(v[1]),v[2]) for k,v in before_policy.items()},
                      {k:(v[0],tuple(v[1]),v[2]) for k,v in after_policy.items()})
                # Reparse exact source policy expression against the restored
                # table in a rollback-only transaction. PostgreSQL dump/reparse
                # can flatten nested AND nodes, as with reviewed CHECK reparse.
                with c.transaction(force_rollback=True):
                    for (ns,tab,name),v in before_policy.items():
                        after_v=after_policy[(ns,tab,name)]
                        if v==after_v:continue
                        perm,rr,cmd,qual,withcheck=v
                        assert perm in ('PERMISSIVE','RESTRICTIVE') and cmd in ('ALL','SELECT','INSERT','UPDATE','DELETE')
                        targets=sql.SQL(',').join(sql.SQL('PUBLIC') if r.lower()=='public' else sql.Identifier(r) for r in rr)
                        stmt=sql.SQL('CREATE POLICY zz_restore_policy_probe ON {}.{} AS {} FOR {} TO {}').format(sql.Identifier(ns),sql.Identifier(tab),sql.SQL(perm),sql.SQL(cmd),targets)
                        if qual is not None:stmt+=sql.SQL(' USING ('+qual+')')
                        if withcheck is not None:stmt+=sql.SQL(' WITH CHECK ('+withcheck+')')
                        c.execute(stmt)
                        got=c.execute("SELECT permissive,roles,cmd,qual,with_check FROM pg_policies WHERE schemaname=%s AND tablename=%s AND policyname='zz_restore_policy_probe'",(ns,tab)).fetchone()
                        assert got==after_v,('policy semantic mismatch',ns,tab,name)
                        c.execute(sql.SQL('DROP POLICY zz_restore_policy_probe ON {}.{}').format(sql.Identifier(ns),sql.Identifier(tab)))
                check('exact_policy_parser_semantics',True)
            elif part=='checks':
                # The same exact recovery-inventory rule: pg_restore can regroup
                # CHECK syntax on parse. Reparse the source definition on target
                # inside a rolled-back transaction and compare resulting constraint.
                before_checks={(name,n,domain):text for name,n,text,domain in source_before[part]}
                after_checks={(name,n,domain):text for name,n,text,domain in after[part]}
                check('exact_check_constraint_identities',set(before_checks),set(after_checks))
                with c.transaction(force_rollback=True):
                    for (name,n,domain),text in before_checks.items():
                        if text==after_checks[(name,n,domain)]:continue
                        prefix=('ALTER DOMAIN ' if domain else 'ALTER TABLE ')+name
                        c.execute(prefix+' ADD CONSTRAINT zz_restore_probe '+text+('' if text.endswith('NOT VALID') else ' NOT VALID'))
                        got=c.execute("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='zz_restore_probe' AND "+('contypid=%s::regtype' if domain else 'conrelid=%s::regclass'),(name,)).fetchone()[0]
                        assert got.removesuffix(' NOT VALID')==after_checks[(name,n,domain)].removesuffix(' NOT VALID'),('constraint semantic mismatch',name,n)
                        c.execute(prefix+' DROP CONSTRAINT zz_restore_probe')
                check('exact_check_constraint_parser_semantics',True)
            else:
                if after[part]!=source_before[part]:
                    a,b={repr(x) for x in source_before[part]},{repr(x) for x in after[part]}
                    print('RESTORE_CATALOG_DIFF',part,'source_only',sorted(a-b)[:6],'target_only',sorted(b-a)[:6],flush=True)
                check('exact_'+part,after[part],source_before[part])
        check('restored_original_role_definitions',roles(c),(before_roles,members))
    def factory(role):
        assert role in target_passwords
        return lambda:connect(55433,target_ca,role,target_passwords[role])
    login='customer_strategy_transport_broker' if label=='BROKER' else ('customer_strategy_requester' if label in ('COMBINED','GATED') else 'gm_customer_draft_reader')
    with factory(login)() as c:
        check('restored_actual_customer_login_tls',c.execute("SELECT current_user,session_user,current_database()").fetchone(),(login,login,pg.DB))
        check('restored_login_tls_verified',tls(c)[0])
    verify_target(factory,target,source,check)
    print(json.dumps(dict(populated_restore_pg16=True,scenario=label,passed=len(checks),checks=checks,table_count=len(source_before['rows']),populated_tables=sum(n>0 for n,d in source_before['rows'].values()),row_count=sum(n for n,d in source_before['rows'].values()),fixture_roles=len(before_roles),distinct_cluster=True,verified_tls=True,role_passwords_archived=False,canonical_adopted=False,external_provider_calls=0,production_restore=False)),flush=True)

def combined(factory,admin,expect,*,gated=False):
    safety()
    # Exact combined336 reapply already includes profile parity and the
    # restricted transaction-witness metadata extension. No overlay installs here.
    t,subject,owner,operator='Lale','Okur','fixture-restore-owner','fixture-restore-operator'
    def call(role,stmt,args=()):
        with factory(role)() as c:r=c.execute(stmt,args).fetchone()[0];c.commit();return r
    with factory('snapshot_seed')() as c:
        pg.bind(c,t)
        c.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,%s,true,clock_timestamp()+interval '6 hours')",(t,subject))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'customer_strategy_owner',true),(%s,%s,'customer_strategy_operator',true)",(t,owner,t,operator));c.commit()
    with factory('snapshot_owner')() as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES('POLICY',%s,%s),('START',%s,%s)",(t,owner,t,operator));c.commit()
    expect('backup_actual_owner_limit',call('customer_strategy_limit_admin',"SELECT snapshot_v1.set_customer_strategy_limit(2,3,clock_timestamp()+interval '1 day')"),1)
    expect('backup_actual_owner_window',call('customer_strategy_limit_admin',"SELECT snapshot_v1.set_customer_strategy_run_window(240,clock_timestamp()+interval '1 day')"),1)
    authority=PostgresSessionAuthority(factory('session_resolver'),factory('session_issuer'),factory('session_revoker'),expected_database=pg.DB)
    digest=_digest(authority.issue(VerifiedIdentity(t,subject,True)))
    other=_digest(authority.issue(VerifiedIdentity('Çam',subject,True)))
    from internal.auth.browser_generation import BrowserGenerations,BrowserPointer
    from internal.vault.customer_keys import VaultSessionBinding
    from internal.contracts.service import Context
    import role_provider_055 as rp
    # Actual existing reviewed synthetic encrypted fixture key only (no provider I/O).
    with admin() as c:period=c.execute("SELECT date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date").fetchone()[0]
    with factory('owner_spend_approver')() as c:c.execute("INSERT INTO snapshot_v1.owner_monthly_spend_policy(period_start,server_charge_minor,server_receipt_sha256) VALUES (%s,1000,%s)",(period,sha256(b'fixture restore server policy').hexdigest()))
    browser_gen=BrowserGenerations(factory('browser_session_runtime'),expected_database=pg.DB)
    browser=browser_gen.bootstrap();ptr=browser_gen.begin(browser,0)
    assert browser_gen.commit(browser,ptr.generation,digest)==BrowserPointer(ptr.generation,digest)
    with factory('vault_admin_issuer')() as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.vault_admin_grant VALUES(%s,%s,clock_timestamp()+interval '1 hour',true)",(t,subject));c.commit()
    rp.store_key(lambda role:factory(role)(),factory,pg.bind,pg.DB,Context(t,subject,True),VaultSessionBinding(_digest(browser),ptr.generation,digest),expect)
    with admin() as c:ref,generation=c.execute("SELECT key_ref,generation FROM snapshot_v1.deepseek_vault WHERE tenant_id=%s",(t,)).fetchone()
    with factory('snapshot_owner')() as c:
        pg.bind(c,t);c.execute("INSERT INTO snapshot_v1.customer_budget_read_approval(tenant_id,subject,expires_at) VALUES(%s,%s,clock_timestamp()+interval '1 hour')",(t,subject));c.commit()
    budget_before=CustomerBudgetReader(factory('customer_budget_reader'),expected_database=pg.DB,enabled=True).latest(digest)
    expect('backup_actual_approved_customer_budget_visible',budget_before.status,200)
    key=secrets.token_hex(24)
    api=CustomerStrategyRequest(factory('customer_strategy_requester'),expected_database=pg.DB)
    expect('backup_actual_customer_request',api.ask(digest,key).status,202)
    expect('backup_actual_operator_start',CustomerStrategyStart(factory('customer_strategy_starter'),expected_database=pg.DB,subject=subject).start(key,240),'STARTED')
    with admin() as c:
        jobs=dict(c.execute("SELECT stage,job_key FROM snapshot_v1.customer_strategy_run_job WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(t,subject,key)).fetchall())
    expect('backup_actual_five_stage_map',sorted(jobs),['A01','A02','A13','A14','GM'])
    digest_of=lambda v:sha256(v.encode()).hexdigest()
    # These are explicit fictional metadata witnesses, no corresponding credential or source rows.
    # The real owner approval and stage cap admission authorize metadata only, never a provider.
    env={stage:dict(provider='deepseek',model='deepseek-flash',config_sha=digest_of('fixture-restore-no-config'),credential_ref=ref,credential_generation=generation,source_version_sha=digest_of('fixture-restore-no-source-'+stage),purpose='strategy-draft:'+stage,cap_micro=100) for stage in jobs}
    approve_sql="SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+interval '30 minutes',500,%s)"
    expect('backup_actual_independent_owner_metadata_manifest',call('customer_strategy_limit_admin',approve_sql,(subject,key,Jsonb(env))),True)
    with factory('snapshot_owner')() as c:
        c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,subject))
        c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_gate_binding VALUES('customer_strategy_manifest_gate',%s,%s,%s)",(t,subject,key));c.commit()
    gate_sql="SELECT snapshot_v1.admit_customer_strategy_manifest_stage(%s,%s,%s,%s,%s,%s,%s)"
    gate_args=(t,subject,key,jobs['A01'],'A01',Jsonb(env['A01']),100)
    expect('backup_actual_metadata_cap_admission',call('customer_strategy_manifest_gate',gate_sql,gate_args),True)
    with admin() as c:
        expect('backup_no_execution_or_provider_rows',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(0,0,0))
    original=api.status(digest);other_status=api.status(other)
    display_other_before=GMCustomerDraftRepository(factory('gm_customer_draft_reader'),expected_database=pg.DB,accepted_display=True).latest(other)
    budget_other_before=CustomerBudgetReader(factory('customer_budget_reader'),expected_database=pg.DB,enabled=True).latest(other)
    expect('backup_source_display_cross_tenant_no_content',display_other_before.status in (401,403,404) and not display_other_before.body,True)
    expect('backup_source_budget_cross_tenant_no_content',budget_other_before.status in (401,403,404) and not budget_other_before.body,True)
    expect('backup_actual_customer_working',(original.status,original.body['state']),(200,'WORKING'))
    expect('backup_actual_other_customer_isolated',(other_status.status,other_status.body['state']),(200,'NONE'))
    def verify(target_factory,target_admin,source,check):
        def tgt(role,stmt,args=()):
            with target_factory(role)() as c:r=c.execute(stmt,args).fetchone()[0];c.commit();return r
        restored=CustomerStrategyRequest(target_factory('customer_strategy_requester'),expected_database=pg.DB)
        check('restored_actual_customer_reader_ready',restored.ready())
        check('restored_customer_request_status',restored.status(digest),original)
        check('restored_cross_tenant_status',restored.status(other),other_status)
        check('restored_unknown_session_denied',restored.status(b'x'*32),Response(401))
        check('restored_operator_start_replay',CustomerStrategyStart(target_factory('customer_strategy_starter'),expected_database=pg.DB,subject=subject).start(key,240),'ALREADY')
        check('restored_owner_manifest_cannot_overwrite',tgt('customer_strategy_limit_admin',approve_sql,(subject,key,Jsonb(env))),False)
        check('restored_cap_cannot_replay',tgt('customer_strategy_manifest_gate',gate_sql,gate_args),False)
        check('restored_no_source_no_prepare',tgt('customer_strategy_manifest_gate',"SELECT snapshot_v1.prepare_manifest_a01(%s,%s,%s,%s,%s,%s)",(t,subject,key,jobs['A01'],Jsonb(env['A01']),Jsonb({}))),False)
        reader=GMCustomerDraftRepository(target_factory('gm_customer_draft_reader'),expected_database=pg.DB,accepted_display=True)
        old=GMCustomerDraftRepository(target_factory('gm_customer_draft_reader'),expected_database=pg.DB)
        check('restored_accepted_display_grant_swap',(reader.ready(),old.ready()),(True,False))
        check('restored_no_accepted_content_no_display',reader.latest(digest),Response(404))
        check('restored_no_accepted_display_cross_tenant',reader.latest(other),display_other_before)
        budget=CustomerBudgetReader(target_factory('customer_budget_reader'),expected_database=pg.DB,enabled=True)
        check('restored_exact_approved_customer_budget',budget.latest(digest),budget_before)
        check('restored_budget_foreign_unapproved',budget.latest(other),budget_other_before)
        with target_admin() as c:
            check('restored_all_runtime_and_transport_pins',c.execute("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams(),snapshot_v1.manifest_a02_runtime_pins(),snapshot_v1.manifest_a02_runtime_seams(),snapshot_v1.manifest_a13_runtime_pins(),snapshot_v1.manifest_a13_runtime_seams(),snapshot_v1.manifest_a14_derivation_pins(),snapshot_v1.manifest_a14_derivation_seams(),snapshot_v1.manifest_transport_catalog(),snapshot_v1.gm_shown_rules_unchanged()").fetchone(),(True,)*10)
            check('restored_stage_metadata_only',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_used),(SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(1,1,0,0))
        check('restored_gm_unbound_owner_decision_denied',tgt('gm_plan_owner_approver',"SELECT gm_commitment_v1.decide(%s,'approve')",('0'*64,)),False)
        with target_factory('customer_strategy_manifest_gate')() as c:
            try:c.execute("SELECT * FROM snapshot_v1.customer_strategy_manifest")
            except psycopg.errors.InsufficientPrivilege:check('restored_gate_direct_raw_access_denied',True);c.rollback()
            else:raise AssertionError('gate raw')
        # Target-only revocation proves permissions are live and independent of source.
        check('restored_owner_can_revoke_fixture_manifest',tgt('customer_strategy_limit_admin',"SELECT snapshot_v1.revoke_customer_strategy_manifest(%s,%s)",(subject,key)),True)
        other_args=(t,subject,key,jobs['A02'],'A02',Jsonb(env['A02']),100)
        check('restored_revoked_manifest_denies_new_stage',tgt('customer_strategy_manifest_gate',gate_sql,other_args),False)
        restored_auth=PostgresSessionAuthority(target_factory('session_resolver'),target_factory('session_issuer'),target_factory('session_revoker'),expected_database=pg.DB)
        check('restored_actual_session_revocation',restored_auth.revoke_digest(digest),True)
        check('restored_revoked_session_denied',restored.status(digest),Response(401))
        check('source_customer_session_remained_live',api.status(digest),original)
        with source() as c:check('source_manifest_not_revoked_by_restore_target',c.execute("SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_revoked").fetchone()[0],0)
    if gated:
        return digest,other,key
    run_restore('COMBINED',admin,verify)

def stale_full_witness_fixture(admin,db,expect):
    """Privileged disposable historical row shape only. No actual witness or approval.
    The existing offline source_row is genuinely created by the recovery fixture.
    Populate a separately expired observation to test retention/nonreuse, not authorization.
    """
    from hashlib import sha256
    with admin() as c:
        digest=c.execute("SELECT enrollment_sha FROM gm_full_witness_v1.source_row").fetchone()[0]
        expect('restore_fixture_no_prior_full_observation',c.execute("SELECT count(*) FROM gm_full_witness_v1.observation").fetchone()[0],0)
        c.execute("INSERT INTO gm_full_witness_v1.observation VALUES(pg_current_xact_id(),pg_backend_pid(),%s,%s,%s,floor(extract(epoch FROM clock_timestamp()))::bigint-60,pg_current_xact_id()::text::xid,pg_backend_pid())",(digest,sha256(b'fixture historical custody, NOT approved').hexdigest(),sha256(b'fixture historical private commitment, NOT source').hexdigest()));c.commit()
    with db('customer_strategy_gm_custody_reader') as c:
        expect('restore_fixture_expired_observation_not_reusable_before_quarantine',c.execute('SELECT * FROM gm_full_witness_v1.observe_finish()').fetchall(),[])
def gated_after_quarantine(admin,prepared):
    """Latest all-four full-witness and launch gate case already installed exact recovery guards and
    irreversibly quarantined the populated synthetic source. Restore that state
    into another cluster and prove all latest write fences still reject."""
    from internal.recovery.fenced_restore import gate_problems
    digest,other,key=prepared
    def verify(target_factory,target_admin,source,check):
        with source() as c:
            check('gated_source_exact_complete_write_gate',gate_problems(c),[])
            check('gated_source_is_quarantined',c.execute("SELECT state FROM snapshot_v1.recovery_control").fetchone()[0],'QUARANTINED')
        with target_admin() as c:
            check('gated_target_exact_complete_write_gate',gate_problems(c),[])
            check('gated_target_quarantine_and_revoked_sessions',c.execute("SELECT (SELECT state FROM snapshot_v1.recovery_control),(SELECT count(*) FROM snapshot_v1.customer_session WHERE revoked_at IS NULL),(SELECT count(*) FROM owner_password_v1.active_session WHERE digest IS NOT NULL)").fetchone(),('QUARANTINED',0,0))
            check('gated_target_restored_customer_manifest_metadata',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_used),(SELECT count(*) FROM snapshot_v1.production_dispatch)").fetchone(),(1,1,0))
            gm_digest=c.execute("SELECT gm_commitment_v1.enrollment_sha(e) FROM gm_commitment_v1.enrollment e").fetchone()[0]
        check('gated_target_request_closed',CustomerStrategyRequest(target_factory('customer_strategy_requester'),expected_database=pg.DB).status(digest),Response(401))
        check('gated_target_budget_closed',CustomerBudgetReader(target_factory('customer_budget_reader'),expected_database=pg.DB,enabled=True).latest(digest),Response(401))
        check('gated_target_display_closed',GMCustomerDraftRepository(target_factory('gm_customer_draft_reader'),expected_database=pg.DB,accepted_display=True).latest(digest),Response(401))
        def denied(role,stmt,args=()):
            with target_factory(role)() as c:
                try:c.execute(stmt,args)
                except psycopg.Error as e:c.rollback();return e.diag.message_primary=='recovery quarantine'
                return False
        check('gated_target_independent_metadata_revoke_denied',denied('gm_plan_owner_approver',"SELECT gm_commitment_v1.decide(%s,'revoke')",(gm_digest,)))
        with target_admin() as c:
            check('gated_target_full_witness_historical_rows_expired',c.execute("SELECT (SELECT count(*) FROM gm_full_witness_v1.source_row),(SELECT count(*) FROM gm_full_witness_v1.observation),(SELECT count(*) FROM gm_full_witness_v1.observation WHERE expires_at<floor(extract(epoch FROM clock_timestamp())))").fetchone(),(1,1,1))
            check('gated_target_no_launch_approval_manufactured',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.manifest_launch_binding),(SELECT count(*) FROM snapshot_v1.manifest_launch_approval),(SELECT count(*) FROM snapshot_v1.manifest_launch_revoked),(SELECT count(*) FROM snapshot_v1.manifest_launch_observed)").fetchone(),(0,0,0,0))
        check('gated_target_historical_full_observation_not_reusable',denied('customer_strategy_gm_custody_reader',"SELECT * FROM gm_full_witness_v1.observe_finish()"),True)
        with target_factory('gm_plan_projector')() as c:check('gated_target_full_source_does_not_publish',c.execute("SELECT * FROM gm_full_witness_v1.publish()").fetchall(),[])
        with target_factory('customer_strategy_launch_reviewer')() as c:check('gated_target_unbound_launch_reviewer_denied',c.execute("SELECT snapshot_v1.approve_manifest_launch(%s,%s,%s,clock_timestamp()+interval '1 minute'),snapshot_v1.revoke_manifest_launch()",('0'*64,'1'*64,'2'*64)).fetchone(),(False,False))
        tables=(('gm_commitment_v1','enrollment'),('gm_commitment_v1','decision'),('gm_custody_v1','enrollment'),('gm_custody_v1','decision'),('gm_witness_v1','source_row'),('gm_witness_v1','observation'),('gm_full_witness_v1','source_row'),('gm_full_witness_v1','observation'),('snapshot_v1','manifest_launch_binding'),('snapshot_v1','manifest_launch_approval'),('snapshot_v1','manifest_launch_revoked'),('snapshot_v1','manifest_launch_observed'))
        def counts():
            with target_admin() as c:return tuple(c.execute(sql.SQL('SELECT count(*) FROM {}.{}').format(sql.Identifier(ns),sql.Identifier(tab))).fetchone()[0] for ns,tab in tables)
        before=counts()
        for ns,tab in tables:
            with target_admin() as c:col=c.execute("SELECT attname FROM pg_attribute WHERE attrelid=to_regclass(%s) AND attnum>0 AND NOT attisdropped ORDER BY attnum LIMIT 1",(ns+'.'+tab,)).fetchone()[0]
            rel=sql.SQL('{}.{}').format(sql.Identifier(ns),sql.Identifier(tab));field=sql.Identifier(col)
            for verb,stmt in (('insert',sql.SQL('INSERT INTO {} SELECT * FROM {} WHERE false').format(rel,rel)),('update',sql.SQL('UPDATE {} SET {}={} WHERE false').format(rel,field,field)),('delete',sql.SQL('DELETE FROM {} WHERE false').format(rel)),('truncate',sql.SQL('TRUNCATE {}, snapshot_v1.manifest_launch_revoked, snapshot_v1.manifest_launch_observed').format(rel) if (ns,tab)==('snapshot_v1','manifest_launch_approval') else sql.SQL('TRUNCATE {}').format(rel))):
                check('gated_target_'+ns+'_'+tab+'_'+verb+'_denied',denied('snapshot_owner',stmt))
        check('gated_target_metadata_records_retained',counts(),before)
        with target_admin() as c:check('gated_target_catalog_remains_complete',gate_problems(c),[])
    run_restore('GATED',admin,verify)

def display(shared,key,digest,draft,foreign,other):
    safety()
    factory,admin,expect=(shared[k] for k in ('factory','admin','expect'))
    new=GMCustomerDraftRepository(factory('gm_customer_draft_reader'),expected_database=pg.DB,accepted_display=True)
    existing=new.latest(digest)
    expect('backup_actual_approved_display_before_restore',(existing.status,existing.body==draft),(200,True))
    foreign_status=new.latest(foreign);other_status=new.latest(other)
    def verify(target_factory,target_admin,source,check):
        restored=GMCustomerDraftRepository(target_factory('gm_customer_draft_reader'),expected_database=pg.DB,accepted_display=True)
        legacy=GMCustomerDraftRepository(target_factory('gm_customer_draft_reader'),expected_database=pg.DB)
        check('restored_actual_accepted_reader_acl_swap',(restored.ready(),legacy.ready()),(True,False))
        check('restored_exact_independently_approved_draft',restored.latest(digest),existing)
        check('restored_foreign_customer_denied',restored.latest(foreign),foreign_status)
        check('restored_other_customer_denied',restored.latest(other),other_status)
        check('restored_unknown_session_denied',restored.latest(b'x'*32),Response(401))
        with target_admin() as c:
            check('restored_actual_accepted_and_display_rows',c.execute("SELECT (SELECT count(*) FROM snapshot_v1.queue_job WHERE tenant_id=%s AND subject=%s AND request_key=%s AND state='ACCEPTED'),(SELECT count(*) FROM snapshot_v1.gm_accepted_display WHERE tenant_id=%s AND subject=%s AND job_id=%s AND revoked_at IS NULL)",(key.tenant,key.subject,key.job_id)*2).fetchone(),(1,1))
            check('restored_original_admission_and_display_pins',c.execute("SELECT snapshot_v1.gm_shown_rules_unchanged()").fetchone()[0])
            check('restored_old_read_execute_removed',c.execute("SELECT has_function_privilege('gm_customer_draft_reader','snapshot_v1.read_gm_customer_draft(bytea)','EXECUTE'),has_function_privilege('gm_customer_draft_reader','snapshot_v1.read_gm_accepted_draft_v1(bytea)','EXECUTE')").fetchone(),(False,True))
        with target_factory('gm_customer_draft_reader')() as c:
            try:c.execute("SELECT * FROM snapshot_v1.gm_accepted_display")
            except psycopg.errors.InsufficientPrivilege:check('restored_display_reader_no_raw',True);c.rollback()
            else:raise AssertionError('display reader raw')
        with target_factory('gm_display_approver')() as c:
            check('restored_actual_independent_display_revoke',c.execute("SELECT snapshot_v1.revoke_gm_display(%s,%s,%s,%s,'display-approver')",(key.tenant,key.subject,key.job_id,key.lease_generation)).fetchone()[0]);c.commit()
        check('restored_display_revocation_no_content',restored.latest(digest),Response(404))
        check('source_display_remains_visible',new.latest(digest),existing)
    run_restore('DISPLAY',admin,verify)
