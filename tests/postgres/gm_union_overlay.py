"""Applies the reviewed GM proposals and the one-schema union to the fixture, and
proves that the union refuses a schema it was not generated for."""
import importlib.util,json,os,sys
import w07_service_harness as pg
UNION='gm_deepseek_union_v1.proposal.sql'
def read(name):return (pg.ROOT/'internal/db'/name).read_text()
def apply_gm_union(c,db,expect):
    for name in ('044_gm_exact_worker.proposal.sql','044_gm_shared_union.integration.sql','048_gm_strict_predecessor_gate.proposal.sql','gm_review_rows_once_v1.proposal.sql'):
        c.execute(read(name),prepare=False)
    c.commit()
    union=read(UNION);state=lambda:c.execute("""SELECT to_regclass('snapshot_v1.deepseek_vault') IS NULL,
        (SELECT encode(sha256(convert_to(string_agg(pg_get_functiondef(p.oid),'' ORDER BY p.oid::regprocedure::text),'UTF8')),'hex') FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace AND p.prokind='f'),
        (SELECT encode(sha256(convert_to(string_agg(conrelid::regclass::text||conname||pg_get_constraintdef(oid),'' ORDER BY conrelid::regclass::text,conname),'UTF8')),'hex') FROM pg_constraint WHERE connamespace='snapshot_v1'::regnamespace)""").fetchone()
    spec=importlib.util.spec_from_file_location('build_union',pg.ROOT/'tools/build_gm_deepseek_union.py');tool=importlib.util.module_from_spec(spec);spec.loader.exec_module(tool)
    with c.transaction():
        c.execute('SET LOCAL search_path=pg_catalog');found=dict(c.execute(tool.catalog_query()).fetchall())
    c.commit()
    if found!=json.loads(read('gm_deepseek_union_prior.json')):
        print('PRIOR '+json.dumps(found,sort_keys=True),file=sys.stderr);raise AssertionError('prior catalog')
    functions,tables=tool.names();expect('GM_union_pins_every_named_object',({n.split('(')[0].split(' ')[1] for n in found if n.startswith('function ')},{n.split('.')[1] for n in found if n.startswith('table ')}),(set(functions),set(tables)))
    clean=state();c.commit();expect('GM_union_not_there_yet',clean[0],True)
    def refused(name,sql,message,detail=None):
        try:c.execute(sql,prepare=False)
        except Exception as exc:expect('GM_union_'+name+'_refused',(exc.diag.message_primary,detail if detail is None else exc.diag.message_detail),(message,detail));c.rollback()
        else:raise AssertionError(name)
    sig='snapshot_v1.customer_vault_gm_ready(text,text,text,text,text,text)'
    original=c.execute('SELECT pg_get_functiondef(%s::regprocedure)',(sig,)).fetchone()[0]
    assert original.count('RETURN false')==1
    for name,drift,undo in (('changed_body',original.replace('RETURN false','RETURN  false'),original),('changed_rights','ALTER FUNCTION '+sig+' SECURITY INVOKER','ALTER FUNCTION '+sig+' SECURITY DEFINER'),
        ('public_function','GRANT EXECUTE ON FUNCTION '+sig+' TO PUBLIC','REVOKE EXECUTE ON FUNCTION '+sig+' FROM PUBLIC'),('changed_owner','ALTER FUNCTION '+sig+' OWNER TO smarton_ci','ALTER FUNCTION '+sig+' OWNER TO snapshot_owner')):
        c.execute(drift,prepare=False);c.commit();refused(name,union,'GM schema differs from the reviewed one');c.execute(undo,prepare=False);c.commit()
    one=lambda q,*a:c.execute(q,a).fetchone()[0]
    hold,grant='snapshot_v1.gm_hold_approval','snapshot_v1.role_attempt_grant'
    check=one("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid=%s::regclass AND conname='gm_hold_approval_model_check'",hold)
    policy=one("SELECT with_check FROM pg_policies WHERE schemaname='snapshot_v1' AND policyname='gm_hold_approval_insert'")
    swap=lambda text:'ALTER TABLE '+hold+' DROP CONSTRAINT gm_hold_approval_model_check;ALTER TABLE '+hold+' ADD CONSTRAINT gm_hold_approval_model_check '+text
    table=lambda n:'table '+n
    f_ready=next(n for n in found if n.startswith('function snapshot_v1.customer_vault_gm_ready('))
    for name,drift,undo,where in (('other_role_execute','GRANT EXECUTE ON FUNCTION '+sig+' TO queue_runtime','REVOKE EXECUTE ON FUNCTION '+sig+' FROM queue_runtime',f_ready),
        ('changed_check',swap('CHECK (true)'),swap(check),table(hold)),('changed_policy','ALTER POLICY gm_hold_approval_insert ON '+hold+' WITH CHECK(true)','ALTER POLICY gm_hold_approval_insert ON '+hold+' WITH CHECK('+policy+')',table(hold)),
        ('extra_policy','CREATE POLICY extra ON '+grant+' USING(true)','DROP POLICY extra ON '+grant,table(grant)),('row_security_off','ALTER TABLE '+grant+' NO FORCE ROW LEVEL SECURITY','ALTER TABLE '+grant+' FORCE ROW LEVEL SECURITY',table(grant)),
        ('table_grant','GRANT DELETE ON '+grant+' TO queue_runtime','REVOKE DELETE ON '+grant+' FROM queue_runtime',table(grant)),('column_grant','GRANT UPDATE(active) ON '+hold+' TO queue_runtime' if 'active' in [r[0] for r in c.execute("SELECT attname FROM pg_attribute WHERE attrelid=%s::regclass",(hold,))] else 'GRANT UPDATE(amount) ON '+hold+' TO queue_runtime','REVOKE ALL ON '+hold+' FROM queue_runtime',table(hold)),
        ('trigger_off','ALTER TABLE '+grant+' DISABLE TRIGGER gm_require_bound_hold','ALTER TABLE '+grant+' ENABLE TRIGGER gm_require_bound_hold',table(grant)),
        ('called_function','ALTER FUNCTION snapshot_v1.recovery_is_open() SECURITY '+('INVOKER' if one("SELECT prosecdef FROM pg_proc WHERE oid='snapshot_v1.recovery_is_open()'::regprocedure") else 'DEFINER'),'ALTER FUNCTION snapshot_v1.recovery_is_open() SECURITY '+('DEFINER' if one("SELECT prosecdef FROM pg_proc WHERE oid='snapshot_v1.recovery_is_open()'::regprocedure") else 'INVOKER'),'function snapshot_v1.recovery_is_open()')):
        c.execute(drift,prepare=False);c.commit();refused(name,union,'GM schema differs from the reviewed one',where);c.execute(undo,prepare=False);c.commit()
    # A failure in the very last step leaves nothing behind.
    end=union.rindex('COMMIT;');refused('late_failure',union[:end]+"DO $x$ BEGIN RAISE EXCEPTION 'late'; END $x$;\n"+union[end:],'late')
    expect('GM_union_refusals_changed_nothing',state(),clean);c.commit()
    c.execute(union,prepare=False);c.commit()
    refused('second_time',union,'GM schema without DeepSeek required')
    with db('snapshot_owner') as o:o.execute(read('gm_timezone_lookup_v1.proposal.sql'),prepare=False)
    if os.getenv('GM_CASE','').endswith(('first','fresh')):apply_roles(c,refused,state,expect)
def apply_roles(c,refused,state,expect):
    """A01/A02/A14 with a named provider, before any role job of the fixture runs."""
    roles=read('role_deepseek_v1.proposal.sql');before=state();c.commit()
    sig='snapshot_v1.a02_read_source(text,text,text,text,text,bigint,text,bigint,text,text,text)'
    original=c.execute('SELECT pg_get_functiondef(%s::regprocedure)',(sig,)).fetchone()[0];assert original.count('RETURN QUERY')==1
    for name,drift,undo in (('role_changed_body',original.replace('RETURN QUERY','RETURN  QUERY'),original),('role_public_function','GRANT EXECUTE ON FUNCTION '+sig+' TO PUBLIC','REVOKE EXECUTE ON FUNCTION '+sig+' FROM PUBLIC')):
        c.execute(drift,prepare=False);c.commit();refused(name,roles,'role schema differs from the reviewed one');c.execute(undo,prepare=False);c.commit()
    end=roles.rindex('COMMIT;');refused('role_late_failure',roles[:end]+"DO $x$ BEGIN RAISE EXCEPTION 'late'; END $x$;\n"+roles[end:],'late')
    expect('GM_union_role_refusals_changed_nothing',state(),before);c.commit()
    c.execute(roles,prepare=False);c.commit()
    refused('role_second_time',roles,'GM union without role provider required')
    one=lambda q,*a:c.execute(q,a).fetchone()[0]
    expect('GM_union_no_hold_no_provider',one("SELECT snapshot_v1.role_job_provider('A01','no-such','no-such','no-such',1)"),None)
    expect('GM_union_role_no_public_execute',one("SELECT count(*) FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='snapshot_v1'::regnamespace AND a.grantee=0 AND (p.proname LIKE '%%\\_for' OR p.proname='role_job_provider')"),0)
    c.commit()
    # The output cap holds for every role and any input size, not only above 100000.
    check=one("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='snapshot_v1.role_attempt_grant'::regclass AND conname='provider_context_limit'")
    assert check.startswith('CHECK (');allowed=lambda role,policy,i,o,model='deepseek-flash':one('SELECT '+check[6:]+' FROM (VALUES(%s::text,%s::text,%s::integer,%s::integer,%s::text,false,%s::text)) v(role,policy_version,max_input_tokens,max_output_tokens,model,fixture_only,route)',role,policy,i,o,model,'gpt-primary')
    for role,policy,top in (('A01','role-artifact-v2',1048576),('A02','role-artifact-v2',1048576),('A13','policy-1',100000),('A14','role-artifact-v2',1048576),('GM','gm-strategy-v2',1048576)):
        expect('GM_union_'+role+'_token_limits',[allowed(role,policy,*x) for x in ((1,4096),(1,4097),(1000,100000),(top,4096),(top+1,1),(top,4097))],[True,False,False,True,False,False])
    expect('GM_union_openai_token_limits_unchanged',[allowed('A01','role-artifact-v2',*x,'gpt-approved-test') for x in ((1,100000),(100000,4097),(100001,1))],[True,True,False]);c.commit()
    # A13: which provider the customer agreed to, for this exact job and input set.
    import secrets
    from psycopg import sql
    for role in ('a13_consent_approver','a13_hold_writer'):
        pg.ROLES[role]='fixture_'+secrets.token_hex(24)
        c.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {} NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(role),sql.Literal(pg.ROLES[role])))
        c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
    c.commit()
    consent=read('a13_consent_hold_v1.proposal.sql');before=state();c.commit()
    sig='snapshot_v1.customer_vault_worker_ready(text,text,text,text,text,text)'
    c.execute('GRANT EXECUTE ON FUNCTION '+sig+' TO PUBLIC');c.commit();refused('a13_public_function',consent,'A13 schema differs from the reviewed one');c.execute('REVOKE EXECUTE ON FUNCTION '+sig+' FROM PUBLIC');c.commit()
    end=consent.rindex('COMMIT;');refused('a13_late_failure',consent[:end]+"DO $x$ BEGIN RAISE EXCEPTION 'late'; END $x$;\n"+consent[end:],'late')
    expect('GM_union_a13_refusals_changed_nothing',state(),before);c.commit()
    c.execute(consent,prepare=False);c.commit()
    refused('a13_second_time',consent,'role provider without A13 consent required')
