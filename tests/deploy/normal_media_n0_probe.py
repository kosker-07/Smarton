"""Isolated N0 structural catalog/constraint proof; no authority or operational rows.

Call only in existing disposable fresh PG16 harness after the exact reviewed
media + recovery proposals. owner_sql must use ORIGINAL snapshot_owner login,
not SET ROLE. Constraint semantics are read from actual validated PG catalog; no sample metadata rows are created.
"""
import json,os
TABLES=("normal_media_source_commitment","normal_media_source_item","normal_media_launch_commitment",
        "normal_media_launch_revocation","normal_media_operation_evidence","normal_media_asset_metadata",
        "normal_media_settlement_evidence")
NAMES=",".join("'"+x+"'" for x in TABLES)
def run(*,admin_sql,owner_sql,apply_owner_sql,check):
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("SMARTON_NORMAL_MEDIA_N0_ONLY")=="yes"
    assert owner_sql("SELECT current_user||'|'||session_user")=="snapshot_owner|snapshot_owner"
    before=admin_sql("""SELECT coalesce(jsonb_object_agg(n.nspname||'.'||p.oid::regprocedure::text,
      jsonb_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl)),'{}')::text
      FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN('snapshot_v1','media_v1','profile_v1')""")
    role_snapshot=admin_sql("""SELECT jsonb_agg(jsonb_build_array(rolname,rolcanlogin,rolinherit,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication) ORDER BY rolname)::text FROM pg_roles""")
    members=admin_sql("SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY roleid,member,grantor),'[]')::text FROM pg_auth_members m")
    ledger=admin_sql("SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY version),'[]')::text FROM snapshot_v1.schema_migrations x")
    account=admin_sql("SELECT (SELECT count(*) FROM media_v1.account)+(SELECT count(*) FROM media_v1.credential)+(SELECT count(*) FROM media_v1.launch)+(SELECT count(*) FROM media_v1.operation)+(SELECT count(*) FROM media_v1.hold)+(SELECT count(*) FROM media_v1.canonical_asset)")
    check("normal_media_n0_no_prior_operational_rows",account=="0")
    # Source review must approve exact gate beforehand; no fallback installation.
    check("normal_media_n0_canonical_recovery_prerequisite",admin_sql("SELECT to_regprocedure('snapshot_v1.write_recovery_gate()') IS NOT NULL AND snapshot_v1.recovery_is_open()")=="t")
    up="internal/db/customer_strategy_normal_media_n0.proposal.sql"; down="internal/db/customer_strategy_normal_media_n0_down.proposal.sql"
    apply_owner_sql(up)
    def inventory():
        return admin_sql("""SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
         WHERE n.nspname='snapshot_v1' AND c.relname IN ("""+NAMES+""") AND c.relowner='snapshot_owner'::regrole
         AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity
         AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)""")
    check("normal_media_n0_exact_seven_owner_private_rls_tables",inventory()=="7")
    check("normal_media_n0_exact_seven_read_only_policies",admin_sql("""SELECT count(*)=7 FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname='snapshot_v1' AND c.relname IN ("""+NAMES+""") AND p.polname='n0_inventory_only' AND p.polcmd='r'
       AND p.polroles=ARRAY['snapshot_owner'::regrole::oid] AND p.polpermissive AND p.polwithcheck IS NULL""")=="t")
    check("normal_media_n0_no_additional_policy",admin_sql("""SELECT count(*) FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ("""+NAMES+")")=="7")
    check("normal_media_n0_exact_two_statement_fences",admin_sql("""SELECT count(*)=14 FROM pg_trigger x JOIN pg_class c ON c.oid=x.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='snapshot_v1' AND c.relname IN ("""+NAMES+""") AND x.tgenabled='O' AND x.tgtype=62 AND x.tgqual IS NULL
      AND x.tgnargs=0 AND x.tgattr::text='' AND x.tgconstraint=0 AND x.tgparentid=0 AND NOT x.tgisinternal
      AND ((x.tgname='a_recovery_gate' AND x.tgfoid=to_regprocedure('snapshot_v1.write_recovery_gate()')) OR
           (x.tgname='zz_normal_media_n0_sealed' AND x.tgfoid=to_regprocedure('snapshot_v1.normal_media_n0_sealed()')))""")=="t")
    check("normal_media_n0_private_fence_function",admin_sql("""SELECT NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
       AND NOT p.prosecdef AND p.proowner='snapshot_owner'::regrole AND p.provolatile='v'
       FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.normal_media_n0_sealed()')""")=="t")
    # Every owner direct statement is refused, even a zero-row INSERT or a
    # no-op UPDATE. Catch exact SQLSTATE/message inside existing owner session.
    deps={
      "normal_media_source_commitment":TABLES,"normal_media_source_item":("normal_media_source_item",),
      "normal_media_launch_commitment":TABLES[2:],"normal_media_launch_revocation":("normal_media_launch_revocation",),
      "normal_media_operation_evidence":TABLES[4:],"normal_media_asset_metadata":("normal_media_asset_metadata",),
      "normal_media_settlement_evidence":("normal_media_settlement_evidence",)}
    for tab in TABLES:
        rel="snapshot_v1."+tab
        for op,stmt in (("insert","INSERT INTO "+rel+" SELECT * FROM "+rel+" WHERE false"),
           ("update","UPDATE "+rel+" SET tenant_id=tenant_id WHERE false"),("delete","DELETE FROM "+rel+" WHERE false"),
           ("truncate","TRUNCATE "+",".join("snapshot_v1."+x for x in deps[tab]))):
            script="DO $t$ BEGIN BEGIN EXECUTE $q$"+stmt+"$q$;RAISE EXCEPTION 'write unexpectedly allowed'; EXCEPTION WHEN insufficient_privilege THEN IF SQLERRM<>'normal media N0 sealed' THEN RAISE;END IF; END;END $t$;SELECT 'closed';"
            check("normal_media_n0_"+tab+"_"+op+"_denied",owner_sql(script).splitlines()[-1]=="closed")
    # Exact FK targets; no new operational table/hold or authority linkage.
    fk=admin_sql("""SELECT coalesce(jsonb_agg(DISTINCT jsonb_build_array(c.relname,nr.nspname,cr.relname)),'[]')::text
     FROM pg_constraint x JOIN pg_class c ON c.oid=x.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace
     JOIN pg_class cr ON cr.oid=x.confrelid JOIN pg_namespace nr ON nr.oid=cr.relnamespace
     WHERE n.nspname='snapshot_v1' AND c.relname IN ("""+NAMES+""") AND x.contype='f'""")
    links={tuple(row) for row in json.loads(fk)}
    check("normal_media_n0_exact_canonical_fk_links",{
      ("normal_media_source_commitment","snapshot_v1","customer_strategy_media_job"),
      ("normal_media_source_commitment","snapshot_v1","artifact_receipt"),
      ("normal_media_source_item","snapshot_v1","read_grant"),
      ("normal_media_launch_commitment","media_v1","account"),
      ("normal_media_launch_commitment","media_v1","credential"),
      ("normal_media_launch_revocation","snapshot_v1","normal_media_launch_commitment"),
      ("normal_media_asset_metadata","snapshot_v1","normal_media_operation_evidence"),
      ("normal_media_settlement_evidence","snapshot_v1","normal_media_operation_evidence")}<=links)
    check("normal_media_n0_no_fixture_operation_or_launch_fk",all(x[2] not in ("launch","operation","hold","canonical_asset") for x in links))
    # Inspect exact CHECK expression semantics through real PG parser.
    constraints=json.loads(admin_sql("""SELECT coalesce(jsonb_agg(jsonb_build_array(c.relname,pg_get_constraintdef(x.oid)) ORDER BY c.relname,x.conname),'[]')::text
       FROM pg_constraint x JOIN pg_class c ON c.oid=x.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname='snapshot_v1' AND c.relname IN ("""+NAMES+""") AND x.contype='c' AND x.convalidated"""))
    for tab,parts in {
      "normal_media_source_commitment":("image_artifact_id IS NULL","image_artifact_id IS NOT NULL","source_reviewer"),
      "normal_media_launch_commitment":("credential_environment","production","metadata_only","expires_at <= original_deadline","expires_at <= source_valid_until"),
      "normal_media_operation_evidence":("UNKNOWN_EXTERNAL","provider_receipt_sha256 IS NULL","STATUS_COMPLETED"),
      "normal_media_asset_metadata":("STATUS_COMPLETED","image/png","video/mp4","byte_count"),
      "normal_media_settlement_evidence":("UNKNOWN_NO_BILLING","actual_microusd IS NULL","billing_receipt_sha256 IS NULL","held_microusd >= quoted_microusd")}.items():
        body=" ".join(x[1] for x in constraints if x[0]==tab)
        check("normal_media_n0_"+tab+"_checks_validated",all(part in body for part in parts))
    def empties():
        return admin_sql("SELECT "+"+".join("(SELECT count(*) FROM snapshot_v1."+t+")" for t in TABLES))
    check("normal_media_n0_zero_metadata_rows",empties()=="0")
    after=admin_sql("""SELECT coalesce(jsonb_object_agg(n.nspname||'.'||p.oid::regprocedure::text,
      jsonb_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl)),'{}')::text
      FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN('snapshot_v1','media_v1','profile_v1')""")
    old,new=json.loads(before),json.loads(after)
    check("normal_media_n0_preserves_all_existing_function_body_acl",all(new.get(k)==v for k,v in old.items()) and len(new)==len(old)+1)
    check("normal_media_n0_roles_unchanged",admin_sql("""SELECT jsonb_agg(jsonb_build_array(rolname,rolcanlogin,rolinherit,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication) ORDER BY rolname)::text FROM pg_roles""")==role_snapshot)
    check("normal_media_n0_memberships_unchanged",admin_sql("SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY roleid,member,grantor),'[]')::text FROM pg_auth_members m")==members)
    check("normal_media_n0_ledger_unchanged",admin_sql("SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY version),'[]')::text FROM snapshot_v1.schema_migrations x")==ledger)
    check("normal_media_n0_zero_operational_change",admin_sql("SELECT (SELECT count(*) FROM media_v1.account)+(SELECT count(*) FROM media_v1.credential)+(SELECT count(*) FROM media_v1.launch)+(SELECT count(*) FROM media_v1.operation)+(SELECT count(*) FROM media_v1.hold)+(SELECT count(*) FROM media_v1.canonical_asset)")==account)
    apply_owner_sql(down)
    check("normal_media_n0_empty_down_exact",admin_sql("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ("+NAMES+")")=="0")
    apply_owner_sql(up)
    check("normal_media_n0_empty_reapply",inventory()=="7" and empties()=="0")
    print("NORMAL_MEDIA_N0_RESULT tables=7 current_authority=false execution=false new_roles=0 provider=0 production=false",flush=True)
