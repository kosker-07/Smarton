"""Fixed catalog pins for the independently reviewed *split* strategy profile.

No dynamic role/fallback or runtime policy change. The old separate customer
key service remains untouched. These two fixed entrypoints require real
certificate-bound PostgreSQL connections and the exact new SQL authority.
"""
from hashlib import sha256

DB_NAME="smarton"
OPENAI_ROLE="vault_writer"
DEEPSEEK_ROLE="deepseek_vault_writer"
# Existing reviewed union write body intentionally counts both providers and
# shared budget obligations. Never restore the old 017 write body here.
OPENAI=(
    ("snapshot_v1.vault_admin_active(text,text)","d1880456b9b0dab55d138fe7ebbb944a7090d5f7f049af7443958fe2a9d7c24a",False),
    ("snapshot_v1.vault_generation(text,text)","ce28a8a5c85ee8c76265e4896cbf5fa83f7a429200ca1cddf93b540b305da9e1",True),
    ("snapshot_v1.vault_admin_write(text,text,text,bigint,bigint,text,text,bytea,bytea,bigint,bytea)","18998c29e628f7ad1bce94a185a1b53513e3f72395d0a78cd31e67ae2429bfc7",True),
    ("snapshot_v1.vault_admin_status(text,text)","ad60ffa4325499259e09b58449f64b87c138c5273ddc023d27fb485204e5c2b7",True),
    ("snapshot_v1.vault_enrollment_binding(text,text,bytea)","4bbc46f1ee952ea71c3fd01c27847c33f1e2d53616525955f25b1161cdc456b3",True),
)
DEEPSEEK=(
    ("snapshot_v1.deepseek_admin_active(text,text)","a30131884f18758e5e449078d11ac73262cd1f333abd19f5f43530444262c89f",False),
    ("snapshot_v1.deepseek_admin_generation(text,text)","471429eff2b1579e3b47115d8aad58a84430ecac3237c88a5baeb1dc3746b1d7",True),
    ("snapshot_v1.deepseek_admin_write(text,text,text,bigint,text,text,bytea,bytea,bigint,bytea)","3bfd18181b9effe3e86152283bbd7616ac3ee7de4beac0727b8f600afd8edd78",True),
)
# Generated from an independently executed exact prospective PG16 catalog,
# not from a runtime supplied flag. This pin covers the 19 added policies.
POLICY_SHA="a1771935e96191c472ecc9a11e969b30defc90233145ac9eaf08b4981abf9d66"
_POLICY_SQL="""SELECT encode(sha256(convert_to(coalesce(jsonb_agg(jsonb_build_array(
 c.relname,p.polname,p.polcmd::text,p.polpermissive,
 ARRAY(SELECT pg_get_userbyid(x)::text FROM unnest(p.polroles) x ORDER BY pg_get_userbyid(x)),
 pg_get_expr(p.polqual,p.polrelid),pg_get_expr(p.polwithcheck,p.polrelid)) ORDER BY c.relname,p.polname)::text,'') ,'UTF8')),'hex')
 FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='snapshot_v1' AND p.polname LIKE 'provider_split_%'"""
# Check both role inventories on every actual connection. No extra access in
# another managed schema or raw relation/column/sequence; no role membership.
_SCOPE="""n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_'"""
class SplitVaultUnavailable(RuntimeError):pass
def _need(ok):
    if not ok:raise SplitVaultUnavailable("provider-specific vault unavailable")
def _identity(db,role,serial):
    _need(type(serial) is int and serial>0 and db.autocommit is True)
    db.execute("SET SESSION search_path=pg_catalog,pg_temp")
    row=db.execute("""SELECT current_database(),current_user,session_user,s.ssl,s.version,s.client_dn,s.client_serial,
      r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication),
      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
      has_schema_privilege(current_user,'snapshot_v1','USAGE') AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE'),
      NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY')
      FROM pg_roles r,pg_stat_ssl s WHERE r.rolname=current_user AND s.pid=pg_backend_pid()""").fetchone()
    _need(row is not None and row[:4]==(DB_NAME,role,role,True) and row[4] in ("TLSv1.2","TLSv1.3")
        and row[5] in ("CN="+role,"/CN="+role) and row[6:]==(serial,True,True,True,True))
def _role_inventory(db,role,expected):
    attrs=db.execute("""SELECT rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
      has_schema_privilege(rolname,'snapshot_v1','USAGE'),NOT has_database_privilege(rolname,current_database(),'CREATE,TEMPORARY')
      FROM pg_roles r WHERE r.rolname=%s""",(role,)).fetchone()
    _need(attrs==(True,True,True,True))
    sigs=[sig for sig,_,public in expected if public]
    # Only the intended function signatures, not just their names.
    got=db.execute("""SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
      WHERE """+_SCOPE+""" AND has_function_privilege(%s,p.oid,'EXECUTE') ORDER BY p.oid""",(role,)).fetchall()
    want=db.execute("SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) x ORDER BY 1",(sigs,)).fetchall()
    _need(len(want)==len(sigs) and all(x[0] is not None for x in want) and got==want)
    for sig,digest,public in expected:
        row=db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.prosecdef,p.provolatile::text,pg_get_userbyid(p.proowner),
          p.prokind='f' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
          has_function_privilege(%s,p.oid,'EXECUTE'),
          NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
            WHERE a.grantee<>p.proowner AND NOT(%s AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=%s)
                 AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
          FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(role,public,role,sig)).fetchone()
        _need(row==(digest,public,"v","snapshot_owner",True,public,True))
    row=db.execute("""SELECT
     NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE """+_SCOPE+"""
       AND CASE WHEN c.relkind IN ('r','p','v','m','f') THEN
         (has_any_column_privilege(%s,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,c.oid,'DELETE,TRUNCATE,TRIGGER'))
         ELSE false END),
     NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE """+_SCOPE+"""
       AND CASE WHEN c.relkind='S' THEN has_sequence_privilege(%s,c.oid,'USAGE,SELECT,UPDATE') ELSE false END),
     NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE """+_SCOPE+""" AND has_schema_privilege(%s,n.oid,'CREATE'))""",(role,role,role,role)).fetchone()
    _need(row==(True,True,True))
def _policies(db):
    _need(db.execute(_POLICY_SQL).fetchone()==(POLICY_SHA,))
    _need(db.execute("""SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='snapshot_v1' AND c.relname IN ('customer_api_vault','deepseek_vault','vault_admin_audit','deepseek_vault_audit',
        'vault_admin_grant','deepseek_vault_admin_grant','browser_session_binding','customer_session','membership','owner_monthly_spend_policy','tenant_model_allocation')
      AND pg_get_userbyid(c.relowner)='snapshot_owner' AND c.relrowsecurity AND c.relforcerowsecurity""").fetchone()==(11,))
def _check(db,serial,role):
    _identity(db,role,serial);_role_inventory(db,OPENAI_ROLE,OPENAI);_role_inventory(db,DEEPSEEK_ROLE,DEEPSEEK);_policies(db)
def verify_openai_writer(db,serial):
    _check(db,serial,OPENAI_ROLE)
def verify_deepseek_writer(db,serial):
    _check(db,serial,DEEPSEEK_ROLE)
