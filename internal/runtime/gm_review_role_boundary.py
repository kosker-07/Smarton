"""Pure existing strict PostgreSQL role/TLS boundary, no worker or provider imports."""
import re
CA='smarton-db-ca.pem'
_HOST=re.compile('[A-Za-z0-9.-]{1,253}',re.ASCII)
class StartupBlocked(RuntimeError):pass
def need(q,reason):
    if not q:raise StartupBlocked(reason)
def dsn_name(role):return 'smarton-'+role.replace('_','-')+'-dsn'
def parse_dsn(raw,role,db):
    from psycopg.conninfo import conninfo_to_dict
    try:
        v=conninfo_to_dict(raw.decode('utf-8'))
        allowed={'host','port','dbname','user','password','sslmode','sslrootcert','connect_timeout'}
        need(not set(v)-allowed and v.get('user')==role and v.get('dbname')==db,'dsn_identity')
        need(v.get('sslmode')=='verify-full' and v.get('sslrootcert')=='/run/secrets/'+CA,'dsn_tls')
        need(type(v.get('host')) is str and _HOST.fullmatch(v['host']) and not v['host'].startswith('.') and '..' not in v['host'],'dsn_host')
        need(type(v.get('password'))is str and 32<=len(v['password'])<=1024,'dsn_password')
        need(v.get('connect_timeout','3') in ('2','3','4','5'),'dsn_timeout')
        need(v.get('port','5432').isdigit() and 1<=int(v.get('port','5432'))<=65535,'dsn_port')
        return {**v,'connect_timeout':v.get('connect_timeout','3')}
    except StartupBlocked:raise
    except Exception:raise StartupBlocked('invalid_dsn') from None

def verify_connection(db,role,database,strict_roles):
    # Catalog reads only. Explicit timeout, hard identity check, no GUC scope
    # or application table read. Existing canonical role-specific adapters
    # still independently verify body/ACL before every sensitive operation.
    need(db.autocommit is False and db.info.transaction_status.name=='IDLE','dirty_connection')
    with db.transaction():
        db.execute("SET TRANSACTION READ ONLY")
        db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
        db.execute("SET LOCAL statement_timeout='5s'")
        row=db.execute("""SELECT current_database(),current_user,session_user,
          rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
          NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
          pg_my_temp_schema()=0,
          NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY'),
          NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','public') AND has_schema_privilege(current_user,n.oid,'CREATE')),
          coalesce((SELECT s.ssl FROM pg_stat_ssl s WHERE s.pid=pg_backend_pid()),false)
          FROM pg_roles r WHERE rolname=current_user""").fetchone()
        need(row is not None and row[:8]==(database,role,role,True,True,True,True,True),'database_role_boundary')
        need(row[8] is True,'database_tls_required')
        if role in strict_roles:
            spec=strict_roles[role]
            need(spec['tablePrivilegeException'] is False,'unexpected_table_exception')
            functions=db.execute("""SELECT n.nspname||'.'||p.proname||'('||replace(oidvectortypes(p.proargtypes),' ','')||')'
                FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege(current_user,p.oid,'EXECUTE') ORDER BY 1""").fetchall()
            norm=lambda x:x.replace('timestampwithtimezone','timestamptz').replace(' ','')
            need({norm(x[0]) for x in functions}=={norm(x) for x in spec['functions']},'role_function_acl')
            raw=db.execute("""SELECT NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND
                (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""").fetchone()
            need(raw==(True,),'role_raw_table_acl')
            if spec['zeroParameterLogging']:
                need(db.execute("SELECT current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')").fetchone()==('0','0'),'role_parameter_logging')
        elif role=='gm_final_review_writer':
            raise StartupBlocked('051_not_in_pinned_release')
    return True

