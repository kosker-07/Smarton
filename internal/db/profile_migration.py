"""Explicit provisional 019 authority; no auto-migrate or provisioning."""
from hashlib import sha256
import base64,hmac,secrets
import json
from pathlib import Path
import re
from internal.db.migration_authority import _PLAN,_LOCK,_catalog_fingerprint,_verify_schema,_runtime_roles,MigrationBlocked

_VERSION='019_profile'
_PIN='d899e6012b4ab5ac977144b87c8ebdcf14ae80eb721aebe6c3fcae0d90badf27'
_ROLES=('profile_owner','profile_reader','profile_writer','profile_approver')

def _require(condition,reason):
    if not condition:raise MigrationBlocked(reason)

def _roles(db):
    rows=db.execute("""SELECT rolname,rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolinherit,rolreplication,
      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
      FROM pg_roles r WHERE rolname=ANY(%s) ORDER BY rolname""",(list(_ROLES),)).fetchall()
    _require(rows==[(r,r!='profile_owner',False,False,False,False,False,False,True) for r in sorted(_ROLES)],'profile_roles')

def _valid_passwords(passwords):
    names=('profile_reader','profile_writer','profile_approver')
    return (type(passwords) is dict and set(passwords)==set(names) and
            all(type(v) is str and 32<=len(v)<=1024 and v.isascii() and all(33<=ord(c)<=126 for c in v) for v in passwords.values()) and len(set(passwords.values()))==3)

def _scram(password):
    from hashlib import pbkdf2_hmac
    salt=secrets.token_bytes(16)
    salted=pbkdf2_hmac('sha256',password.encode('ascii'),salt,4096)
    client=hmac.digest(salted,b'Client Key','sha256')
    stored=sha256(client).digest();server=hmac.digest(salted,b'Server Key','sha256')
    b64=lambda b:base64.b64encode(b).decode('ascii')
    return 'SCRAM-SHA-256$4096:'+b64(salt)+'$'+b64(stored)+':'+b64(server)

def _provision_profile_roles(db,expected_database,passwords):
    from psycopg import sql
    _require(_valid_passwords(passwords),'profile_provision_secrets')
    _require(db.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(list(_ROLES),)).fetchone()==(0,),'profile_existing_roles')
    db.execute('CREATE ROLE profile_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS')
    for name in ('profile_reader','profile_writer','profile_approver'):
        db.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(name),sql.Literal(_scram(passwords[name]))))
        db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(expected_database),sql.Identifier(name)))
    _roles(db)

def _profile_catalog(db):
    queries=("SELECT nspname,pg_get_userbyid(nspowner),nspacl::text FROM pg_namespace WHERE nspname='profile_v1'",
      """SELECT c.relname,c.relkind,pg_get_userbyid(c.relowner),c.relrowsecurity,c.relforcerowsecurity,c.relacl::text
       FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='profile_v1' AND c.relkind IN ('r','p','v','m','S','f') ORDER BY c.relname""",
      """SELECT c.relname,a.attnum,a.attname,format_type(a.atttypid,a.atttypmod),a.attnotnull,a.attidentity,a.attgenerated,a.attacl::text,pg_get_expr(d.adbin,d.adrelid)
       FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
       WHERE n.nspname='profile_v1' AND c.relkind IN ('r','p','v','m','f') AND a.attnum>0 AND NOT a.attisdropped ORDER BY c.relname,a.attnum""",
      """SELECT co.conname,co.contype,co.convalidated,pg_get_constraintdef(co.oid,true) FROM pg_constraint co JOIN pg_namespace n ON n.oid=co.connamespace
       WHERE n.nspname='profile_v1' ORDER BY co.conname,pg_get_constraintdef(co.oid,true)""",
      """SELECT c.relname,i.indisunique,i.indisvalid,pg_get_indexdef(i.indexrelid) FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname='profile_v1' ORDER BY c.relname,pg_get_indexdef(i.indexrelid)""",
      """SELECT c.relname,t.tgname,t.tgenabled,pg_get_triggerdef(t.oid,true) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
       WHERE n.nspname='profile_v1' AND NOT t.tgisinternal ORDER BY c.relname,t.tgname""",
      "SELECT tablename,policyname,permissive,roles::text,cmd,qual,with_check FROM pg_policies WHERE schemaname='profile_v1' ORDER BY tablename,policyname",
      """SELECT p.proname,pg_get_function_identity_arguments(p.oid),pg_get_userbyid(p.proowner),p.prosecdef,p.provolatile,p.proconfig::text,p.proacl::text,pg_get_functiondef(p.oid)
       FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='profile_v1' ORDER BY p.proname,pg_get_function_identity_arguments(p.oid)""")
    data=[db.execute(q).fetchall() for q in queries]
    _require(data[0] and data[0][0][1]=='profile_owner','profile_schema')
    _require({(r[0],r[2],r[3],r[4]) for r in data[1]}=={(t,'profile_owner',True,True) for t in ('profile','approval','approval_use','revocation')},'profile_tables')
    return sha256(json.dumps(data,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def _combined(db):
    db.execute('SET LOCAL search_path=pg_catalog,snapshot_v1')
    return sha256((_catalog_fingerprint(db,_VERSION)+':'+_profile_catalog(db)).encode('ascii')).hexdigest()

def migrate_profile(db,*,expected_database,expected_admin,passwords=None):
    """Caller supplies dedicated approved migration admin connection, never customer secret."""
    try:
        raw=(Path(__file__).resolve().parent/'019_profile_up.sql').read_bytes()
        _require(sha256(raw).hexdigest()==_PIN,'profile_pin')
        text=raw.decode('utf-8')
        _require(len(re.findall(r'^BEGIN;\s*$',text,re.M))==1 and len(re.findall(r'^COMMIT;\s*$',text,re.M))==1,'profile_wrapper')
        text=re.sub(r'^BEGIN;[^\S\n]*\n','',text,count=1,flags=re.M)
        text=re.sub(r'^COMMIT;[^\S\n]*\n?\Z','',text,count=1,flags=re.M)
        _require(db.autocommit is False and db.info.transaction_status.name=='IDLE','profile_not_idle')
        with db.transaction():
            row=db.execute("SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,rolsuper FROM pg_roles WHERE rolname=current_user").fetchone()
            _require(row==(expected_database,expected_admin,expected_admin,True,True) and expected_admin not in _ROLES and expected_admin!='snapshot_owner','profile_admin')
            db.execute('SET LOCAL search_path=pg_catalog,snapshot_v1')
            db.execute("SET LOCAL lock_timeout='5s'")
            db.execute("SET LOCAL statement_timeout='30s'")
            db.execute('SELECT pg_advisory_xact_lock(%s)',(_LOCK,))
            _runtime_roles(db,_PLAN[-1][0])
            _require(_PLAN[-1][0]=='018_tenant_onboarding','profile_parent')
            prior=db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
            expected=[(v,h) for v,_,h in _PLAN]
            _require([(v,h) for v,h,_ in prior[:len(expected)]]==expected,'profile_history')
            if len(prior)==len(expected)+1:
                _roles(db)
                _require(prior[-1]==(_VERSION,_PIN,_combined(db)),'profile_catalog_drift')
                return {'current':_VERSION,'applied':[]}
            _require(len(prior)==len(expected) and prior[-1][2]==_catalog_fingerprint(db,_PLAN[-1][0]),'profile_parent_catalog')
            _verify_schema(db,_PLAN[-1][0])
            _require(db.execute("SELECT to_regnamespace('profile_v1') IS NULL").fetchone()==(True,),'profile_untracked_schema')
            _provision_profile_roles(db,expected_database,passwords)
            db.execute(text,prepare=False)
            _roles(db)
            combined=_combined(db)
            db.execute('SET LOCAL ROLE snapshot_owner')
            db.execute('INSERT INTO snapshot_v1.schema_migrations(version,sha256,catalog_sha256) VALUES (%s,%s,%s)',(_VERSION,_PIN,combined))
            db.execute('RESET ROLE')
            _require(db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()==prior+[(_VERSION,_PIN,combined)],'profile_history_changed')
        return {'current':_VERSION,'applied':[_VERSION]}
    except MigrationBlocked:raise
    except Exception:raise MigrationBlocked('profile_migration_transaction') from None

def verify_profile(db,*,expected_database):
    try:
        _require(sha256((Path(__file__).resolve().parent/'019_profile_up.sql').read_bytes()).hexdigest()==_PIN,'profile_pin')
        _require(db.autocommit is False and db.info.transaction_status.name=='IDLE','profile_not_idle')
        with db.transaction():
            row=db.execute("""SELECT current_database(),current_user,session_user,r.rolsuper,r.rolbypassrls,r.rolcreaterole,r.rolcreatedb,r.rolinherit,r.rolreplication,
                NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid),pg_my_temp_schema()=0 FROM pg_roles r WHERE r.rolname=current_user""").fetchone()
            _require(row==(expected_database,'snapshot_owner','snapshot_owner',False,False,False,False,False,False,True,True),'profile_verify_role')
            db.execute('SET LOCAL search_path=pg_catalog,snapshot_v1')
            db.execute("SET LOCAL lock_timeout='5s'")
            db.execute("SET LOCAL statement_timeout='30s'")
            db.execute('SELECT pg_advisory_xact_lock(%s)',(_LOCK,))
            _runtime_roles(db,_PLAN[-1][0])
            _require(_PLAN[-1][0]=='018_tenant_onboarding','profile_parent')
            prior=db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
            _require([(v,h) for v,h,_ in prior]==[(v,h) for v,_,h in _PLAN]+[(_VERSION,_PIN)],'profile_verify_history')
            _roles(db)
            _require(prior[-1][2]==_combined(db),'profile_catalog_drift')
        return {'current':_VERSION,'applied':[]}
    except MigrationBlocked:raise
    except Exception:raise MigrationBlocked('profile_verify_transaction') from None
