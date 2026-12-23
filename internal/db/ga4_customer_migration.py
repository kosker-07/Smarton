"""Explicit candidate 020: no automatic startup migration or role adoption."""
from hashlib import sha256
from pathlib import Path
from internal.db.migration_authority import _PLAN,_LOCK,_runtime_roles,MigrationBlocked
from internal.db.profile_migration import _PIN as PROFILE_PIN,_combined,_roles as profile_roles,_scram

VERSION='020_ga4_customer'
PIN='9b906ebc4153ab9f50edb5b27e3dccae4b647b037ce295eb8c8d5af8d50594e7'
ROLE='ga4_customer_reader'
def require(ok,reason):
    if not ok:raise MigrationBlocked(reason)
def _source():
    raw=(Path(__file__).resolve().parent/'020_ga4_customer_up.sql').read_bytes()
    require(sha256(raw).hexdigest()==PIN,'ga4_customer_pin')
    t=raw.decode('utf-8');require(t.count('\nBEGIN;\n')==1 and t.endswith('COMMIT;\n'),'ga4_customer_wrapper')
    return t.replace('\nBEGIN;\n','\n',1).removesuffix('COMMIT;\n')
def _role(db):
    require(db.execute("""SELECT rolcanlogin,NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) FROM pg_roles r WHERE rolname=%s""",(ROLE,)).fetchone()==(True,True,True),'ga4_customer_role')
def _start(db):
    require(db.autocommit is False and db.info.transaction_status.name=='IDLE','ga4_customer_connection')
def _history(db):
    db.execute('SET LOCAL search_path=pg_catalog,snapshot_v1')
    db.execute("SET LOCAL lock_timeout='5s'");db.execute("SET LOCAL statement_timeout='30s'")
    db.execute('SELECT pg_advisory_xact_lock(%s)',(_LOCK,))
    _runtime_roles(db,_PLAN[-1][0]);profile_roles(db)
    require(_PLAN[-1][0]=='018_tenant_onboarding','ga4_customer_parent')
    rows=db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
    expected=[(v,h) for v,_,h in _PLAN]+[('019_profile',PROFILE_PIN)]
    require([(v,h) for v,h,_ in rows[:len(expected)]]==expected,'ga4_customer_history')
    return rows,len(expected)
def migrate_ga4_customer(db,*,expected_database,expected_admin,password=None):
    from psycopg import sql
    try:
        text=_source();_start(db)
        with db.transaction():
            row=db.execute('SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,rolsuper FROM pg_roles WHERE rolname=current_user').fetchone()
            require(row==(expected_database,expected_admin,expected_admin,True,True) and expected_admin!=ROLE,'ga4_customer_admin')
            rows,n=_history(db)
            if len(rows)==n+1:
                _role(db);require(rows[-1]==(VERSION,PIN,_combined(db)),'ga4_customer_catalog')
                return {'current':VERSION,'applied':[]}
            require(len(rows)==n and rows[-1][2]==_combined(db),'ga4_customer_parent_catalog')
            require(type(password) is str and 32<=len(password)<=1024 and password.isascii() and all(33<=ord(c)<=126 for c in password),'ga4_customer_secret')
            require(db.execute('SELECT count(*) FROM pg_roles WHERE rolname=%s',(ROLE,)).fetchone()==(0,),'ga4_customer_existing_role')
            db.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(ROLE),sql.Literal(_scram(password))))
            db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(expected_database),sql.Identifier(ROLE)))
            db.execute(text,prepare=False);_role(db)
            combined=_combined(db)
            db.execute('SET LOCAL ROLE snapshot_owner')
            db.execute('INSERT INTO snapshot_v1.schema_migrations(version,sha256,catalog_sha256) VALUES (%s,%s,%s)',(VERSION,PIN,combined))
            db.execute('RESET ROLE')
            require(db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()==rows+[(VERSION,PIN,combined)],'ga4_customer_history_changed')
        return {'current':VERSION,'applied':[VERSION]}
    except MigrationBlocked:raise
    except Exception:raise MigrationBlocked('ga4_customer_transaction') from None
def verify_ga4_customer(db,*,expected_database):
    try:
        _source();_start(db)
        with db.transaction():
            r=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
             NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
             NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid)
             FROM pg_roles p WHERE rolname=current_user""").fetchone()
            require(r==(expected_database,'snapshot_owner','snapshot_owner',True,True,True),'ga4_customer_verify_role')
            rows,n=_history(db);_role(db)
            require(len(rows)==n+1 and rows[-1]==(VERSION,PIN,_combined(db)),'ga4_customer_catalog')
        return {'current':VERSION,'applied':[]}
    except MigrationBlocked:raise
    except Exception:raise MigrationBlocked('ga4_customer_verify_transaction') from None
