"""Isolated one-shot Railway operator, reuses canonical bootstrap/migrate.
No migration or admin credentials in app. Only explicit fresh target mode.
"""
import base64
import os
from pathlib import Path
import re
import sys
import ssl
import hmac
from hashlib import sha256
from railway_private_network import validate_host
from roles import CANONICAL, OWNER

ROLE_ROOT=Path('/run/role-passwords')
SECRET_ROOT=Path('/run/secrets')
PW=re.compile(r'[A-Za-z0-9]{32,128}',re.ASCII)


def validate(env, mode):
    if mode not in ('bootstrap','migrate','owner-password-migrate'):raise ValueError('operator mode')
    roles=(OWNER,*CANONICAL) if mode=='bootstrap' else (OWNER,)
    keys={r:'SMARTON_RAILWAY_ROLE_'+r.upper() for r in roles}
    allowed={'SMARTON_RAILWAY_OPERATOR_MODE','SMARTON_RAILWAY_DB_HOST','SMARTON_RAILWAY_DB_CA_B64','SMARTON_RAILWAY_DB_CLIENT_CERT_B64','SMARTON_RAILWAY_DB_CLIENT_KEY_B64',*keys.values()}
    if mode=='bootstrap':allowed.add('SMARTON_RAILWAY_DB_ADMIN_PASSWORD')
    if (env.get('SMARTON_RAILWAY_OPERATOR_MODE')!=mode or set(k for k in env if k.startswith('SMARTON_'))!=allowed or
            any(k.startswith(('PG','POSTGRES_','DATABASE_','OPENAI_','HIGGSFIELD_')) for k in env)):
        raise ValueError('operator configuration')
    host=validate_host(env['SMARTON_RAILWAY_DB_HOST'])
    if host != 'smarton-db.railway.internal':raise ValueError('fixed DB identity')
    values={r:env[k] for r,k in keys.items()}
    admin=env.get('SMARTON_RAILWAY_DB_ADMIN_PASSWORD')
    passwords=[*values.values()]+([admin] if mode=='bootstrap' else [])
    if any(type(x) is not str or not PW.fullmatch(x) for x in passwords) or len(set(passwords))!=len(passwords):raise ValueError('credential inventory')
    encoded=env['SMARTON_RAILWAY_DB_CA_B64']
    if not 1<=len(encoded)<=32768:raise ValueError('CA bounds')
    ca=base64.b64decode(encoded,validate=True)
    if not ca.startswith(b'-----BEGIN CERTIFICATE-----\n') or not ca.rstrip().endswith(b'-----END CERTIFICATE-----') or b'PRIVATE KEY' in ca:
        raise ValueError('CA format')
    cert=decode_pem(env['SMARTON_RAILWAY_DB_CLIENT_CERT_B64'],b'CERTIFICATE')
    key=decode_pem(env['SMARTON_RAILWAY_DB_CLIENT_KEY_B64'],b'PRIVATE KEY')
    return host,values,admin,ca,cert,key


def decode_pem(value,kind):
    if not 1<=len(value)<=32768:raise ValueError("certificate bounds")
    material=base64.b64decode(value,validate=True)
    begin=b"-----BEGIN "+kind+b"-----"
    end=b"-----END "+kind+b"-----"
    if not material.startswith(begin+b"\n") or not material.rstrip().endswith(end) or material.count(begin)!=1:raise ValueError("certificate format")
    return material


def write(path, data):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o400)
    try:
        with os.fdopen(fd,'wb',closefd=False) as f:f.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    finally:os.close(fd)


def owner_password_migrate(entry, password):
    """Explicit one-shot, separate schema. Never enroll an owner credential."""
    import psycopg
    from internal.db.migration_authority import migrate as canonical,_PLAN
    raw=Path('/app/internal/db/owner_password_v1.sql').read_bytes()
    if sha256(raw).hexdigest()!='a2d15f88d3cff99eea8f2f099e4e2980f8f24cc9da9cf900926be38e62ef7cbf':raise ValueError('owner migration source mismatch')
    sql=raw.decode('utf8'); start=sql.index('BEGIN;')+len('BEGIN;'); end=sql.rindex('COMMIT;')
    with psycopg.connect(**entry.conn(OWNER,password),autocommit=False) as db:
        with db.transaction():
            if db.execute("SELECT current_database(),current_user,session_user,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),to_regclass('snapshot_v1.schema_migrations') IS NOT NULL").fetchone()!=(entry.DB,OWNER,OWNER,True,True):raise ValueError('owner migration prerequisite identity')
            if db.execute("SELECT version,sha256 FROM snapshot_v1.schema_migrations ORDER BY version").fetchall()!=[(v,h) for v,_,h in _PLAN]:raise ValueError('owner migration requires exact canonical ledger')
        result=canonical(db,expected_database=entry.DB)
        if result['current'][-1]!='018_tenant_onboarding' or result['applied']:raise ValueError('owner migration requires prior canonical 018')
        with db.transaction():
            db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
            db.execute("SET LOCAL lock_timeout='5s'")
            db.execute("SET LOCAL statement_timeout='30s'")
            db.execute("SELECT pg_advisory_xact_lock(851184079)")
            if db.execute("SELECT current_database(),current_user,session_user,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),to_regnamespace('owner_password_v1') IS NULL").fetchone()!=(entry.DB,OWNER,OWNER,True,True):raise ValueError('owner migration identity or already present')
            role='owner_password_runtime'
            if db.execute("SELECT rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication),NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid) FROM pg_roles r WHERE rolname=%s",(role,)).fetchone()!=(True,True):raise ValueError('owner runtime privilege')
            db.execute(sql[start:end],prepare=False)
            tables=db.execute("SELECT relname,relrowsecurity,relforcerowsecurity,pg_get_userbyid(relowner),has_table_privilege(%s,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='owner_password_v1' AND c.relkind='r' ORDER BY relname",(role,)).fetchall()
            if tables!=[(name,True,True,OWNER,False) for name in ('active_session','attempt_gate','credential')]:raise ValueError('owner table authority')
            functions=db.execute("SELECT proname,prosecdef,pg_get_userbyid(proowner),has_function_privilege(%s,p.oid,'EXECUTE'),proconfig FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='owner_password_v1' ORDER BY proname",(role,)).fetchall()
            if functions!=[(name,True,OWNER,True,['search_path=pg_catalog, pg_temp']) for name in ('enroll','issue_session','read_verifier','reserve_attempt','resolve_session','revoke_session')]:raise ValueError('owner function authority')
            if db.execute("SELECT has_schema_privilege(%s,'owner_password_v1','USAGE'),has_schema_privilege(%s,'owner_password_v1','CREATE'),(SELECT count(*) FROM owner_password_v1.credential)",(role,role)).fetchone()!=(True,False,0):raise ValueError('owner role authority')
            for other in CANONICAL:
                if other!=role and db.execute("SELECT has_schema_privilege(%s,'owner_password_v1','USAGE'),EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='owner_password_v1' AND has_function_privilege(%s,p.oid,'EXECUTE'))",(other,other)).fetchone()!=(False,False):raise ValueError('owner schema unrelated role')
        # A separate canonical verify sees no changes in snapshot_v1.
        verified=canonical(db,expected_database=entry.DB)
        if verified['current']!=result['current'] or verified['applied']:raise ValueError('owner migration canonical drift')
    print('Owner password schema installed: owner_password_v1; no owner enrolled')


def run(mode):
    import entry
    raw=Path("/proc/self/environ").read_bytes()
    if not raw.endswith(b"\0"):raise ValueError("unterminated environment")
    items=raw[:-1].split(b"\0")
    if any(not x or b"=" not in x for x in items):raise ValueError("malformed environment")
    names=[x.split(b"=",1)[0] for x in items]
    if len(set(names))!=len(names) or any(not re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*",n) for n in names):raise ValueError("ambiguous initial environment")
    host,values,admin,ca,cert,key=validate(os.environ,mode)
    for k in list(os.environ):
        if k.startswith('SMARTON_'):os.environ.pop(k,None)
    for root in (ROLE_ROOT,SECRET_ROOT):
        if root.is_symlink() or not root.is_dir() or any(root.iterdir()):raise ValueError('operator private root must be fresh')
        st=root.stat()
        if st.st_uid!=os.geteuid() or st.st_mode & 0o077:raise ValueError('operator private root permissions')
    created=[]
    try:
        for role,pw in values.items():
            path=ROLE_ROOT/role;write(path,pw.encode('ascii'));created.append(path)
        path=SECRET_ROOT/'smarton-db-ca.pem';write(path,ca);created.append(path)
        if admin is not None:
            path=SECRET_ROOT/'db-admin-password';write(path,admin.encode('ascii'));created.append(path)
        certpath=SECRET_ROOT/'smarton-db-client.crt';write(certpath,cert);created.append(certpath)
        keypath=SECRET_ROOT/'smarton-db-client.key';write(keypath,key);created.append(keypath)
        ctx=ssl.create_default_context(cafile=str(SECRET_ROOT/'smarton-db-ca.pem'));ctx.load_cert_chain(str(certpath),str(keypath))
        # Same canonical authorization/migration code, only verified private
        # Railway hostname replaces the Compose-only literal. TLS, role,
        # database and canonical migration checks remain intact.
        entry.HOST=host
        canonical_conn=entry.conn
        allowed_role=entry.ADMIN if mode=='bootstrap' else OWNER
        expected_password=admin if mode=='bootstrap' else values[OWNER]
        def restricted_conn(role,password):
            if role!=allowed_role or not hmac.compare_digest(password,expected_password):raise ValueError('operator role boundary')
            result=canonical_conn(role,password)
            if result['host']!=host or result['dbname']!=entry.DB or result['sslmode']!='verify-full':raise ValueError('canonical endpoint boundary')
            result.update(sslcert=str(certpath),sslkey=str(keypath))
            return result
        entry.conn=restricted_conn
        if mode=='bootstrap':entry.bootstrap()
        elif mode=='migrate':entry.migrate()
        else:owner_password_migrate(entry,expected_password)
    finally:
        if "canonical_conn" in locals(): entry.conn=canonical_conn
        for path in reversed(created):path.unlink(missing_ok=True)

if __name__=='__main__':
    try:
        if len(sys.argv)!=2:raise ValueError('operator mode')
        run(sys.argv[1])
    except Exception:
        print('SMARTon Railway operator rejected; inspect protected operator diagnostics',file=sys.stderr)
        sys.exit(1)
