"""Explicit secret-file and deployment entrypoints, never print credentials."""
import os
from pathlib import Path
import sys
import stat

from roles import CANONICAL, OWNER, RUNTIME

DB = "smarton"
ADMIN = "smarton_admin"
HOST = "smarton-db"
ORIGINS = {"production": "https://smarton.4you-tech.com", "local": "https://smarton.localhost"}
CA = "/run/secrets/smarton-db-ca.pem"
SECRET_ROOT = Path("/run/role-passwords")


def secret(path):
    raw = path.read_text(encoding="utf-8").removesuffix("\n")
    if not 32 <= len(raw) <= 1024 or not raw.isascii() or any(ord(c) < 33 or ord(c) > 126 for c in raw):
        raise ValueError("invalid secret file")
    return raw


def profile_secret(path,allowed):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode)) not in allowed or not 32<=st.st_size<=1025:
            raise ValueError('profile protected secret')
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(1026)
        if len(raw)!=st.st_size:raise ValueError('profile secret changed')
        value=raw.decode('ascii').removesuffix('\n')
        if not 32<=len(value)<=1024 or any(ord(c)<33 or ord(c)>126 for c in value):raise ValueError('profile secret')
        return value
    finally:os.close(fd)


def conn(role, password):
    return dict(host=HOST, port=5432, dbname=DB, user=role, password=password,
                sslmode="verify-full", sslrootcert=CA, connect_timeout=5)


def role_secrets(roles, root=SECRET_ROOT):
    values = {name: secret(root/name) for name in roles}
    if len(set(values.values())) != len(values):
        raise ValueError("credential reuse")
    return values


def customer(*, local_reader_loader=None):
    from psycopg.conninfo import make_conninfo
    from internal.runtime.launch import load_configuration
    from psycopg.conninfo import conninfo_to_dict
    env = dict(os.environ)
    if any(key.startswith(("PG", "SMARTON_DB_")) for key in env):
        raise ValueError("ambiguous input")
    if env.get("SMARTON_OIDC_ENABLE") not in ("0","1"):
        raise ValueError("explicit identity activation choice required")
    profile=env.get("SMARTON_RUNTIME_PROFILE")
    if profile not in ORIGINS:
        raise ValueError("explicit runtime profile required")
    if profile=="local" and (env.get("SMARTON_PROVIDER_MODE")!="local_chatgpt" or
            env.get("SMARTON_DELIVERY_AUTHORIZED")!="0" or
            any(k.startswith("SMARTON_VAULT") for k in env) or
            any(Path("/run/secrets").glob("smarton-vault-*"))):
        raise ValueError("local mode cannot activate delivery credentials")
    ga4=env.get("SMARTON_GA4_ENABLE","0")
    if ga4 not in ("0","1") or (ga4=="1" and env.get("SMARTON_GA4_READONLY_AUTHORIZED")!="1"):
        raise ValueError("GA4 read-only authorization unavailable")
    if ga4=="1":
        for name in ("smarton-ga4-binding.json","smarton-ga4-observation-dsn","smarton-ga4-service-account.json"):
            fd=os.open(Path("/run/secrets")/name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            try:
                st=os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_gid!=65534 or stat.S_IMODE(st.st_mode)!=0o440 or not 0<st.st_size<=16384:
                    raise ValueError("GA4 private mount unavailable")
            finally:os.close(fd)
    if ga4=="0" and any(p.name!="smarton-ga4-customer-reader-password" for p in Path("/run/secrets").glob("smarton-ga4-*")):
        raise ValueError("unexpected GA4 secret mount")
    env.update(SMARTON_ORIGIN=ORIGINS[profile], SMARTON_DATABASE=DB)
    mode=env.get("SMARTON_PROVIDER_MODE","local_chatgpt")
    authorized=env.get("SMARTON_DELIVERY_AUTHORIZED","0")
    passwords=role_secrets(RUNTIME)
    if mode=="customer_api_key" and profile=="production" and authorized=="1":
        passwords["vault_writer"]=secret(Path("/run/secrets/smarton-vault-writer-password"))
        if len(set(passwords.values()))!=len(passwords):raise ValueError("credential reuse")
    elif mode!="local_chatgpt" or authorized!="0":
        raise ValueError("delivery authorization unavailable")
    if env.get('SMARTON_PROFILE_OPERATOR_ENABLE','0')!='0' or Path('/run/secrets/db-admin-password').exists() or Path('/run/secrets/db-admin-password').is_symlink():
        raise ValueError('unexpected profile operator credential')
    profile_enabled=env.get("SMARTON_PROFILE_ENABLE","0")
    private_profile=Path("/run/secrets/smarton-profile-reader-password")
    if profile_enabled not in ("0","1") or (profile_enabled=="1" and env["SMARTON_OIDC_ENABLE"]!="1"):
        raise ValueError("profile configuration")
    if profile_enabled=="1":
        fd=os.open(private_profile,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_gid!=65534 or stat.S_IMODE(st.st_mode)!=0o440 or not 0<st.st_size<=1025:
                raise ValueError("profile private mount unavailable")
            with os.fdopen(fd,"rb",closefd=False) as handle:
                raw=handle.read(1026)
            if len(raw)!=st.st_size:raise ValueError("profile private mount changed")
            value=raw.decode("ascii").removesuffix("\n")
            if not 32<=len(value)<=1024 or any(ord(c)<33 or ord(c)>126 for c in value):raise ValueError("invalid profile secret")
            passwords["profile_reader"]=value
            if len(set(passwords.values()))!=len(passwords):raise ValueError("credential reuse")
        finally:os.close(fd)
    elif private_profile.exists() or private_profile.is_symlink():
        raise ValueError("unexpected profile secret mount")
    if any(Path("/run/secrets").glob("smarton-profile-writer*")) or any(Path("/run/secrets").glob("smarton-profile-approver*")):
        raise ValueError("unexpected write credential")
    if env.get('SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE','0')!='0':raise ValueError('unexpected GA4 customer operator')
    ga4_customer=env.get('SMARTON_GA4_CUSTOMER_ENABLE','0')
    ga4_customer_secret=Path('/run/secrets/smarton-ga4-customer-reader-password')
    if ga4_customer not in ('0','1') or (ga4_customer=='1' and (env['SMARTON_OIDC_ENABLE']!='1' or profile_enabled!='1' or env.get('SMARTON_GA4_CUSTOMER_READ_AUTHORIZED')!='1')):
        raise ValueError('GA4 customer read not enabled')
    if ga4_customer=='1':
        passwords['ga4_customer_reader']=profile_secret(ga4_customer_secret,{(0,65534,0o440)})
        if len(set(passwords.values()))!=len(passwords):raise ValueError('credential reuse')
    elif env.get('SMARTON_GA4_CUSTOMER_READ_AUTHORIZED','0')!='0' or ga4_customer_secret.exists() or ga4_customer_secret.is_symlink():
        raise ValueError('unexpected GA4 customer reader credential')
    a13_customer=env.get('SMARTON_A13_CUSTOMER_ENABLE','0')
    source=env.get('SMARTON_A13_SOURCE_ENABLE','0')
    if source not in ('0','1') or (source=='1' and a13_customer!='1') or env.get('SMARTON_A13_SOURCE_OPERATOR_ENABLE','0')!='0':
        raise ValueError('A13 source verification flag')
    a13_reader=Path('/run/secrets/smarton-a13-customer-reader-password')
    if (a13_customer not in ('0','1') or env.get('SMARTON_A13_CUSTOMER_READ_AUTHORIZED','0')!=a13_customer
        or env.get('SMARTON_A13_CUSTOMER_OPERATOR_ENABLE','0')!='0'
        or (a13_customer=='1' and ga4_customer!='1')
        or any(x.name!=a13_reader.name for x in Path('/run/secrets').glob('smarton-a13-*'))):
        raise ValueError('unexpected A13 customer authority')
    if a13_customer=='1':
        passwords['a13_customer_reader']=profile_secret(a13_reader,{(0,65534,0o440)})
        if len(set(passwords.values()))!=len(passwords):raise ValueError('credential reuse')
    elif a13_reader.exists() or a13_reader.is_symlink():raise ValueError('unexpected A13 reader credential')
    if local_reader_loader is not None:
        passwords.update(local_reader_loader(env, profile=profile, database=DB, host=HOST,
            admin=ADMIN, existing_passwords=passwords, root=Path('/run/secrets'), load_secret=profile_secret))
    elif env.get('SMARTON_LOCAL_074_ENABLE','0')!='0' or any(Path('/run/secrets').glob('smarton-local-074-*')):
        raise ValueError('unexpected local reader authority')
    for role, password in passwords.items():
        env["SMARTON_DB_" + role.upper()] = make_conninfo(**conn(role, password))
    load_configuration(env, conninfo_to_dict)
    if env["SMARTON_OIDC_ENABLE"]=="1":
        from internal.runtime.public_oidc import load_provider_files
        load_provider_files()  # validate fixed operator files before starting gunicorn
    argv = ["/usr/bin/gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2",
            "--timeout", "30", "--limit-request-line", "2048", "--limit-request-fields", "40",
            "--limit-request-field_size", "4096", "--worker-tmp-dir", "/tmp",
            "--forwarded-allow-ips", "172.29.241.2", "internal.runtime.launch:create_application()"]
    os.execve(argv[0], argv, env)


def migrate():
    import psycopg
    from internal.db.migration_authority import migrate as canonical
    from internal.db.profile_migration import verify_profile
    from internal.db.ga4_customer_migration import verify_ga4_customer
    from internal.db.a13_migration import verify_a13
    from internal.db.a13_source_migration import verify_a13_source
    enabled=os.environ.get('SMARTON_PROFILE_ENABLE','0')
    if enabled not in ('0','1') or os.environ.get('SMARTON_PROFILE_OPERATOR_ENABLE','0')!='0':raise ValueError('profile migration verification flag')
    ga4=os.environ.get('SMARTON_GA4_CUSTOMER_ENABLE','0')
    if ga4 not in ('0','1') or os.environ.get('SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE','0')!='0' or (ga4=='1' and (enabled!='1' or os.environ.get('SMARTON_GA4_CUSTOMER_READ_AUTHORIZED')!='1')) or (ga4=='0' and os.environ.get('SMARTON_GA4_CUSTOMER_READ_AUTHORIZED','0')!='0'):raise ValueError('GA4 customer migration verification flag')
    a13=os.environ.get('SMARTON_A13_CUSTOMER_ENABLE','0')
    if a13 not in ('0','1') or os.environ.get('SMARTON_A13_CUSTOMER_READ_AUTHORIZED','0')!=a13 or os.environ.get('SMARTON_A13_CUSTOMER_OPERATOR_ENABLE','0')!='0' or (a13=='1' and ga4!='1'):raise ValueError('A13 migration verification flag')
    source=os.environ.get('SMARTON_A13_SOURCE_ENABLE','0')
    if source not in ('0','1') or (source=='1' and a13!='1') or os.environ.get('SMARTON_A13_SOURCE_OPERATOR_ENABLE','0')!='0':raise ValueError('A13 source verification flag')
    with psycopg.connect(**conn(OWNER,secret(SECRET_ROOT/OWNER)),autocommit=False) as db:
        if a13=='1':
            result=(verify_a13_source if source=='1' else verify_a13)(db,expected_database=DB)
            print('Canonical verified A13 schema ready: '+result['current'])
        elif ga4=='1':
            result=verify_ga4_customer(db,expected_database=DB)
            print('Canonical verified GA4 customer schema ready: '+result['current'])
        elif enabled=='1':
            result=verify_profile(db,expected_database=DB)
            print('Canonical verified profile schema ready: '+result['current'])
        else:
            result=canonical(db,expected_database=DB)
            print('Canonical schema ready: '+result['current'][-1])

def profile_migrate():
    """One-shot isolated admin operator. Never a customer startup path."""
    import psycopg
    from internal.db.profile_migration import migrate_profile
    if os.environ.get('SMARTON_PROFILE_OPERATOR_ENABLE')!='1' or os.environ.get('SMARTON_PROFILE_ENABLE','0')!='0' or any(k.startswith(('PG','SMARTON_DB_')) for k in os.environ):
        raise ValueError('explicit isolated profile operator mode required')
    root=Path('/run/secrets')
    admin=profile_secret(root/'db-admin-password',{(65534,65534,0o400),(0,65534,0o440)})
    passwords={role:profile_secret(root/('smarton-'+role.replace('_','-')+'-password'),{(0,65534,0o440)})
               for role in ('profile_reader','profile_writer','profile_approver')}
    if admin in passwords.values() or len(set(passwords.values()))!=3:raise ValueError('credential reuse')
    with psycopg.connect(**conn(ADMIN,admin),autocommit=False) as db:
        result=migrate_profile(db,expected_database=DB,expected_admin=ADMIN,passwords=passwords)
    print('Profile operator verified schema '+result['current'])


def ga4_customer_migrate():
    """One-shot explicit operator for proposal020; not automatic customer boot."""
    import psycopg
    from internal.db.ga4_customer_migration import migrate_ga4_customer
    if (os.environ.get('SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE')!='1' or os.environ.get('SMARTON_GA4_CUSTOMER_ENABLE','0')!='0' or
        os.environ.get('SMARTON_GA4_CUSTOMER_READ_AUTHORIZED','0')!='0' or os.environ.get('SMARTON_PROFILE_OPERATOR_ENABLE','0')!='0' or
        os.environ.get('SMARTON_PROFILE_ENABLE','0')!='0' or any(k.startswith(('PG','SMARTON_DB_')) for k in os.environ)):
        raise ValueError('explicit isolated GA4 customer operator required')
    root=Path('/run/secrets')
    admin=profile_secret(root/'db-admin-password',{(65534,65534,0o400),(0,65534,0o440)})
    password=profile_secret(root/'smarton-ga4-customer-reader-password',{(0,65534,0o440)})
    if password==admin:raise ValueError('credential reuse')
    if {x.name for x in root.iterdir()}!={'db-admin-password','smarton-db-ca.pem','smarton-ga4-customer-reader-password'}:
        raise ValueError('unexpected operator credential inventory')
    with psycopg.connect(**conn(ADMIN,admin),autocommit=False) as db:
        result=migrate_ga4_customer(db,expected_database=DB,expected_admin=ADMIN,password=password)
    # An idempotent migration cannot silently accept the wrong mounted reader secret.
    with psycopg.connect(**conn('ga4_customer_reader',password),autocommit=False) as reader:
        probe=reader.execute("SELECT current_database(),current_user,session_user,has_function_privilege(current_user,'snapshot_v1.read_customer_ga4(bytea)','EXECUTE')").fetchone()
        if probe!=(DB,'ga4_customer_reader','ga4_customer_reader',True):raise ValueError('GA4 customer role login unverified')
    print('GA4 customer operator verified schema '+result['current'])


def a13_migrate():
    """One-shot isolated admin candidate; no customer, worker or provider code."""
    import psycopg
    from internal.db.a13_migration import migrate_a13,ROLES,SIGS
    flags=('SMARTON_A13_CUSTOMER_ENABLE','SMARTON_A13_CUSTOMER_READ_AUTHORIZED',
       'SMARTON_PROFILE_ENABLE','SMARTON_PROFILE_OPERATOR_ENABLE','SMARTON_GA4_CUSTOMER_ENABLE',
       'SMARTON_GA4_CUSTOMER_READ_AUTHORIZED','SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE','SMARTON_A13_SOURCE_ENABLE','SMARTON_A13_SOURCE_OPERATOR_ENABLE')
    if (os.environ.get('SMARTON_A13_CUSTOMER_OPERATOR_ENABLE')!='1' or
        any(os.environ.get(k,'0')!='0' for k in flags) or
        any(k.startswith(('PG','SMARTON_DB_')) for k in os.environ)):
        raise ValueError('explicit isolated A13 operator required')
    root=Path('/run/secrets')
    names={role:'smarton-'+role.replace('_','-')+'-password' for role in ROLES}
    if {x.name for x in root.iterdir()}!={'db-admin-password','smarton-db-ca.pem',*names.values()}:
        raise ValueError('unexpected A13 operator credential inventory')
    admin=profile_secret(root/'db-admin-password',{(65534,65534,0o400),(0,65534,0o440)})
    passwords={r:profile_secret(root/n,{(0,65534,0o440)}) for r,n in names.items()}
    if admin in passwords.values() or len(set(passwords.values()))!=len(ROLES):raise ValueError('credential reuse')
    with psycopg.connect(**conn(ADMIN,admin),autocommit=False) as db:
        result=migrate_a13(db,expected_database=DB,expected_admin=ADMIN,passwords=passwords)
    # On first or repeated operator runs, prove every exact mounted role
    # credential actually authenticates over TLS, never a default role.
    for role,pw in passwords.items():
        with psycopg.connect(**conn(role,pw),autocommit=False) as restricted:
            if restricted.execute('SELECT current_database(),current_user,session_user').fetchone()!=(DB,role,role):raise ValueError('A13 role login unverified')
            for sig in SIGS[role]:
                if restricted.execute("SELECT has_function_privilege(current_user,%s,'EXECUTE')",(sig,)).fetchone()!=(True,):raise ValueError('A13 role ACL unverified')
            if role=='a13_projection_writer' and restricted.execute("SELECT current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')").fetchone()!=('0','0'):
                raise ValueError('A13 writer logging unverified')
    print('A13 operator verified schema '+result['current'])


def a13_source_migrate():
    """Isolated explicit 024 operator; only the exact admin/CA inventory."""
    import psycopg
    from internal.db.a13_source_migration import migrate_a13_source
    flags=('SMARTON_A13_CUSTOMER_ENABLE','SMARTON_A13_CUSTOMER_READ_AUTHORIZED','SMARTON_A13_CUSTOMER_OPERATOR_ENABLE',
           'SMARTON_A13_SOURCE_ENABLE','SMARTON_PROFILE_ENABLE','SMARTON_PROFILE_OPERATOR_ENABLE',
           'SMARTON_GA4_CUSTOMER_ENABLE','SMARTON_GA4_CUSTOMER_READ_AUTHORIZED','SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE')
    if (os.environ.get('SMARTON_A13_SOURCE_OPERATOR_ENABLE')!='1' or
        any(os.environ.get(k,'0')!='0' for k in flags) or
        any(k.startswith(('PG','SMARTON_DB_')) for k in os.environ)):
        raise ValueError('explicit isolated A13 source operator required')
    root=Path('/run/secrets')
    if {x.name for x in root.iterdir()}!={'db-admin-password','smarton-db-ca.pem'}:
        raise ValueError('unexpected A13 source operator credential inventory')
    admin=profile_secret(root/'db-admin-password',{(65534,65534,0o400),(0,65534,0o440)})
    with psycopg.connect(**conn(ADMIN,admin),autocommit=False) as db:
        result=migrate_a13_source(db,expected_database=DB,expected_admin=ADMIN)
    print('A13 source operator verified schema '+result['current'])


def bootstrap():
    """One-time fresh isolated cluster provisioning; no adopting existing roles."""
    import psycopg
    from psycopg import sql
    passwords = role_secrets((OWNER, *CANONICAL))
    admin = secret(Path("/run/secrets/db-admin-password"))
    if admin in passwords.values():
        raise ValueError("credential reuse")
    with psycopg.connect(**conn(ADMIN, admin), autocommit=False) as db:
        if db.execute("SELECT current_database(), current_user, session_user").fetchone() != (DB, ADMIN, ADMIN):
            raise ValueError("wrong database")
        names = list(passwords)
        if db.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)", (names,)).fetchone() != (0,):
            raise ValueError("existing roles; bootstrap cancelled")
        for name, pw in passwords.items():
            db.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                               "NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}")
                       .format(sql.Identifier(name), sql.Literal(pw)))
        db.execute(sql.SQL("REVOKE CONNECT, CREATE, TEMPORARY ON DATABASE {} FROM PUBLIC").format(sql.Identifier(DB)))
        db.execute(sql.SQL("GRANT CREATE ON DATABASE {} TO {}").format(sql.Identifier(DB), sql.Identifier(OWNER)))
        for name in names:
            db.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(sql.Identifier(DB), sql.Identifier(name)))
    print("Dedicated roles provisioned; no customer or grant seeded")


if __name__ == "__main__":
    try:
        commands = {"customer": customer, "migrate": migrate, "bootstrap": bootstrap, "profile_migrate": profile_migrate, "ga4_customer_migrate": ga4_customer_migrate, "a13_migrate": a13_migrate, "a13_source_migrate": a13_source_migrate}
        if len(sys.argv) != 2 or sys.argv[1] not in commands:
            raise ValueError("invalid mode")
        commands[sys.argv[1]]()
    except Exception:
        print("SMARTon deployment entry rejected; inspect protected operator diagnostics", file=sys.stderr)
        sys.exit(1)
