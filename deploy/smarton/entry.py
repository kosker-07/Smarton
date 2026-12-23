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


def conn(role, password):
    return dict(host=HOST, port=5432, dbname=DB, user=role, password=password,
                sslmode="verify-full", sslrootcert=CA, connect_timeout=5)


def role_secrets(roles, root=SECRET_ROOT):
    values = {name: secret(root/name) for name in roles}
    if len(set(values.values())) != len(values):
        raise ValueError("credential reuse")
    return values


def customer():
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
    if ga4=="0" and any(Path("/run/secrets").glob("smarton-ga4-*")):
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
    with psycopg.connect(**conn(OWNER, secret(SECRET_ROOT/OWNER)), autocommit=False) as db:
        result = canonical(db, expected_database=DB)
        print("Canonical schema ready: " + result["current"][-1])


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
        commands = {"customer": customer, "migrate": migrate, "bootstrap": bootstrap}
        if len(sys.argv) != 2 or sys.argv[1] not in commands:
            raise ValueError("invalid mode")
        commands[sys.argv[1]]()
    except Exception:
        print("SMARTon deployment entry rejected; inspect protected operator diagnostics", file=sys.stderr)
        sys.exit(1)
