"""Explicit canonical 024 bootstrap of independently pinned empty private DB."""
import importlib.util, os, sys
from pathlib import Path
import psycopg
from psycopg import sql
from entry import profile_secret
from roles import CANONICAL,OWNER
from internal.db import owner_local_074 as local
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile,_scram
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13,ROLES as A13_ROLES
from internal.db.a13_source_migration import migrate_a13_source,verify_a13_source
spec=importlib.util.spec_from_file_location("local_operator",Path(__file__).with_name("local-operator-074.py"))
lib=importlib.util.module_from_spec(spec);spec.loader.exec_module(lib)

def main():
    e=os.environ
    if ((e.get('SMARTON_LOCAL_074_ENABLE'),e.get('SMARTON_RUNTIME_PROFILE'),e.get('SMARTON_PROVIDER_MODE'),e.get('SMARTON_DELIVERY_AUTHORIZED'),e.get('SMARTON_GA4_ENABLE'))!=('1','local','local_chatgpt','0','0') or any(k.startswith(('PG','SMARTON_DB_','SMARTON_VAULT')) for k in e)):
        raise ValueError("private local-only operator")
    base=Path('/run/local-074-operator'); marker=lib.protected_json(base/'cluster.json')
    if type(marker)is not dict or set(marker)!= {'scope','database','host','admin','clusterId','manifest'} or (marker.get('scope'),marker.get('database'),marker.get('host'),marker.get('admin'),marker.get('manifest'))!=('owner-local-disposable',local.DB,local.HOST,local.ADMIN,local.MANIFEST):
        raise ValueError("exact private marker")
    admin=profile_secret(base/'admin-password',{(0,0,0o400)})
    ca=Path('/run/secrets/smarton-db-ca.pem')
    if not ca.is_file() or ca.is_symlink():raise ValueError("private CA")
    def connection(role,pw):
        return psycopg.connect(host=local.HOST,port=5432,dbname=local.DB,user=role,password=pw,sslmode='verify-full',sslrootcert=str(ca),connect_timeout=5)
    def administrator():return connection(local.ADMIN,admin)
    with administrator() as db:
        local.endpoint(db,marker['clusterId'])
        with db.transaction():local.identity(db,marker['clusterId'])
    roles=set(CANONICAL)|{OWNER,'profile_reader','profile_writer','profile_approver','ga4_customer_reader'}|set(A13_ROLES)
    directory=base/'previous-passwords'
    if directory.is_symlink() or not directory.is_dir() or {p.name for p in directory.iterdir()}!=roles:raise ValueError("exact local canonical inventory")
    passwords={r:profile_secret(directory/r,{(0,0,0o400)}) for r in roles}
    if len(set([admin,*passwords.values()]))!=len(roles)+1:raise ValueError("credential reuse")
    with administrator() as db:
        local.endpoint(db,marker['clusterId'])
        with db.transaction():
            local.identity(db,marker['clusterId'])
            if db.execute("SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)",(sorted(roles),)).fetchone()!=(0,):raise ValueError("existing canonical roles")
            if db.execute("SELECT to_regnamespace('snapshot_v1'),to_regnamespace('profile_v1')").fetchone()!=(None,None):raise ValueError("existing canonical schema")
            # Also reject unrelated non-system schemas/tables except initdb's empty public namespace.
            if db.execute("SELECT count(*) FROM pg_namespace WHERE nspname NOT IN ('pg_catalog','information_schema','pg_toast','public') AND nspname NOT LIKE 'pg_temp_%' AND nspname NOT LIKE 'pg_toast_temp_%'").fetchone()!=(0,):raise ValueError("non-empty namespace inventory")
            if db.execute("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").fetchone()!=(0,):raise ValueError("non-empty public")
            for role in sorted(set(CANONICAL)|{OWNER}):
                db.execute(sql.SQL('CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(_scram(passwords[role]))))
            db.execute(sql.SQL('REVOKE CONNECT,CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(local.DB)))
            db.execute(sql.SQL('GRANT CREATE ON DATABASE {} TO {}').format(sql.Identifier(local.DB),sql.Identifier(OWNER)))
            for role in sorted(set(CANONICAL)|{OWNER}):db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(local.DB),sql.Identifier(role)))
    # Each migration reuses exact canonical procedures; partial failure HOLD,
    # no repair, no automatic retry or deletion. Dedicated local DB only.
    with connection(OWNER,passwords[OWNER]) as db:migrate(db,expected_database=local.DB)
    with administrator() as db:migrate_profile(db,expected_database=local.DB,expected_admin=local.ADMIN,passwords={r:passwords[r] for r in ('profile_reader','profile_writer','profile_approver')})
    with administrator() as db:migrate_ga4_customer(db,expected_database=local.DB,expected_admin=local.ADMIN,password=passwords['ga4_customer_reader'])
    with administrator() as db:migrate_a13(db,expected_database=local.DB,expected_admin=local.ADMIN,passwords={r:passwords[r] for r in A13_ROLES})
    with administrator() as db:migrate_a13_source(db,expected_database=local.DB,expected_admin=local.ADMIN)
    with connection(OWNER,passwords[OWNER]) as db:
        if verify_a13_source(db,expected_database=local.DB)['current']!='024_a13_ga4_source_lineage':raise ValueError("canonical verification")
    print('private owner-local canonical 024 verified; no tenant seeded, no external providers')
if __name__=='__main__':
    try:main()
    except Exception:
        print('local 075 canonical bootstrap rejected or incomplete; HOLD',file=sys.stderr);sys.exit(1)
