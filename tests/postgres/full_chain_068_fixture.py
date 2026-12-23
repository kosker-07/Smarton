"""Disposable same-db 065 -> 068 schema only; no new ledger row or approval."""
import os,secrets
from psycopg import sql,Rollback
import w07_service_harness as pg
from full_chain_065_ledger import _guard,install_exact_fixture_065,check_exact_fixture_065
from role_release_068_review_harness import load,NEW
from role_release_065_fixture_operator import verify_prosrc
from role_release_058_populated_restore import data
from internal.db.role_release_review import capture_catalog,require_fixture_db
from internal.db.profile_migration import _scram
EXPECTED={'catalogSHA256':'fc37bd69e31fc2ba7698159d2743f78297dc716f025dac805a1b5a97caaeabaf',
'effectiveACLSHA256':'b58e6c969f7d0885966b364555e5e157c44e1ae2d4c45b03cdc041fc5eadaa54','roleCount':48,'existingRoles':3}

def guard():
    _guard()
    if os.getenv('SMARTON_070_SAME_DB_DISPOSABLE_ONLY')!='yes' or os.getenv('SMARTON_068_DISPOSABLE_ONLY')!='yes':raise AssertionError('070 disposable only')

def check_exact_fixture_068(admin,expect,ledger,label):
    guard();_,_,plan,pins=load(pg.ROOT)
    with admin() as c:
        expect('070_'+label+'_observed_068_catalog_acl',capture_catalog(c,plan),EXPECTED)
        verify_prosrc(c,pins)
        expect('070_'+label+'_exact_065_ledger_retained',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)

def install_exact_fixture_068(admin,expect):
    guard()
    ledger=install_exact_fixture_065(admin,expect)
    _,_,plan,pins=load(pg.ROOT)
    passwords={r:'fixture070_'+secrets.token_hex(32) for r in NEW}
    with admin() as c:baseline=data(c)
    def apply(rollback):
        with admin() as c:
            require_fixture_db(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)
            with c.transaction() as tx:
                expect('070_fixture_admin_and_TLS',c.execute("SELECT current_database(),current_user,session_user,rolsuper,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()) FROM pg_roles WHERE rolname=current_user").fetchone(),(pg.DB,pg.ADMIN_USER,pg.ADMIN_USER,True,True))
                expect('070_no_existing_projection_roles',c.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(sorted(NEW),)).fetchone(),(0,))
                for role in sorted(NEW):
                    c.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(_scram(passwords[role]))))
                    c.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
                    if plan.document['roles'][role]['zeroParameterLogging']:
                        for name in ('log_parameter_max_length','log_parameter_max_length_on_error'):
                            c.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(name)))
                c.execute(plan.source_bodies[-1][2],prepare=False);c.execute('RESET ROLE')
                expect('070_expected_068_not_self_derived',capture_catalog(c,plan),EXPECTED)
                verify_prosrc(c,pins)
                expect('070_ledger_not_advanced',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
                if rollback:raise Rollback(tx)
    for i in (1,2):
        apply(True);check_exact_fixture_065(admin,expect,ledger,'070_rollback_'+str(i))
        with admin() as c:
            expect('070_rollback_rows_'+str(i),data(c),baseline)
            expect('070_rollback_roles_'+str(i),c.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(sorted(NEW),)).fetchone(),(0,))
    apply(False);pg.ROLES.update(passwords)
    check_exact_fixture_068(admin,expect,ledger,'before_predecessors')
    return ledger
