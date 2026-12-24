"""Test-only accepted 065 ledger bootstrap; exact independent catalog, no new authority."""
import os,secrets
import w07_service_harness as pg
from role_release_065_fixture_operator import (
    plan_load,fixture_transition,verify_fixture_transition,VERSION,MANIFEST_SHA,
)
EXPECTED={
    'catalogSHA256':'757db2c561e874f602bbdd42a4a1ad18d34ac9d67557760681922ccd7f134f38',
    'effectiveACLSHA256':'f5bb942bf0bfcf56c16174e5f4e75c619f71a5b11fa6d0397c3be6e4c9575390',
    'roleCount':46,'existingRoles':3,
}
def _guard():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,
        os.getenv('SMARTON_065_FULL_CHAIN_DISPOSABLE_ONLY'),os.getenv('SMARTON_065_DISPOSABLE_LEDGER_ONLY'),
        os.getenv('PGSSLMODE'),os.getenv('FULL_CHAIN_GM_DISPATCH'))!=(
        '127.0.0.1','55432','smarton_ci','shared_role_union_disposable_test_only','yes','yes','verify-full','1'):
        raise AssertionError('065 exact isolated fixture only')

def install_exact_fixture_065(admin,expect):
    _guard()
    plan,pins,prefix,prefixpins=plan_load(pg.ROOT)
    passwords={r:'fixture065_'+secrets.token_hex(32) for r in plan.document['roles']}
    with admin() as c:
        expect('065_actual_host_verified_tls',c.execute("SELECT current_setting('server_version_num')::int/10000,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone(),(16,True))
    # This exact 065 catalog already passed independent prior rollback/restore;
    # no observed current value is used as approval or candidate pin here.
    with admin() as c:
        run=fixture_transition(c,plan,pins,prefix,prefixpins,passwords,database=pg.DB,admin=pg.ADMIN_USER,rollback_only=True,expected=EXPECTED)
        expect('065_exact_accepted_catalog_and_acl',run['evidence'],EXPECTED)
        expect('065_exact_accepted_rehearsal_rollback',run['rolledBack'],True)
    with admin() as c:
        run=fixture_transition(c,plan,pins,prefix,prefixpins,passwords,database=pg.DB,admin=pg.ADMIN_USER,rollback_only=False,expected=EXPECTED)
        expect('065_exact_accepted_fixture_ledger',run['applied'],[VERSION])
    pg.ROLES.update(passwords)
    with admin() as c:
        ledger=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
    check_exact_fixture_065(admin,expect,ledger,'before_predecessors')
    return ledger

def check_exact_fixture_065(admin,expect,ledger,label):
    _guard()
    plan,pins,_,_=plan_load(pg.ROOT)
    with admin() as c:
        result=verify_fixture_transition(c,plan,pins,database=pg.DB,admin=pg.ADMIN_USER,expected=EXPECTED)
        expect('065_'+label+'_ledger_catalog_acl',result,EXPECTED)
        expect('065_'+label+'_exact_full_ledger',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
