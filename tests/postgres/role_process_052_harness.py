"""Disposable TLS/PG16 startup acceptance: no provider, no queue/hold mutation."""
import json,os,secrets,sys
from pathlib import Path
from contextlib import closing
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13,ROLES as A13_ROLES
from internal.db.a13_source_migration import migrate_a13_source
from internal.db.role_release_review import load_review_plan,provision_fixture_roles
from internal.runtime.role_process_preflight import *
from psycopg import sql
import psycopg

def main():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.environ.get('SMARTON_045_DISPOSABLE_ONLY'))!=('127.0.0.1','55432','smarton_ci','role052_disposable_test_only','yes'):raise AssertionError('052 fixture only')
    ca=Path(os.environ['ROLE052_TEST_CA']).resolve()
    if not ca.is_file():raise AssertionError('fixture_ca')
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_052_'+secrets.token_hex(24) for r in CANONICAL})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def expect(n,a,b):
        if a!=b:raise AssertionError(n)
        checks.append(n)
    def deny(n,fn,reason):
        try:fn()
        except StartupBlocked as e:expect(n,str(e),reason)
        else:raise AssertionError(n+'_unexpected_success')
    with admin() as c:expect('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    p19={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    with admin() as c:expect('canonical019',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=p19)['current'],'019_profile')
    p20='fixture_'+secrets.token_hex(24)
    with admin() as c:expect('canonical020',migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=p20)['current'],'020_ga4_customer')
    with admin() as c:c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
    p23={r:'fixture_'+secrets.token_hex(24) for r in A13_ROLES}
    with admin() as c:migrate_a13(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=p23)
    with admin() as c:expect('canonical024',migrate_a13_source(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)['current'],'024_a13_ga4_source_lineage')
    file=pg.ROOT/'deploy/smarton/role-release-049.review.json'
    manifest=load_review_plan(file,pg.ROOT/'internal/db',expected_manifest_sha=REVIEW_MANIFEST_SHA)
    strict=manifest_roles(file.read_bytes())
    pw={r:'fixture_'+secrets.token_hex(32) for r in strict}
    with admin() as c:
        ledger=c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        provision_fixture_roles(c,manifest,pw,expected_database=pg.DB)
        for _,_,body in manifest.source_bodies:c.execute(body,prepare=False)
        expect('canonical_ledger_unchanged',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
    pg.ROLES.update(pw)
    def conn(role,tls='verify-full'):
        return psycopg.connect(host='127.0.0.1',port=55432,dbname=pg.DB,user=role,password=pg.ROLES[role],sslmode=tls,sslrootcert=str(ca),connect_timeout=5,autocommit=False)
    def plan(process):
        return read_plan(json.dumps({'process':process,'tenant':'Lale','subject':'fixture-subject','actor':'fixture-actor','database':pg.DB,'job':'fixture-job','generation':1,'scopeGrant':'fixture-scope','scopeGeneration':1,'roleJobSHA256':'1'*64,'sourceManifestSHA256':REVIEW_MANIFEST_SHA}).encode())
    for process in PROCESS_ROLES:
        if process=='GM_INDEPENDENT_REVIEW':continue # 051 not in manifest; explicitly tested denied below.
        expect('actual_tls_pg_roles_'+process,verify_roles(plan(process),conn,strict),True)
    with closing(conn('a01_plan_reader','disable')) as c:
        deny('non_tls_connection_denied',lambda:verify_connection(c,'a01_plan_reader',pg.DB,strict),'database_tls_required')
    with closing(conn('a02_plan_reader')) as c:
        deny('substituted_role_denied',lambda:verify_connection(c,'a01_plan_reader',pg.DB,strict),'database_role_boundary')
    with closing(conn('a01_plan_reader')) as c:
        c.execute('SELECT 1')
        deny('dirty_transaction_denied',lambda:verify_connection(c,'a01_plan_reader',pg.DB,strict),'dirty_connection')
    # Mutations are fixture-only in independent admin tx, reverted after denial.
    with admin() as c:c.execute('GRANT SELECT ON snapshot_v1.queue_job TO a01_plan_reader')
    with closing(conn('a01_plan_reader')) as c:
        deny('raw_read_overgrant_denied',lambda:verify_connection(c,'a01_plan_reader',pg.DB,strict),'role_raw_table_acl')
    with admin() as c:c.execute('REVOKE SELECT ON snapshot_v1.queue_job FROM a01_plan_reader')
    with admin() as c:c.execute('GRANT CREATE ON SCHEMA public TO a01_plan_reader')
    with closing(conn('a01_plan_reader')) as c:
        deny('schema_create_overgrant_denied',lambda:verify_connection(c,'a01_plan_reader',pg.DB,strict),'database_role_boundary')
    with admin() as c:c.execute('REVOKE CREATE ON SCHEMA public FROM a01_plan_reader')
    with admin() as c:c.execute('ALTER ROLE gm_promotion_writer SET log_parameter_max_length=-1')
    with closing(conn('gm_promotion_writer')) as c:
        deny('parameter_log_overgrant_denied',lambda:verify_connection(c,'gm_promotion_writer',pg.DB,strict),'role_parameter_logging')
    with admin() as c:c.execute('ALTER ROLE gm_promotion_writer SET log_parameter_max_length=0')
    with admin() as c:
        expect('051_not_adopted',c.execute("SELECT count(*) FROM pg_roles WHERE rolname='gm_final_review_writer'").fetchone(),(0,))
        expect('no_dispatch',c.execute('SELECT count(*) FROM snapshot_v1.production_dispatch').fetchone(),(0,))
        expect('no_holds',c.execute('SELECT count(*) FROM snapshot_v1.gm_hold_binding').fetchone(),(0,))
        expect('still_024',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
    print(json.dumps({'actualPg16':True,'actualVerifiedTls':True,'checks':checks,'passed':len(checks),'failed':0,'externalProviderCalls':0,'canonicalAdopted':False,'workerClaimed':False,'review051Ready':False}))
if __name__=='__main__':main()
