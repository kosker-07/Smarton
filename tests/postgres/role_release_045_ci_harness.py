"""Actual disposable PostgreSQL16 rollback-only 045 review rehearsal.
No live data, no provider, no canonical ledger adoption.
"""
import json,os,secrets,sys,tempfile,shutil
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from internal.db.migration_authority import migrate
from internal.db.profile_migration import migrate_profile,_combined
from internal.db.ga4_customer_migration import migrate_ga4_customer
from internal.db.a13_migration import migrate_a13,ROLES as A13_ROLES,VERSION
from internal.db.a13_source_migration import migrate_a13_source,verify_a13_source
from internal.db.role_release_review import ReleaseBlocked,load_review_plan,verify_final_catalog,digest
from role_release_045_rehearsal import rehearse_source
from psycopg import sql

PIN='c0690e20091dd2aa15d6a481d690d3e1309423fd68c60de3e1cb03f3a6cf0d1c'
HELPER='8a6e57c0f75d3b0b56769271ba8e330dae8344ea7490ca22efe5e1663bb91531'

def main():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.environ.get('SMARTON_045_DISPOSABLE_ONLY'))!=('127.0.0.1','55432','smarton_ci','review045_disposable_test_only','yes'):
        raise AssertionError('045 fixture only')
    sys.path.insert(0,str(pg.ROOT/'deploy'/'smarton'))
    from roles import CANONICAL
    pg.ROLES.update({r:'fixture_045_'+secrets.token_hex(24) for r in CANONICAL})
    pg.ensure_roles_and_database()
    def db(role):return pg.connect(role,pg.ROLES[role],db=pg.DB)
    def admin():return pg.connect(pg.ADMIN_USER,pg.ADMIN_PASSWORD,db=pg.DB)
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected:raise AssertionError(name)
        checks.append(name)
    with admin() as c:expect('actual_pg16',c.execute("SELECT current_setting('server_version_num')::int/10000").fetchone(),(16,))
    with db('snapshot_owner') as c:expect('canonical018',migrate(c,expected_database=pg.DB)['applied'][-1],'018_tenant_onboarding')
    # No business/customer seed required: catalogue and role proof only.
    passwords019={r:'fixture_'+secrets.token_hex(24) for r in ('profile_reader','profile_writer','profile_approver')}
    with admin() as c:expect('canonical019',migrate_profile(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=passwords019)['current'],'019_profile')
    pg.ROLES.update(passwords019)
    secret020='fixture_'+secrets.token_hex(24)
    with admin() as c:expect('canonical020',migrate_ga4_customer(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,password=secret020)['current'],'020_ga4_customer')
    pg.ROLES['ga4_customer_reader']=secret020
    with admin() as c:
        c.execute(sql.SQL('REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC').format(sql.Identifier(pg.DB)))
    passwords={r:'fixture_'+secrets.token_hex(24) for r in A13_ROLES}
    with admin() as c:expect('canonical023',migrate_a13(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER,passwords=passwords)['current'],VERSION)
    pg.ROLES.update(passwords)
    with admin() as c:expect('canonical024',migrate_a13_source(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)['current'],'024_a13_ga4_source_lineage')
    manifest=pg.ROOT/'deploy/smarton/role-release-045.review.json'
    source_dir=pg.ROOT/'internal/db'
    plan=load_review_plan(manifest,source_dir,expected_manifest_sha=PIN)
    expect('exact_manifest_source_count',len(plan.source_bodies),19)
    expect('exact_manifest_role_count',len(plan.document['roles']),33)
    expect('manifest_sha',plan.manifest_sha,PIN)
    expect('review_pending',plan.document['state'],'REVIEW_ONLY_PENDING_FINAL')
    fixture_passwords={r:'fixture_'+secrets.token_hex(32) for r in plan.document['roles']}
    def state():
        with admin() as c:
            return {
              'ledger':c.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),
              'catalog':_combined(c),
              'helper':c.execute("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.a13_source_lineage_current(text,text,text,text,bigint,text)')").fetchone()[0],
              'newRoles':c.execute('SELECT rolname FROM pg_roles WHERE rolname=ANY(%s) ORDER BY rolname',(list(plan.document['roles']),)).fetchall(),
              'newTable':c.execute("SELECT to_regclass('snapshot_v1.gm_evidence_bundle') IS NULL").fetchone()[0],
            }
    before=state();expect('old_helper_exact',before['helper'],HELPER)
    expect('new_roles_initially_absent',before['newRoles'],[])
    expect('new_table_initially_absent',before['newTable'],True)
    def unchanged(label,expected=before):
        expect(label+'_catalog_ledger_helper_roles',state(),expected)
        with db('snapshot_owner') as c:expect(label+'_old_verifier',verify_a13_source(c,expected_database=pg.DB)['current'],'024_a13_ga4_source_lineage')
    def denied(label,operation,reason):
        try:operation()
        except ReleaseBlocked as exc:expect(label,str(exc),reason)
        else:raise AssertionError(label+'_unexpected_success')
    denied('final_manifest_denied',lambda:load_review_plan(manifest,source_dir,expected_manifest_sha=PIN,require_final=True),'not_final_approved')
    denied('wrong_manifest_pin',lambda:load_review_plan(manifest,source_dir,expected_manifest_sha='0'*64),'manifest_pin')
    with tempfile.TemporaryDirectory(prefix='smarton-045-tamper-') as folder:
        alt=Path(folder)
        tampered=alt/'manifest.json'
        tampered.write_bytes(manifest.read_bytes()+b' ')
        denied('tampered_manifest_denied',lambda:load_review_plan(tampered,source_dir,expected_manifest_sha=PIN),'manifest_pin')
        for n,_,_ in plan.source_bodies:shutil.copyfile(source_dir/n,alt/n)
        first=plan.source_bodies[0][0];(alt/first).write_bytes((alt/first).read_bytes()+b'\n-- tampered\n')
        denied('tampered_sql_denied',lambda:load_review_plan(manifest,alt,expected_manifest_sha=PIN),'source_pin:'+first)
    unchanged('after_tamper')
    # Role collision is real PG metadata, created only in this disposable cluster.
    collision=next(iter(plan.document['roles']))
    with admin() as c:
        c.execute(sql.SQL('CREATE ROLE {} NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS').format(sql.Identifier(collision)))
    try:
        colliding=state()
        expect('exact_collision_only',colliding['newRoles'],[(collision,)])
        with admin() as c:denied('existing_role_collision_denied',lambda:rehearse_source(c,plan,fixture_passwords,database=pg.DB,admin=pg.ADMIN_USER),'existing_role_collision')
        unchanged('after_collision_denial',colliding)
    finally:
        with admin() as c:c.execute(sql.SQL('DROP ROLE {}').format(sql.Identifier(collision)))
    unchanged('after_collision_cleanup')
    # Two exact rollbacks, independently freshly generated credentials, to
    # prove catalogue and effective ACL evidence reproducible across OIDs/salts.
    evidence=[]
    for i in range(2):
        trial={r:'fixture_'+secrets.token_hex(32) for r in plan.document['roles']}
        with admin() as c:
            result=rehearse_source(c,plan,trial,database=pg.DB,admin=pg.ADMIN_USER)
            expect('rollback_default_'+str(i),result['committedDisposable'],False)
            expect('not_canonical_'+str(i),result['canonicalAdopted'],False)
            expect('untouched_ledger_evidence_'+str(i),result['ledger'],before['ledger'])
            expect('exact_role_count_'+str(i),result['candidate']['roleCount'],33)
            evidence.append(result['candidate'])
        unchanged('after_rehearsal_'+str(i))
    expect('reproducible_review_catalog_and_acl',evidence[0],evidence[1])
    expect('new_roles_absent_final',state()['newRoles'],[])
    denied('final_runtime_verifier_denied',lambda:verify_final_catalog(None,plan),'not_final_approved')
    print(json.dumps({'passed':len(checks),'failed':0,'checks':checks,'postgres':16,'actual_rollback_rehearsals':2,
      'candidate_review_evidence':evidence[0],'canonical024_unchanged':True,'canonical045_adopted':False,
      'release_approved':False,'external_provider_calls':0,'new_roles_absent_after_rollback':True}))
if __name__=='__main__':main()
