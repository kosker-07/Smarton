"""Disposable exact 069 schema over exact068, observed pins independently supplied.
No new roles, no version/ledger change, not production approval.
"""
import os,json
from psycopg import Rollback
import w07_service_harness as pg
from full_chain_068_fixture import guard as guard070,install_exact_fixture_068,check_exact_fixture_068
from role_release_068_review_harness import load as load068
from role_release_065_fixture_operator import verify_prosrc
from role_release_058_populated_restore import data
from internal.db.role_release_review import capture_catalog,require_fixture_db,load_review_plan,intact,need,canonical,digest
MANIFEST_SHA='5073541eed9b3365e799e1545aa2a59eaac36f94f1fa183dc747feaa804ea270'
DOCUMENT_SHA='73ce96daa05cacb12e2c219d7a1ba75318b95bd4a367433909ae8186a5d99de2'
PROSRC_SHA='70eddf8141a19fd5f705438c8810e2387742b0d191baeae0221bfd851b6ee28f'
PROSRC_DOCUMENT_SHA='640ec4b67911e7772e7be51054ce549f097c3b0dd9d3c662bc48404483e13017'
COMPILED_SHA='99516f33b76d7bae0ab7abfa68ac13f46e8e111479d3ed0967b03e2dac368504'
WRITER='gm_customer_draft_writer'
NEW_SIG='snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,text,bigint,bytea)'
OLD_SIG='snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,bytea)'
# Independent exact 069 rollback observation: 4d5819809ddb4406099f4ff9c9616821b237947c
# run51347681781 job158634875005, 20/20 twice exact rollback, production approval false.
# These metadata pins authorize disposable rehearsal only, not release.
EXPECTED={
    "catalogSHA256":"2be442fe78c4068a6d1b35b840c7b87297dd38d5f630ffdb382a624a37cc9f96",
    "effectiveACLSHA256":"564cafac207b235e9db05f26407e4659e6603c2b69201ee0f07e41309e080687",
    "roleCount":48,"existingRoles":3,
}

def guard():
    guard070()
    if os.getenv('SMARTON_072_SAME_DB_DISPOSABLE_ONLY')!='yes' or os.getenv('SMARTON_072_DISPOSABLE_ONLY')!='yes':raise AssertionError('072 disposable only')
    if type(EXPECTED) is not dict or set(EXPECTED)!={'catalogSHA256','effectiveACLSHA256','roleCount','existingRoles'} or EXPECTED['roleCount']!=48 or EXPECTED['existingRoles']!=3 or any(type(EXPECTED[k]) is not str or len(EXPECTED[k])!=64 for k in ('catalogSHA256','effectiveACLSHA256')):raise AssertionError('072 independent 069 catalog/ACL pins unavailable')

def load069():
    _,_,prior,prior_pins=load068(pg.ROOT)
    plan=load_review_plan(pg.ROOT/'deploy/smarton/role-release-069.review.json',pg.ROOT/'internal/db',expected_manifest_sha=MANIFEST_SHA)
    raw=(pg.ROOT/'tests/postgres/role-release-069-final-prosrc.review.json').read_bytes();pins=json.loads(raw)
    intact(plan)
    need(digest(canonical(plan.document))==DOCUMENT_SHA and digest(raw)==PROSRC_SHA and digest(canonical(pins))==PROSRC_DOCUMENT_SHA,'072_manifest_and_prosrc_pins')
    need(len(plan.source_bodies)==31 and plan.source_bodies[:-1]==prior.source_bodies and digest(canonical(plan.source_bodies))==COMPILED_SHA,'072_exact_068_source_prefix')
    need(set(pins)-set(prior_pins)=={NEW_SIG} and all(pins[k]==v for k,v in prior_pins.items()) and len(pins)==84,'072_exact_84_pins')
    expected_roles={**prior.document['roles'],WRITER:{'functions':[NEW_SIG],'tablePrivilegeException':False,'zeroParameterLogging':True}}
    need(plan.document['roles']==expected_roles and len(expected_roles)==48,'072_only_existing_writer_signature_replaced')
    need(plan.document['state']=='REVIEW_ONLY_PENDING_FINAL' and all(plan.document[k] is None for k in ('approvedReleaseCommit','expectedCatalogSHA256','expectedEffectiveACLSHA256')),'072_no_production_approval')
    return plan,pins

def check_exact_fixture_072(admin,expect,ledger,label):
    guard();plan,pins=load069()
    with admin() as c:
        expect('072_'+label+'_observed_069_catalog_acl',capture_catalog(c,plan),EXPECTED);verify_prosrc(c,pins)
        expect('072_'+label+'_original_065_ledger',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
        expect('072_'+label+'_sole_new_writer_authority',c.execute("SELECT has_function_privilege(%s,%s,'EXECUTE'),has_function_privilege(%s,%s,'EXECUTE')",(WRITER,NEW_SIG,WRITER,OLD_SIG)).fetchone(),(True,False))

def install_exact_fixture_072(admin,expect):
    guard();ledger=install_exact_fixture_068(admin,expect);plan,pins=load069()
    with admin() as c:baseline=data(c)
    def apply(rollback):
        with admin() as c:
            require_fixture_db(c,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)
            with c.transaction() as tx:
                expect('072_disposable_verified_admin_TLS',c.execute("SELECT current_database(),current_user,session_user,rolsuper,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()) FROM pg_roles WHERE rolname=current_user").fetchone(),(pg.DB,pg.ADMIN_USER,pg.ADMIN_USER,True,True))
                c.execute(plan.source_bodies[-1][2],prepare=False);c.execute('RESET ROLE')
                expect('072_independently_pinned_069_catalog_acl',capture_catalog(c,plan),EXPECTED);verify_prosrc(c,pins)
                expect('072_ledger_never_advanced',c.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),ledger)
                if rollback:raise Rollback(tx)
    for i in (1,2):
        apply(True);check_exact_fixture_068(admin,expect,ledger,'072_rollback_'+str(i))
        with admin() as c:expect('072_rollback_rows_'+str(i),data(c),baseline)
    apply(False);check_exact_fixture_072(admin,expect,ledger,'before_predecessors')
    return ledger
