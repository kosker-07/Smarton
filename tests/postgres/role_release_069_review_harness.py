"""Disposable review-only 069 catalog observation atop exact accepted 065/068.

No adoption or new ledger entry. Independent observed evidence must be pinned
in a later exact candidate before a committed disposable integrated exercise.
"""
import os, json, secrets
from dataclasses import replace
from pathlib import Path
import psycopg
from psycopg import sql, Rollback
import w07_service_harness as pg
from internal.db.role_release_review import (
    load_review_plan, intact, need, canonical, digest, require_fixture_db,
    capture_catalog, ReleaseBlocked,
)
from internal.db.profile_migration import _scram
from role_release_065_fixture_operator import plan_load, verify_prosrc, verify_fixture_transition
from role_release_065_fixture_harness import run as run_065
from role_release_068_review_harness import load as load068
MANIFEST_SHA='5073541eed9b3365e799e1545aa2a59eaac36f94f1fa183dc747feaa804ea270'
DOCUMENT_SHA='73ce96daa05cacb12e2c219d7a1ba75318b95bd4a367433909ae8186a5d99de2'
PROSRC_SHA='70eddf8141a19fd5f705438c8810e2387742b0d191baeae0221bfd851b6ee28f'
PROSRC_DOCUMENT_SHA='640ec4b67911e7772e7be51054ce549f097c3b0dd9d3c662bc48404483e13017'
COMPILED_SHA='99516f33b76d7bae0ab7abfa68ac13f46e8e111479d3ed0967b03e2dac368504'
EXPECTED065={'catalogSHA256':'757db2c561e874f602bbdd42a4a1ad18d34ac9d67557760681922ccd7f134f38','effectiveACLSHA256':'f5bb942bf0bfcf56c16174e5f4e75c619f71a5b11fa6d0397c3be6e4c9575390','roleCount':46,'existingRoles':3}
NEW={'gm_customer_draft_reader','gm_customer_draft_writer'}
EXPECTED068={'catalogSHA256':'fc37bd69e31fc2ba7698159d2743f78297dc716f025dac805a1b5a97caaeabaf','effectiveACLSHA256':'b58e6c969f7d0885966b364555e5e157c44e1ae2d4c45b03cdc041fc5eadaa54','roleCount':48,'existingRoles':3}
def load(root):
    root=Path(root)
    prior,prior_pins,_,_=plan_load(root)
    m=root/'deploy/smarton/role-release-069.review.json'
    p=root/'tests/postgres/role-release-069-final-prosrc.review.json'
    plan=load_review_plan(m,root/'internal/db',expected_manifest_sha=MANIFEST_SHA)
    raw=p.read_bytes();pins=json.loads(raw)
    intact(plan)
    need(digest(raw)==PROSRC_SHA and digest(canonical(pins))==PROSRC_DOCUMENT_SHA and len(pins)==84,'069_prosrc_pin')
    need(digest(canonical(plan.document))==DOCUMENT_SHA and digest(canonical(plan.source_bodies))==COMPILED_SHA,'069_manifest_compiled_pin')
    _,_,base068,pins068=load068(root)
    need(len(plan.source_bodies)==31 and len(plan.document['roles'])==48 and plan.source_bodies[:-1]==base068.source_bodies and plan.source_bodies[:-2]==prior.source_bodies,'069_exact_prefix')
    need(all(plan.document['roles'][r]==v for r,v in base068.document['roles'].items() if r!='gm_customer_draft_writer'),'069_unchanged_068_roles')
    need(set(plan.document['roles'])-set(prior.document['roles'])==NEW and all(plan.document['roles'][r]==v for r,v in prior.document['roles'].items()),'069_unchanged_prior_roles')
    need(plan.document['state']=='REVIEW_ONLY_PENDING_FINAL' and all(plan.document[k] is None for k in ('approvedReleaseCommit','expectedCatalogSHA256','expectedEffectiveACLSHA256')),'069_no_final_approval')
    return prior,prior_pins,base068,pins068,plan,pins

def run():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.getenv('SMARTON_069_DISPOSABLE_ONLY'),os.getenv('SMARTON_065_DISPOSABLE_LEDGER_ONLY'))!=('127.0.0.1','55432','smarton_ci','review065_disposable_test_only','yes','yes'):
        raise AssertionError('069 isolated fixture only')
    # Run exact predecessor restore/startup proof first; no changes to that fixture.
    run_065()
    prior,prior_pins,base068,pins068,plan,pins=load(pg.ROOT)
    checks=[]
    def expect(n,a,b):
        if a!=b:raise AssertionError(n)
        checks.append(n)
    def admin():
        return psycopg.connect(host='127.0.0.1',port=55432,dbname=pg.DB,user=pg.ADMIN_USER,password=pg.ADMIN_PASSWORD,sslmode='verify-full',sslrootcert=os.environ['ROLE065_CA'],connect_timeout=5,autocommit=False)
    def old():
        with admin() as db:
            state=verify_fixture_transition(db,prior,prior_pins,database=pg.DB,admin=pg.ADMIN_USER,expected=EXPECTED065)
            return (state,db.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),db.execute('SELECT rolname FROM pg_roles WHERE rolname=ANY(%s) ORDER BY 1',(sorted(NEW),)).fetchall())
    before=old();expect('069_exact_065_prefix_catalog',before[0],EXPECTED065);expect('069_new_roles_absent',before[2],[])
    def observe():
        with admin() as db:
            require_fixture_db(db,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)
            with db.transaction() as tx:
                expect('069_verified_fixture_identity',db.execute('SELECT current_database(),current_user,session_user,rolsuper FROM pg_roles WHERE rolname=current_user').fetchone(),(pg.DB,pg.ADMIN_USER,pg.ADMIN_USER,True))
                expect('069_pg16_tls',db.execute("SELECT current_setting('server_version_num')::int/10000,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone(),(16,True))
                expect('069_role_collision_denied',db.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(sorted(NEW),)).fetchone(),(0,))
                for role in sorted(NEW):
                    password='fixture069_'+secrets.token_hex(32)
                    db.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(_scram(password))))
                    db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
                    if base068.document['roles'][role]['zeroParameterLogging']:
                        for name in ('log_parameter_max_length','log_parameter_max_length_on_error'):
                            db.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(name)))
                db.execute(plan.source_bodies[-2][2],prepare=False);db.execute('RESET ROLE')
                expect('069_exact_068_catalog_before_wrapper',capture_catalog(db,base068),EXPECTED068);verify_prosrc(db,pins068)
                db.execute(plan.source_bodies[-1][2],prepare=False);db.execute('RESET ROLE')
                candidate=capture_catalog(db,plan);verify_prosrc(db,pins)
                expect('069_actual_exact_48_role_catalog',candidate['roleCount'],48)
                expect('069_actual_exact_84_prosrc',len(pins),84)
                expect('069_original_065_ledger_unchanged',db.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),before[1])
                raise Rollback(tx)
        return candidate
    first=observe();expect('069_first_rollback_exact',old(),before)
    second=observe();expect('069_second_rollback_exact',old(),before)
    expect('069_repeated_observation_equal',second,first)
    try:load_review_plan(pg.ROOT/'deploy/smarton/role-release-069.review.json',pg.ROOT/'internal/db',expected_manifest_sha=MANIFEST_SHA,require_final=True)
    except ReleaseBlocked as e:expect('069_final_approval_rejected',str(e),'not_final_approved')
    else:raise AssertionError('068 unexpected release approval')
    print(json.dumps({'actualPg16':True,'actualVerifiedTLS':True,'candidateCatalog':first,'checks':checks,'passed':len(checks),'failed':0,'rolledBackBoth':True,'productionCanonicalAdopted':False,'releaseApproved':False,'externalProviderCalls':0}))
if __name__=='__main__':run()
