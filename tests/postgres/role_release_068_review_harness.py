"""Disposable review-only 068 catalog observation atop exact accepted 065.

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
MANIFEST_SHA='eecd0e7fa89554d02b0950cd71ab1d3a1a6922549b451942001db5884123df93'
DOCUMENT_SHA='7a53ad30d9c9f5a4050cf7bf5c51286ca40d16d0f7cabf9e5fbaafa130983476'
PROSRC_SHA='c5cabeb697b963a156468718f23aa438cd6216a63e601cf9e367a1ce042e3a3d'
PROSRC_DOCUMENT_SHA='346a5d692f550cfe38c718308df6c858f804006ef2b01a793e37e03cee631df1'
COMPILED_SHA='8c0e03a825791b2455af05b4910d7e5ddac93259fd8264e9f2578a0eca068fdc'
EXPECTED065={'catalogSHA256':'757db2c561e874f602bbdd42a4a1ad18d34ac9d67557760681922ccd7f134f38','effectiveACLSHA256':'f5bb942bf0bfcf56c16174e5f4e75c619f71a5b11fa6d0397c3be6e4c9575390','roleCount':46,'existingRoles':3}
NEW={'gm_customer_draft_reader','gm_customer_draft_writer'}
def load(root):
    root=Path(root)
    prior,prior_pins,_,_=plan_load(root)
    m=root/'deploy/smarton/role-release-068.review.json'
    p=root/'tests/postgres/role-release-068-final-prosrc.review.json'
    plan=load_review_plan(m,root/'internal/db',expected_manifest_sha=MANIFEST_SHA)
    raw=p.read_bytes();pins=json.loads(raw)
    intact(plan)
    need(digest(raw)==PROSRC_SHA and digest(canonical(pins))==PROSRC_DOCUMENT_SHA and len(pins)==83,'068_prosrc_pin')
    need(digest(canonical(plan.document))==DOCUMENT_SHA and digest(canonical(plan.source_bodies))==COMPILED_SHA,'068_manifest_compiled_pin')
    need(len(plan.source_bodies)==30 and len(plan.document['roles'])==48 and plan.source_bodies[:-1]==prior.source_bodies,'068_exact_prefix')
    need(set(plan.document['roles'])-set(prior.document['roles'])==NEW and all(plan.document['roles'][r]==v for r,v in prior.document['roles'].items()),'068_unchanged_prior_roles')
    need(plan.document['state']=='REVIEW_ONLY_PENDING_FINAL' and all(plan.document[k] is None for k in ('approvedReleaseCommit','expectedCatalogSHA256','expectedEffectiveACLSHA256')),'068_no_final_approval')
    return prior,prior_pins,plan,pins

def run():
    if (pg.HOST,pg.PORT,pg.ADMIN_USER,pg.ADMIN_PASSWORD,os.getenv('SMARTON_068_DISPOSABLE_ONLY'),os.getenv('SMARTON_065_DISPOSABLE_LEDGER_ONLY'))!=('127.0.0.1','55432','smarton_ci','review065_disposable_test_only','yes','yes'):
        raise AssertionError('068 isolated fixture only')
    # Run exact predecessor restore/startup proof first; no changes to that fixture.
    run_065()
    prior,prior_pins,plan,pins=load(pg.ROOT)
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
    before=old();expect('068_exact_065_prefix_catalog',before[0],EXPECTED065);expect('068_new_roles_absent',before[2],[])
    def observe():
        with admin() as db:
            require_fixture_db(db,expected_database=pg.DB,expected_admin=pg.ADMIN_USER)
            with db.transaction() as tx:
                expect('068_verified_fixture_identity',db.execute('SELECT current_database(),current_user,session_user,rolsuper FROM pg_roles WHERE rolname=current_user').fetchone(),(pg.DB,pg.ADMIN_USER,pg.ADMIN_USER,True))
                expect('068_pg16_tls',db.execute("SELECT current_setting('server_version_num')::int/10000,(SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid())").fetchone(),(16,True))
                expect('068_role_collision_denied',db.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(sorted(NEW),)).fetchone(),(0,))
                for role in sorted(NEW):
                    password='fixture068_'+secrets.token_hex(32)
                    db.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(role),sql.Literal(_scram(password))))
                    db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(pg.DB),sql.Identifier(role)))
                    if plan.document['roles'][role]['zeroParameterLogging']:
                        for name in ('log_parameter_max_length','log_parameter_max_length_on_error'):
                            db.execute(sql.SQL('ALTER ROLE {} SET {}=0').format(sql.Identifier(role),sql.Identifier(name)))
                db.execute(plan.source_bodies[-1][2],prepare=False);db.execute('RESET ROLE')
                candidate=capture_catalog(db,plan);verify_prosrc(db,pins)
                expect('068_actual_exact_48_role_catalog',candidate['roleCount'],48)
                expect('068_actual_exact_83_prosrc',len(pins),83)
                expect('068_original_065_ledger_unchanged',db.execute('SELECT * FROM snapshot_v1.schema_migrations ORDER BY version').fetchall(),before[1])
                raise Rollback(tx)
        return candidate
    first=observe();expect('068_first_rollback_exact',old(),before)
    second=observe();expect('068_second_rollback_exact',old(),before)
    expect('068_repeated_observation_equal',second,first)
    try:load_review_plan(pg.ROOT/'deploy/smarton/role-release-068.review.json',pg.ROOT/'internal/db',expected_manifest_sha=MANIFEST_SHA,require_final=True)
    except ReleaseBlocked as e:expect('068_final_approval_rejected',str(e),'not_final_approved')
    else:raise AssertionError('068 unexpected release approval')
    print(json.dumps({'actualPg16':True,'actualVerifiedTLS':True,'candidateCatalog':first,'checks':checks,'passed':len(checks),'failed':0,'rolledBackBoth':True,'productionCanonicalAdopted':False,'releaseApproved':False,'externalProviderCalls':0}))
if __name__=='__main__':run()
