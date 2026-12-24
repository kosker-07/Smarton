"""Review-only actual ordered migration + fixture ledger transaction.

No production operator, approval toggle, or canonical runtime entrypoint.
"""
from hashlib import sha256
import json,os
from pathlib import Path
from internal.db.role_release_review import load_review_plan,intact,need,canonical,digest,require_fixture_db,provision_fixture_roles,capture_catalog
from internal.db.a13_source_migration import _verified,VERSION as BASE,PIN as BASE_PIN
from internal.db.a13_migration import _history,PLAN
from psycopg import Rollback
PREFIX_MANIFEST_SHA='ded69a84804ce875d3ae8927f3c699199de4a8b7760d9f7793de9356f780ff85'
PREFIX_PROSRC_SHA='73f020a42a37de50b53f5f9fa11a4b22b1e59a50707c5ff1d9131cac0d0fbb63'
PREFIX_COMPILED_SHA='8ed36b414d7ef67d2314f43f217ddb73eb75b141327411ed1cbf682eaa3698e3'
PREFIX_PINS_DOCUMENT_SHA='efbccf50c6b930d1ea1ea4015ad3c867d1f42d3091db9da30e28c266f4c3c6b6'
PREFIX_EXPECTED={'catalogSHA256':'8f34bf8bb991210f8ba608fcfed7a2687ebf4ea04e910ff8007b6ee56dd2d151','effectiveACLSHA256':'8292eed021eafad20c09b701ebd217a2946123c47215bba775332c16ba424741','roleCount':39,'existingRoles':3}
MANIFEST_SHA='60088bdf183a41344d3c472e48de9953ecf40cc4f588ce4ea7b975016f6c346c'
MANIFEST_DOCUMENT_SHA='02c34cdb4530a5baabc900a9f97098651abe470f5a7f101bbb73e173d4171cdf'
PROSRC_SHA='4e2e88fbfa282fc27a61ba88fbd66d4e89998ddd48d93fdb92c82a1782ac0a64'
COMPILED_SHA='771173fc60a24111dc7983e0a1cd0b273dbe061c191dbff75c8ebef4e9151978'
PROSRC_DOCUMENT_SHA='c3520ad1489686065f0d2ccda14116644fb4f317aeab747387805e42124001f9'
VERSION='060_disposable_review_release'
def guard(db,database,admin):
    require_fixture_db(db,expected_database=database,expected_admin=admin)
    need(os.getenv('SMARTON_060_DISPOSABLE_LEDGER_ONLY')=='yes' and database=='smarton_w07_service'
         and int(db.info.port) in (55432,55433),'060_fixture_only')
def plan_load(root):
    root=Path(root)
    def load(number,manifest_sha,pin_sha):
        plan=load_review_plan(root/f'deploy/smarton/role-release-{number}.review.json',root/'internal/db',expected_manifest_sha=manifest_sha)
        raw=(root/f'tests/postgres/role-release-{number}-final-prosrc.review.json').read_bytes()
        need(sha256(raw).hexdigest()==pin_sha,'060_exact_prosrc_manifest')
        return plan,json.loads(raw)
    prefix,pp=load('058',PREFIX_MANIFEST_SHA,PREFIX_PROSRC_SHA)
    plan,pins=load('060',MANIFEST_SHA,PROSRC_SHA)
    pin_manifest(plan,pins);pin_prefix(prefix,pp)
    need(plan.source_bodies[:-1]==prefix.source_bodies,'060_exact_058_prefix')
    return plan,pins,prefix,pp
def pin_prefix(plan,pins):
    intact(plan)
    need(plan.manifest_sha==PREFIX_MANIFEST_SHA and digest(canonical(plan.source_bodies))==PREFIX_COMPILED_SHA
      and len(plan.document['roles'])==39 and len(pins)==62 and digest(canonical(pins))==PREFIX_PINS_DOCUMENT_SHA,'060_independent_prefix_pin')
def pin_manifest(plan,pins):
    intact(plan)
    need(plan.manifest_sha==MANIFEST_SHA and digest(canonical(plan.document))==MANIFEST_DOCUMENT_SHA
      and len(plan.source_bodies)==26 and len(plan.document['roles'])==40 and plan.document['state']=='REVIEW_ONLY_PENDING_FINAL'
      and all(plan.document[k] is None for k in ('approvedReleaseCommit','expectedCatalogSHA256','expectedEffectiveACLSHA256')),'060_manifest_pin_no_approval')
    need(digest(canonical(plan.source_bodies))==COMPILED_SHA,'060_compiled_source_pin')
    need(type(pins)is dict and len(pins)==62 and digest(canonical(pins))==PROSRC_DOCUMENT_SHA,'060_prosrc_document_pin')
def verify_prosrc(db,pins):
    for sig,sha in pins.items():
        actual_pin=db.execute("""SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex'),
           pg_get_userbyid(proowner) FROM pg_proc WHERE oid=to_regprocedure(%s)""",(sig,)).fetchone()
        need(actual_pin==(sha,'profile_owner' if sig.startswith('profile_v1.') else 'snapshot_owner'),'060_prosrc_or_owner_drift:'+sig)
def verify_catalog(db,plan,pins,expected):
    pin_manifest(plan,pins)
    actual=capture_catalog(db,plan);verify_prosrc(db,pins)
    need(actual['roleCount']==40 and actual['existingRoles']==3,'060_exact_role_count')
    need(expected is None or actual==expected,'060_final_catalog_acl_drift')
    return actual
def _identity(db,database,admin):
    row=db.execute('SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,rolsuper FROM pg_roles WHERE rolname=current_user').fetchone()
    need(row==(database,admin,admin,True,True),'060_fixture_admin')
def _verify_advanced(db,plan,pins,rows,n,expected):
    need(expected is not None,'060_fixture_independent_rehearsal_required')
    need([(v,h) for v,h,_ in rows[n:-1]]==[(v,h) for v,_,h in PLAN]+[(BASE,BASE_PIN)],'060_parent_history')
    need(rows[-1]==(VERSION,MANIFEST_SHA,expected['catalogSHA256']),'060_ledger_pin')
    return verify_catalog(db,plan,pins,expected)
def fixture_transition(db,plan,pins,prefix,prefix_pins,passwords,*,database,admin,rollback_only,expected=None):
    """Same xact applies 26 exact files and test ledger marker.

    New final catalog candidate may be observed only in rollback rehearsal.
    Subsequent independently fresh transaction must reproduce it before
    committing a fixture ledger marker, never an approval or production row.
    """
    guard(db,database,admin);pin_manifest(plan,pins);pin_prefix(prefix,prefix_pins)
    need(rollback_only or expected is not None,'060_no_commit_without_rehearsal')
    with db.transaction() as tx:
        _identity(db,database,admin)
        prior,n=_history(db)
        if prior[-1][0]==VERSION:
            need(not rollback_only,'060_rollback_requires_fresh_base')
            result=_verify_advanced(db,plan,pins,prior,n,expected)
            return {'applied':[],'evidence':result,'fixtureLedger':VERSION}
        _verified(db,prior,n)
        provision_fixture_roles(db,plan,passwords,expected_database=database)
        for _,_,text in plan.source_bodies[:-1]:
            db.execute(text,prepare=False);db.execute('RESET ROLE')
        # 058 independently accepted catalog + exact 62 helper hashes before
        # the additive 059 source-only reviewer role changes.
        need(capture_catalog(db,prefix)==PREFIX_EXPECTED,'060_058_prefix_catalog_acl_drift')
        verify_prosrc(db,prefix_pins)
        db.execute(plan.source_bodies[-1][2],prepare=False);db.execute('RESET ROLE')
        result=verify_catalog(db,plan,pins,expected)
        need(db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()==prior,'060_premature_ledger_mutation')
        db.execute('SET LOCAL ROLE snapshot_owner')
        db.execute('INSERT INTO snapshot_v1.schema_migrations(version,sha256,catalog_sha256) VALUES (%s,%s,%s)',(VERSION,MANIFEST_SHA,result['catalogSHA256']))
        db.execute('RESET ROLE')
        advanced=db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
        need(advanced==prior+[(VERSION,MANIFEST_SHA,result['catalogSHA256'])],'060_atomic_ledger_advance')
        _verify_advanced(db,plan,pins,advanced,n,result)
        if rollback_only:raise Rollback(tx)
    return {'applied':[VERSION],'evidence':result,'fixtureLedger':VERSION,'rolledBack':rollback_only}
def verify_fixture_transition(db,plan,pins,*,database,admin,expected):
    guard(db,database,admin);pin_manifest(plan,pins)
    with db.transaction():
        _identity(db,database,admin);rows,n=_history(db)
        return _verify_advanced(db,plan,pins,rows,n,expected)
