"""Explicit one-shot 023 -> 024 adoption. The old 023 verifier stays unchanged."""
from hashlib import sha256
from pathlib import Path
import re
from internal.db.a13_migration import (
    PLAN, ROLES, _require, _sources, _start, _history, _acl, _verify_current,
    VERSION as PREVIOUS, _combined, MigrationBlocked,
)
VERSION='024_a13_ga4_source_lineage'
SOURCE='024_a13_ga4_source_lineage.proposal.sql'
PIN='b12da4deafba5b48fa7ca586bdf9e84d4237d214e79cee44249b01157c84e4ae'
HELPER='snapshot_v1.a13_source_lineage_current(text,text,text,text,bigint,text)'

def _source():
    raw=(Path(__file__).resolve().parent/SOURCE).read_bytes()
    _require(sha256(raw).hexdigest()==PIN,'a13_024_source_pin')
    text=raw.decode('utf-8')
    _require(len(re.findall(r'^BEGIN;\s*$',text,re.M))==1 and len(re.findall(r'^COMMIT;\s*$',text,re.M))==1,'a13_024_source_wrapper')
    return re.sub(r'^COMMIT;[^\S\n]*\n?\Z','',re.sub(r'^BEGIN;[^\S\n]*\n','',text,count=1,flags=re.M),count=1,flags=re.M)

def _lineage_acl(db):
    _acl(db)
    row=db.execute("""SELECT pg_get_userbyid(c.relowner)='snapshot_owner',c.relrowsecurity,c.relforcerowsecurity,
      NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) x WHERE x.grantee<>c.relowner)
      FROM pg_class c WHERE c.oid=to_regclass('snapshot_v1.a13_ga4_lineage')""").fetchone()
    _require(row==(True,)*4,'a13_024_lineage_acl')
    row=db.execute("""SELECT pg_get_userbyid(p.proowner)='snapshot_owner',NOT p.prosecdef,p.prokind='f' AND p.provolatile='v',
      cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
      NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x WHERE x.grantee<>p.proowner)
      FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(HELPER,)).fetchone()
    _require(row==(True,)*5,'a13_024_helper_acl')

def _verified(db,rows,n):
    _require([(v,h) for v,h,_ in rows[n:]]==[(v,h) for v,_,h in PLAN]+[(VERSION,PIN)],'a13_024_exact_history')
    _lineage_acl(db)
    _require(rows[-1][2]==_combined(db),'a13_024_catalog_drift')

def migrate_a13_source(db,*,expected_database,expected_admin):
    try:
        _sources();text=_source();_start(db)
        with db.transaction():
            identity=db.execute('SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,rolsuper FROM pg_roles WHERE rolname=current_user').fetchone()
            _require(identity==(expected_database,expected_admin,expected_admin,True,True) and expected_admin not in (*ROLES,'snapshot_owner','ga4_customer_reader'),'a13_024_admin')
            rows,n=_history(db)
            if len(rows)==n+len(PLAN)+1:
                _verified(db,rows,n);return {'current':VERSION,'applied':[]}
            _verify_current(db,rows,n)
            db.execute(text,prepare=False)
            db.execute('RESET ROLE')
            current=_combined(db)
            db.execute('SET LOCAL ROLE snapshot_owner')
            db.execute('INSERT INTO snapshot_v1.schema_migrations(version,sha256,catalog_sha256) VALUES (%s,%s,%s)',(VERSION,PIN,current))
            db.execute('RESET ROLE')
            result=rows+[(VERSION,PIN,current)]
            _require(db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()==result,'a13_024_history_changed')
            _verified(db,result,n)
        return {'current':VERSION,'applied':[VERSION]}
    except MigrationBlocked:raise
    except Exception:raise MigrationBlocked('a13_024_migration_transaction') from None

def verify_a13_source(db,*,expected_database):
    try:
        _sources();_source();_start(db)
        with db.transaction():
            row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
             NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
             NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
             FROM pg_roles r WHERE rolname=current_user""").fetchone()
            _require(row==(expected_database,'snapshot_owner','snapshot_owner',True,True,True),'a13_024_verify_role')
            rows,n=_history(db);_verified(db,rows,n)
        return {'current':VERSION,'applied':[]}
    except MigrationBlocked:raise
    except Exception:raise MigrationBlocked('a13_024_verify_transaction') from None
