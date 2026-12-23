"""Proposed exact 020 -> 021 -> 022 -> 023 operator adoption; never auto-migrate.

The three independently verified SQL files are intentionally byte-identical to
the review candidates. One admin transaction creates the dedicated logins,
applies the entire chain, and stores all three catalog and source pins.
"""
from hashlib import sha256
from pathlib import Path
import re
from internal.db.migration_authority import _PLAN,_LOCK,_runtime_roles,MigrationBlocked
from internal.db.profile_migration import _PIN as PROFILE_PIN,_combined,_roles as profile_roles,_scram
from internal.db.ga4_customer_migration import PIN as GA4_PIN,VERSION as GA4_VERSION,_role as ga4_role

PLAN=(
 ('021_a13_draft_projection','021_a13_draft_projection.proposal.sql','77d55f48ed072a549e7b94c7939d9feffd288ff05ced920b483c5e63d6b9f051'),
 ('022_a13_atomic_promotion','022_a13_atomic_promotion.proposal.sql','3d86f3fceefdb22d01b39dd4f9b2b875953782203de8e029932aea882a6b0937'),
 ('023_a13_preapproved_claim','023_a13_preapproved_claim.proposal.sql','aab0d6449e72bc7d12af2844a5464d91efa645bfbf93ff78cf32bac2b0e093e9'),
)
VERSION=PLAN[-1][0]
ROLES=('a13_customer_reader','a13_projection_writer','a13_promotion_writer')
SIGS={
 'a13_customer_reader':('snapshot_v1.read_customer_a13_projection(bytea)',),
 'a13_projection_writer':('snapshot_v1.a13_projection_binding(text,text,text,text,bigint)','snapshot_v1.publish_a13_projection(text,text,text,text,bigint,bytea)'),
 'a13_promotion_writer':('snapshot_v1.promote_a13_draft(text,text,text,text,bigint,text,text,text)',),
}
CLAIM_SIG='snapshot_v1.claim_preapproved_a13(text,text,text,text,text,text,text)'
_HEX=re.compile(r'[a-f0-9]{64}',re.ASCII)

def _require(ok,reason):
    if not ok:raise MigrationBlocked(reason)

def _sources():
    out=[]
    for version,name,pin in PLAN:
        raw=(Path(__file__).resolve().parent/name).read_bytes()
        _require(sha256(raw).hexdigest()==pin,'a13_source_pin')
        text=raw.decode('utf-8')
        _require(len(re.findall(r'^BEGIN;\s*$',text,re.M))==1 and len(re.findall(r'^COMMIT;\s*$',text,re.M))==1,'a13_source_wrapper')
        text=re.sub(r'^BEGIN;[^\S\n]*\n','',text,count=1,flags=re.M)
        text=re.sub(r'^COMMIT;[^\S\n]*\n?\Z','',text,count=1,flags=re.M)
        out.append((version,pin,text))
    return out

def _start(db):
    _require(db.autocommit is False and db.info.transaction_status.name=='IDLE','a13_connection')

def _history(db):
    db.execute('SET LOCAL search_path=pg_catalog,snapshot_v1')
    db.execute("SET LOCAL lock_timeout='5s'");db.execute("SET LOCAL statement_timeout='30s'")
    db.execute('SELECT pg_advisory_xact_lock(%s)',(_LOCK,))
    _runtime_roles(db,_PLAN[-1][0]);profile_roles(db);ga4_role(db)
    _require(_PLAN[-1][0]=='018_tenant_onboarding','a13_parent_plan')
    rows=db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()
    previous=[(v,h) for v,_,h in _PLAN]+[('019_profile',PROFILE_PIN),(GA4_VERSION,GA4_PIN)]
    _require([(v,h) for v,h,_ in rows[:len(previous)]]==previous and all(type(x[2]) is str and _HEX.fullmatch(x[2]) for x in rows),'a13_parent_history')
    return rows,len(previous)

def _role_flags(db):
    rows=db.execute("""SELECT rolname,rolcanlogin,rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolinherit,rolreplication,
      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
      has_database_privilege(r.rolname,current_database(),'CONNECT'),
      NOT has_database_privilege(r.rolname,current_database(),'CREATE,TEMPORARY')
      FROM pg_roles r WHERE rolname=ANY(%s) ORDER BY rolname""",(list(ROLES),)).fetchall()
    _require(rows==[(r,True,False,False,False,False,False,False,True,True,True) for r in ROLES],'a13_role_flags')
    # Collector must never bind raw bytes before these exact persistent
    # login settings. Reject role+database overrides and extra role settings.
    settings=db.execute("""SELECT r.rolname,s.setdatabase,s.setconfig
       FROM pg_db_role_setting s JOIN pg_roles r ON r.oid=s.setrole
       WHERE r.rolname=ANY(%s) ORDER BY r.rolname,s.setdatabase""",(list(ROLES),)).fetchall()
    _require(len(settings)==1 and settings[0][:2]==('a13_projection_writer',0) and set(settings[0][2])=={'log_parameter_max_length=0','log_parameter_max_length_on_error=0'},'a13_writer_logging')

def _exact_sig(db,role,sig):
    row=db.execute("""SELECT has_function_privilege(%s,p.oid,'EXECUTE'),p.prosecdef,
      pg_get_userbyid(p.proowner)='snapshot_owner',p.prokind='f' AND p.provolatile='v',
      cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
      NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x WHERE x.grantee=0 AND x.privilege_type='EXECUTE')
      FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(role,sig)).fetchone()
    _require(row==(True,)*6,'a13_function_acl')

def _acl(db):
    _role_flags(db)
    for role,signatures in SIGS.items():
        for sig in signatures:_exact_sig(db,role,sig)
        row=db.execute("""SELECT has_schema_privilege(%s,'snapshot_v1','USAGE'),
          NOT has_schema_privilege(%s,'snapshot_v1','CREATE'),
          NOT has_schema_privilege(%s,'profile_v1','CREATE'),
          NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
            WHERE n.nspname IN ('snapshot_v1','profile_v1') AND NOT(p.oid=ANY(SELECT to_regprocedure(s)::oid FROM unnest(%s::text[]) u(s))) AND has_function_privilege(%s,p.oid,'EXECUTE')),
          NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
            WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f')
            AND (has_any_column_privilege(%s,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(%s,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",
          (role,role,role,list(signatures),role,role,role)).fetchone()
        _require(row==(True,)*5,'a13_restricted_role_acl')
    _exact_sig(db,'role_attempt_runtime',CLAIM_SIG)
    _require(db.execute("""SELECT c.relowner=(SELECT oid FROM pg_roles WHERE rolname='snapshot_owner'),
       c.relrowsecurity,c.relforcerowsecurity FROM pg_class c WHERE c.oid=to_regclass('snapshot_v1.a13_draft_projection')""").fetchone()==(True,True,True),'a13_projection_table')
    # Claim grant is only to the existing dedicated role, not new worker or
    # customer logins. Every A13 entrypoint has exact ACL recipients.
    expected={sig:role for role,ss in SIGS.items() for sig in ss};expected[CLAIM_SIG]='role_attempt_runtime'
    for sig,role in expected.items():
        rows=db.execute("""SELECT pg_get_userbyid(x.grantee),x.is_grantable
           FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) x
           WHERE p.oid=to_regprocedure(%s) AND x.privilege_type='EXECUTE' AND x.grantee<>p.proowner ORDER BY 1""",(sig,)).fetchall()
        _require(rows==[(role,False)],'a13_exact_entrypoint_grantee')

def _provision(db,expected_database,passwords):
    from psycopg import sql
    _require(type(passwords) is dict and set(passwords)==set(ROLES) and len(set(passwords.values()))==len(ROLES)
      and all(type(v) is str and 32<=len(v)<=1024 and v.isascii() and all(33<=ord(c)<=126 for c in v) for v in passwords.values()),'a13_passwords')
    _require(db.execute('SELECT count(*) FROM pg_roles WHERE rolname=ANY(%s)',(list(ROLES),)).fetchone()==(0,),'a13_existing_roles')
    for r in ROLES:
        db.execute(sql.SQL('CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEROLE NOCREATEDB NOREPLICATION NOBYPASSRLS PASSWORD {}').format(sql.Identifier(r),sql.Literal(_scram(passwords[r]))))
        db.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO {}').format(sql.Identifier(expected_database),sql.Identifier(r)))
    db.execute('ALTER ROLE a13_projection_writer SET log_parameter_max_length=0')
    db.execute('ALTER ROLE a13_projection_writer SET log_parameter_max_length_on_error=0')
    _role_flags(db)

def _verify_current(db,rows,n):
    _require([(v,h) for v,h,_ in rows[n:]]==[(v,h) for v,_,h in PLAN],'a13_exact_history')
    _acl(db)
    _require(rows[-1][2]==_combined(db),'a13_catalog_drift')

def migrate_a13(db,*,expected_database,expected_admin,passwords=None):
    try:
        sources=_sources();_start(db)
        with db.transaction():
            identity=db.execute('SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,rolsuper FROM pg_roles WHERE rolname=current_user').fetchone()
            _require(identity==(expected_database,expected_admin,expected_admin,True,True) and expected_admin not in (*ROLES,'snapshot_owner','ga4_customer_reader'),'a13_admin')
            rows,n=_history(db)
            if len(rows)==n+len(PLAN):
                _verify_current(db,rows,n);return {'current':VERSION,'applied':[]}
            _require(len(rows)==n and rows[-1][2]==_combined(db),'a13_parent_catalog')
            _provision(db,expected_database,passwords)
            applied=[]
            for version,pin,text in sources:
                db.execute(text,prepare=False)
                db.execute('RESET ROLE')
                current=_combined(db)
                db.execute('SET LOCAL ROLE snapshot_owner')
                db.execute('INSERT INTO snapshot_v1.schema_migrations(version,sha256,catalog_sha256) VALUES (%s,%s,%s)',(version,pin,current))
                db.execute('RESET ROLE')
                applied.append((version,pin,current))
            _require(db.execute('SELECT version,sha256,catalog_sha256 FROM snapshot_v1.schema_migrations ORDER BY version').fetchall()==rows+applied,'a13_history_changed')
            _verify_current(db,rows+applied,n)
        return {'current':VERSION,'applied':[v for v,_,_ in PLAN]}
    except MigrationBlocked:raise
    except Exception:raise MigrationBlocked('a13_migration_transaction') from None

def verify_a13(db,*,expected_database):
    try:
        _sources();_start(db)
        with db.transaction():
            row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
             NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
             NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
             FROM pg_roles r WHERE rolname=current_user""").fetchone()
            _require(row==(expected_database,'snapshot_owner','snapshot_owner',True,True,True),'a13_verify_role')
            rows,n=_history(db);_verify_current(db,rows,n)
        return {'current':VERSION,'applied':[]}
    except MigrationBlocked:raise
    except Exception:raise MigrationBlocked('a13_verify_transaction') from None
