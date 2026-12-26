"""Fresh exact current115 schema-only dormant verifier ledger DDL test.

No role creation, grant, pin provisioning, decision acceptance, enrollment or
runtime. Execute source inside rolled-back transaction on disposable install.
"""
from hashlib import sha1
import os
from customer_prospective115_host_compose_ci import main,ROOT
HARNESS="tests/deploy/customer_prospective115_host_compose_ci.py"
PROPOSAL="tests/postgres/current115_prospective_canonical_enrollment_dormant.proposal.sql"
PINS={HARNESS:"c0c939435354e711cdde74543ca5be6b4f8734bd",
      PROPOSAL:"c2fbc62a82278ab4b519c9a032add0f0e4bdd94d"}
def exact(path):
    raw=(ROOT/path).read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==PINS[path]
    return raw.decode("utf-8")
def after_install(root,project,db,sql,dc,creds,profile,check):
    # Generated fixture credentials deliberately unused.
    m=profile.core
    check("verifier_ledger_schema_only_listener_off",sql(m.ADMIN,"SHOW listen_addresses")=="")
    query="""SELECT snapshot_v1.broker_wire_catalog_fingerprint()||'|'||
      snapshot_v1.broker_wire_prereqs()::text||'|'||snapshot_v1.managed_a01_response_prereqs()::text"""
    before=sql(m.ADMIN,query)
    check("verifier_ledger_existing_canonical_guards",before=="19da56c10dc8c16df987c89834827ae30420e17fad285732a531772a26c64bbf|true|true")
    result=sql(m.ADMIN,"BEGIN;"+exact(PROPOSAL)+"""
    SELECT 'private_functions|'||count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
     WHERE n.nspname='snapshot_v1' AND p.proname IN ('current115_record_verified_enrollment','current115_enroll_verified_a01')
     AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner'
     AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
     AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner);
    SELECT 'private_tables|'||count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
     WHERE n.nspname='snapshot_v1' AND c.relname IN ('current115_verified_enrollment_pin','current115_verified_enrollment_decision','current115_consumed_enrollment_decision')
     AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
     AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner);
    SELECT 'roles_absent|'||(to_regrole('current115_synthetic_enrollment_verifier') IS NULL)::text;
    SELECT 'admin_deny|'||snapshot_v1.current115_record_verified_enrollment(decode('00','hex'),decode(repeat('00',64),'hex'))::text||'|'||snapshot_v1.current115_enroll_verified_a01(repeat('a',64))::text;
    SELECT 'empty_ledgers|'||(SELECT count(*) FROM snapshot_v1.current115_verified_enrollment_pin)||'|'||(SELECT count(*) FROM snapshot_v1.current115_verified_enrollment_decision)||'|'||(SELECT count(*) FROM snapshot_v1.current115_consumed_enrollment_decision);
    """+query+""";
    ROLLBACK;""")
    lines=set(result.splitlines())
    for label,want in (("private_functions","private_functions|2"),("private_tables","private_tables|3"),
       ("roles_absent","roles_absent|true"),("admin_deny","admin_deny|false|false"),("empty_ledgers","empty_ledgers|0|0|0"),
       ("old_canonical_guards_unchanged",before)):
        check("verifier_ledger_"+label,want in lines)
    check("verifier_ledger_rollback_removes_objects",sql(m.ADMIN,"SELECT (to_regclass('snapshot_v1.current115_verified_enrollment_pin') IS NULL AND to_regclass('snapshot_v1.current115_verified_enrollment_decision') IS NULL AND to_regclass('snapshot_v1.current115_consumed_enrollment_decision') IS NULL AND to_regprocedure('snapshot_v1.current115_record_verified_enrollment(bytea,bytea)') IS NULL AND to_regprocedure('snapshot_v1.current115_enroll_verified_a01(text)') IS NULL)::text")=="true")
    check("verifier_ledger_rollback_canonical_zero",sql(m.ADMIN,"SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding)||'|'||(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable)||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)||'|'||(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0|0|0|0")
    check("verifier_ledger_rollback_exact_pins",sql(m.ADMIN,query)==before)
    print("DORMANT_CURRENT115_VERIFIER_LEDGER_PRIVATE",sorted(x for x in lines if "|" in x),flush=True)
    print("DORMANT_CURRENT115_VERIFIER_LEDGER_ROLLBACK",before,"CANONICAL_ROWS_ZERO",flush=True)
if __name__=="__main__":
    assert os.geteuid()==0 and os.getenv("SMARTON_CURRENT115_VERIFIER_LEDGER_FIXTURE_ONLY")=="yes"
    exact(HARNESS);exact(PROPOSAL)
    main(after_install)
