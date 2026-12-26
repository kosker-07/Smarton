"""Exact current115 *catalog* enrollment policy delta measurement, fixture only.

No decision/attempt population, grants, callable enrollment, provider, dispatch,
or product runtime. Fresh 115 installer callback uses transaction rollback.
"""
from hashlib import sha1
from pathlib import Path
import os,sys
from customer_prospective115_host_compose_ci import main,ROOT

HARNESS="tests/deploy/customer_prospective115_host_compose_ci.py"
HARNESS_BLOB="c0c939435354e711cdde74543ca5be6b4f8734bd"

def check_exact_source():
    raw=(ROOT/HARNESS).read_bytes()
    assert sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==HARNESS_BLOB
    assert os.geteuid()==0
    assert os.getenv("SMARTON_CURRENT115_ENROLLMENT_CATALOG_FIXTURE_ONLY")=="yes"

def after_install(root,project,db,sql,dc,creds,profile,check):
    # Deliberately do not inspect or use generated credential argument.
    m=profile.core
    check("enrollment_catalog_exact_schema_only_fixture",sql(m.ADMIN,"SELECT current_database()||'|'||current_setting('listen_addresses')")=="smarton|")
    query="""SELECT snapshot_v1.broker_wire_catalog_fingerprint()||'|'||
      snapshot_v1.broker_wire_prereqs()::text||'|'||snapshot_v1.managed_a01_response_prereqs()::text||'|'||
      encode(sha256(convert_to((SELECT prosrc FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.broker_wire_prereqs()')),'UTF8')),'hex')||'|'||
      encode(sha256(convert_to((SELECT prosrc FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.managed_a01_response_prereqs()')),'UTF8')),'hex')"""
    before=sql(m.ADMIN,query)
    pieces=before.split("|")
    check("enrollment_catalog_before_exact_existing_guards",len(pieces)==5 and pieces[1:3]==["true","true"] and all(len(pieces[i])==64 for i in (0,3,4)))
    check("enrollment_catalog_before_empty_broker_dispatch_usage",sql(m.ADMIN,"SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding)||'|'||(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable)||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)||'|'||(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0|0|0|0")
    # This is not executable enrollment authority. The decision table has no
    # writer/grants/rows and the candidate principal is NOLOGIN, no membership.
    # Preserve the real policy and append only a role-restricted empty-table
    # candidate branch to quantify the canonical fingerprint/guard impact.
    result=sql(m.ADMIN,"""BEGIN;
      CREATE ROLE current115_fixture_enrollment_candidate NOLOGIN NOINHERIT;
      SET LOCAL ROLE snapshot_owner;
      CREATE TABLE snapshot_v1.current115_fixture_enrollment_decision(
       decision_sha text PRIMARY KEY CHECK(decision_sha~'^[a-f0-9]{64}$'),
       tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
       job_id snapshot_v1.label NOT NULL,broker_actor snapshot_v1.label NOT NULL,
       launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),
       expires_at timestamptz NOT NULL,UNIQUE(tenant_id,subject,job_id));
      REVOKE ALL ON snapshot_v1.current115_fixture_enrollment_decision FROM PUBLIC;
      ALTER TABLE snapshot_v1.current115_fixture_enrollment_decision ENABLE ROW LEVEL SECURITY;
      ALTER TABLE snapshot_v1.current115_fixture_enrollment_decision FORCE ROW LEVEL SECURITY;
      CREATE POLICY fixture_enrollment_binding_delta ON snapshot_v1.manifest_broker_binding
       FOR INSERT TO snapshot_owner WITH CHECK(session_user='current115_fixture_enrollment_candidate'
       AND stage='A01' AND epoch=1 AND EXISTS(SELECT 1 FROM snapshot_v1.current115_fixture_enrollment_decision d
       WHERE (d.tenant_id,d.subject,d.job_id,d.broker_actor)=(manifest_broker_binding.tenant_id,manifest_broker_binding.subject,manifest_broker_binding.job_id,manifest_broker_binding.broker_actor)
       AND d.expires_at>clock_timestamp()));
      CREATE POLICY fixture_enrollment_send_delta ON snapshot_v1.manifest_broker_send_enable
       FOR INSERT TO snapshot_owner WITH CHECK(session_user='current115_fixture_enrollment_candidate'
       AND stage='A01' AND epoch=1 AND EXISTS(SELECT 1 FROM snapshot_v1.current115_fixture_enrollment_decision d
       WHERE (d.tenant_id,d.subject,d.job_id,d.launch_sha,d.expires_at)=(manifest_broker_send_enable.tenant_id,manifest_broker_send_enable.subject,manifest_broker_send_enable.job_id,manifest_broker_send_enable.launch_sha,manifest_broker_send_enable.expires_at)
       AND d.expires_at>clock_timestamp()));
      RESET ROLE;
      """+query+""";
      SELECT 'candidate_no_access|'||(SELECT (NOT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls)::text FROM pg_roles WHERE rolname='current115_fixture_enrollment_candidate')||'|'||
      (NOT has_table_privilege('current115_fixture_enrollment_candidate','snapshot_v1.manifest_broker_send_enable','INSERT'))::text||'|'||
      (NOT has_table_privilege('current115_fixture_enrollment_candidate','snapshot_v1.current115_fixture_enrollment_decision','INSERT'))::text||'|'||
      (NOT has_table_privilege('current115_fixture_enrollment_candidate','snapshot_v1.manifest_broker_binding','INSERT'))::text||'|'||
      (NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=to_regrole('current115_fixture_enrollment_candidate') OR roleid=to_regrole('current115_fixture_enrollment_candidate')))::text||'|'||
      (NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relkind IN ('r','p','v','m','f')
      AND (has_any_column_privilege('current115_fixture_enrollment_candidate',c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege('current115_fixture_enrollment_candidate',c.oid,'DELETE,TRUNCATE,TRIGGER'))))::text;
      ROLLBACK;""")
    after_rows=[l for l in result.splitlines() if l.count("|")==4]
    check("enrollment_catalog_actual_delta_result",len(after_rows)==1)
    delta=after_rows[0].split("|")
    check("enrollment_catalog_existing_wire_and_response_fail_closed",len(delta)==5 and delta[0]!=pieces[0] and delta[1:3]==["false","false"] and delta[3:]==pieces[3:])
    check("enrollment_catalog_candidate_no_access","candidate_no_access|true|true|true|true|true|true" in result.splitlines())
    check("enrollment_catalog_rollback_exact_old_pins",sql(m.ADMIN,query)==before)
    check("enrollment_catalog_rollback_no_candidate",sql(m.ADMIN,"SELECT (to_regrole('current115_fixture_enrollment_candidate') IS NULL AND to_regclass('snapshot_v1.current115_fixture_enrollment_decision') IS NULL)::text")=="true")
    check("enrollment_catalog_rollback_zero_broker_dispatch_usage",sql(m.ADMIN,"SELECT (SELECT count(*) FROM snapshot_v1.manifest_broker_binding)||'|'||(SELECT count(*) FROM snapshot_v1.manifest_broker_send_enable)||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)||'|'||(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0|0|0|0")
    print("EXACT_CURRENT115_CATALOG_BEFORE",before,flush=True)
    print("EXACT_CURRENT115_CATALOG_CANDIDATE",after_rows[0],flush=True)
    print("EXACT_CURRENT115_CATALOG_ROLLBACK",before,flush=True)

if __name__=="__main__":
    check_exact_source()
    main(after_install)
