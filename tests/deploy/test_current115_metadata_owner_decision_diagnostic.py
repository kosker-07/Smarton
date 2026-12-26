"""Read-only owner diagnostic source and dormant PG16 syntax preflight.
No current scope, owner actor login, business decision, claim or approval.
"""
import ast,json,os,re,sys,time,unittest
from pathlib import Path
import psycopg
from tests.deploy import current115_metadata_owner_decision_diagnostic as d
from tests.postgres import current115_metadata_review_ui_positive_hook as hook
ROOT=Path(__file__).resolve().parents[2]
class DiagnosticSource(unittest.TestCase):
    def test_strict_redaction_and_timing_bounds(self):
        good={k:-1 if k in d.TIME_KEYS else False for k in d.ROOT_KEYS}
        self.assertEqual(d.safe_result(good,d.ROOT_KEYS),good)
        for bad in [dict(good,raw="do-not-print"),dict(good,scope_remaining_seconds=3601),dict(good,root_peer="private"),dict(good,root_peer=1),dict(good,lease_remaining_seconds=True)]:
            self.assertIsNone(d.safe_result(bad,d.ROOT_KEYS))
        self.assertIsNone(d.safe_result({},d.ROOT_KEYS))
        self.assertEqual(d.safe_result({k:False for k in d.OWNER_KEYS},d.OWNER_KEYS),{k:False for k in d.OWNER_KEYS})
    def test_diagnostic_only_before_exact_original_rpc(self):
        body=Path(hook.__file__).read_text()
        i=body.index('report_owner_witness(panel,c,approved=approved')
        j=body.index('need(c.execute("SELECT current115_metadata_owner_v1.record_owner_decision',i)
        self.assertLess(i,j)
        self.assertIn('to_timestamp(%s))",\n            (s,native_request,j,intent.commitment_sha256,v["manifest_sha"],v["native_approval_sha"],v["scratch_identity_commitment_sha"],proposed_reviewer,proposed_broker,v["requested_review_until"])).fetchone()==(True,))',body)
        self.assertIn("SET TRANSACTION READ ONLY",Path(d.__file__).read_text())
        self.assertIn("owner_connection.rollback()",Path(d.__file__).read_text())
        self.assertIn('"definer_rls_row_visibility_proven":False',Path(d.__file__).read_text())
        self.assertEqual(hook.REVIEWED_UI_ACTIVATION_PINS,())
        self.assertNotIn("SELECT current115_metadata_owner_v1.owner_scope(",d.ROOT_SQL)
        self.assertNotIn("SELECT current115_metadata_owner_v1.record_owner_decision(",d.ROOT_SQL)
        self.assertEqual(d.ROOT_SQL.count("%s"),16)
def dormant_actual(root,project,db,sql,dc,creds,profile,check):
    # Existing independently reviewed installer+four dormant SQL and exact
    # old catalog equality probe; no positive role/scope activation.
    import current115_reviewer_pg_driver_preflight_ci as p
    from customer_prospective115_host_compose_ci import cmd
    p.catalog_probe(root,project,db,sql,dc,creds,profile,check)
    from tests.deploy.current115_metadata_owner_policy_version_probe import inspect as corrected_policy_probe
    corrected_policy_probe(sql,"smarton_admin",check)
    info=json.loads(cmd("docker","inspect",db))[0]
    mounts=[m for m in info["Mounts"] if m["Destination"]=="/var/run/postgresql" and m["Type"]=="volume" and m["Name"].startswith(project+"_")]
    assert len(mounts)==1;socketdir=Path(mounts[0]["Source"])
    ident=cmd("docker","exec","-u","postgres",db,"sh","-ec",'cat "$PGDATA/pg_ident.conf"')
    assert ident==b"prospective_schema postgres smarton_admin\n"
    def set_ident(data):
        cmd("docker","exec","-i","-u","postgres",db,"sh","-ec",'cat > "$PGDATA/pg_ident.conf"',data=data)
        cmd("docker","exec","-u","postgres",db,"pg_ctl","reload","-D","/var/lib/postgresql/data/pgdata")
    try:
        set_ident(ident+b"prospective_schema root smarton_admin\n")
        Panel=p.actual_panel(p.generated_claim());panel=Panel.__new__(Panel);panel.socketdir=socketdir;panel.local_actor="smarton_admin"
        for _ in range(40):
            try:
                with panel.admin_connect("smarton") as c:
                    assert c.execute("SELECT session_user,current_user,inet_client_addr() IS NULL").fetchone()==("smarton_admin","smarton_admin",True)
                break
            except psycopg.OperationalError:time.sleep(.15)
        else:raise AssertionError("dormant root peer not ready")
        # Deliberately absent namespace values, not a candidate/approval or
        # operator record. Execute only fixed diagnostic SELECT under READ ONLY.
        absent=("absent-tenant","absent-subject","1"*48,"2"*48,"absent-worker","absent-owner","absent-operator","absent-reviewer","absent-broker","a"*64,"b"*64,"c"*64,"d"*64,"e"*64,1,1)
        actual_columns=panel.admin("SELECT attname,atttypid=\'integer\'::regtype,attnotnull FROM pg_attribute WHERE attrelid=\'snapshot_v1.customer_strategy_manifest\'::regclass AND attnum>0 AND NOT attisdropped ORDER BY attnum")
        check("owner_diag_actual_manifest_run_policy_and_limit_integer_notnull",("run_policy_version",True,True) in actual_columns and ("limit_version",True,True) in actual_columns and not any(x[0]=="policy_version" for x in actual_columns))
        print(json.dumps({"actual_manifest_catalog_column_names":[x[0] for x in actual_columns],"run_policy_version_integer_notnull":True,"legacy_policy_version_absent":True}),flush=True)
        # Expose only bounded parser SQLSTATE/type or schema-key mismatch in
        # this absent-scope test, never actual data, query args or error text.
        with panel.admin_connect("smarton") as c:
            c.execute("SET TRANSACTION READ ONLY")
            c.execute("SET LOCAL statement_timeout = '1200ms'")
            try:raw=c.execute(d.ROOT_SQL,absent).fetchone()[0]
            except psycopg.Error as exc:
                print(json.dumps({"dormant_owner_diag_sqlstate":exc.sqlstate,"exception_type":type(exc).__name__,"fixed_statement_position":exc.diag.statement_position or "", "static_identifier":next((name for name in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*\b",d.ROOT_SQL) if name in (exc.diag.message_primary or "") ),"unclassified")}),flush=True)
                raise AssertionError("dormant diagnostic SQL parse/execute failed") from None
            c.rollback()
        if d.safe_result(raw,d.ROOT_KEYS) is None:
            print(json.dumps({"dormant_owner_diag_unknown_keys":sorted(set(raw)-d.ROOT_KEYS),"missing_keys":sorted(d.ROOT_KEYS-set(raw)),"type_mismatch":[k for k in d.ROOT_KEYS if k in raw and type(raw[k]) is not (int if k in d.TIME_KEYS else bool)]}),flush=True)
        witness=d.root_witness(panel,absent)
        check("owner_diag_actual_source_corrected_policy_column",witness is not None and witness["owner_scope_exact_corrected_policy_predicate"] is True and witness["owner_scope_references_missing_policy_column"] is False and witness["owner_scope_references_missing_limit_column"] is False and witness["manifest_legacy_policy_column_absent"] is True and witness["manifest_actual_run_policy_column_present"] is True and witness["canonical_writer_version_mapping"] is True)
        columns=panel.admin("SELECT attname FROM pg_attribute WHERE attrelid=\'snapshot_v1.customer_strategy_manifest\'::regclass AND attnum>0 AND NOT attisdropped ORDER BY attnum")
        print(json.dumps({"actual_manifest_catalog_column_names":[r[0] for r in columns],"owner_scope_missing_policy_column":witness["owner_scope_references_missing_policy_column"],"owner_scope_missing_limit_column":witness["owner_scope_references_missing_limit_column"],"recovery_gate_contains_row_lock":witness["recovery_gate_contains_row_lock"]}),flush=True)
        check("owner_diag_actual_readonly_query_empty_scope",witness is not None and witness["root_peer"] is True and witness["scope_exact"] is False and witness["scope_live"] is False and witness["queue_running_generation_owner"] is False and witness["owner_insert_no_conflict"] is True)
        # Actual PostgreSQL parsing/shape of owner-session query, but called
        # as root intentionally; no impersonation or login of application role.
        with panel.admin_connect("smarton") as c:
            c.execute("SET TRANSACTION READ ONLY")
            row=c.execute(d.OWNER_SQL).fetchone()
            verdict=d.safe_result(row[0],d.OWNER_KEYS)
            check("owner_diag_owner_query_shape_actual_root_not_owner",verdict is not None and verdict["actual_owner_session"] is False and verdict["actual_owner_tls"] is False)
            c.rollback()
        check("owner_diag_no_scope_role_decision_or_epoch",panel.admin("""SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL,
          (SELECT count(*) FROM current115_metadata_review_scope_v1.approved_scope),
          (SELECT count(*) FROM current115_metadata_owner_v1.owner_decision),
          (SELECT count(*) FROM current115_metadata_admission_v1.review_decision),
          (SELECT count(*) FROM current115_metadata_admission_v1.enrollment),
          (SELECT count(*) FROM snapshot_v1.role_attempt),
          (SELECT count(*) FROM snapshot_v1.production_dispatch),
          (SELECT count(*) FROM snapshot_v1.production_usage_receipt)""")==[(True,0,0,0,0,0,0,0)])
        print("ACTUAL_DORMANT_PG16_OWNER_DIAGNOSTIC_SQL_READONLY_NO_SCOPE_OR_AUTHORITY",flush=True)
    finally:
        set_ident(ident)
        assert cmd("docker","exec","-u","postgres",db,"sh","-ec",'cat "$PGDATA/pg_ident.conf"')==ident
        check("owner_diag_original_peer_map_restored",True)
if __name__=="__main__":
    if "--actual-dormant" in sys.argv:
        assert os.geteuid()==0 and os.environ.get("SMARTON_OWNER_DIAGNOSTIC_DORMANT_ONLY")=="yes"
        from customer_prospective115_host_compose_ci import main
        main(dormant_actual)
    else:unittest.main(verbosity=2)
