"""Disposable real PostgreSQL test for production-intended forward authority."""
import json
import os
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import w07_service_harness as pg
from psycopg import sql
from internal.db.migration_authority import migrate,MigrationBlocked,_PLAN

def main():
    pg.ROLES.update(queue_runtime="synthetic_queue_runtime",queue_reviewer="synthetic_queue_reviewer",session_issuer="synthetic_session_issuer",session_resolver="synthetic_session_resolver",session_revoker="synthetic_session_revoker")
    pg.ROLES.update(connector_reader="fixture_connector_reader",connector_seed="fixture_connector_seed",
                    connector_revoker="fixture_connector_revoker",connector_audit="fixture_connector_audit",
                    connector_audit_review="fixture_connector_audit_review")
    pg.ROLES.update({r:"synthetic_"+r for r in ("budget_runtime","budget_receipt_issuer","budget_reconciler","budget_audit_review")})
    pg.ROLES.update(oidc_challenge_runtime="synthetic_oidc_challenge_runtime")
    pg.ROLES.update({r:"synthetic_"+r for r in ("artifact_writer","artifact_evidence_writer","artifact_reviewer","artifact_reader","artifact_audit_review","recovery_operator","recovery_auditor")})
    pg.ROLES.update({r:"synthetic_"+r for r in ("role_attempt_runtime","role_attempt_fixture_seed","role_attempt_revoker","role_attempt_audit_review","budget_report_reader","budget_read_fixture_seed","budget_read_revoker","production_grant_issuer","production_provider_approver","production_provider_revoker","production_usage_reviewer")})
    pg.ROLES.update({r:"composite_fixture_"+r for r in ("ga4_binding_approver","ga4_observation_writer","ga4_strategy_reader","browser_session_runtime","vault_writer","vault_admin_issuer","vault_admin_revoker","vault_audit_reviewer","owner_spend_approver","tenant_onboarding_issuer","tenant_onboarding_revoker","tenant_onboarding_runtime","tenant_onboarding_auditor")})
    pg.ensure_roles_and_database()
    checks=[]
    def expect(name,actual,expected):
        if actual!=expected: raise AssertionError(name)
        checks.append(name)
    def owner():
        return pg.connect("snapshot_owner",pg.ROLES["snapshot_owner"])
    def denied(name,conn,reason,db=pg.DB):
        try:
            migrate(conn,expected_database=db)
        except MigrationBlocked as error:
            expect(name,str(error),reason)
        else:
            raise AssertionError(name)
    # Atomic failure: only this disposable DB/roles belong to the CI service.
    # Trigger an actual mid-chain SQL failure without removing a required
    # role (the authority rejects missing roles before executing any DDL).
    with pg.admin_connect(pg.DB) as admin:
        admin.execute("""CREATE FUNCTION public.w07_abort_fixture() RETURNS event_trigger LANGUAGE plpgsql AS
          $$ BEGIN RAISE EXCEPTION 'synthetic rollback'; END; $$""")
        admin.execute("CREATE EVENT TRIGGER w07_fail_fixture ON ddl_command_end WHEN TAG IN ('CREATE POLICY') EXECUTE FUNCTION public.w07_abort_fixture()")
    try:
        with owner() as conn:
            denied("injected_ddl_failure_rolls_back",conn,"migration_transaction")
        with pg.admin_connect(pg.DB) as admin:
            expect("rollback_no_canonical_schema",admin.execute(
                "SELECT to_regnamespace('snapshot_v1') IS NULL").fetchone()[0],True)
    finally:
        with pg.admin_connect(pg.DB) as admin:
            admin.execute("DROP EVENT TRIGGER w07_fail_fixture")
            admin.execute("DROP FUNCTION public.w07_abort_fixture()")

    with owner() as conn:
        conn.execute("CREATE TEMP TABLE fixture_shadow(x int)")
        conn.commit()
        denied("dirty_owner_session",conn,"session_temp_schema")
    with owner() as conn: denied("wrong_database",conn,"database_or_role",db="wrong-disposable-db")
    with pg.connect("snapshot_reader",pg.ROLES["snapshot_reader"]) as conn:
        denied("runtime_role_cannot_migrate",conn,"database_or_role")
    with owner() as conn:
        first=migrate(conn,expected_database=pg.DB)
        expect("first_forward",first["applied"],[v for v,_,_ in _PLAN])
    with owner() as conn:
        second=migrate(conn,expected_database=pg.DB)
        expect("idempotent",second["applied"],[])
        expect("current_versions",second["current"],first["current"])
    pg.seed()
    # Existing customer-like fixture survives blocked legacy and ledger drift.
    with owner() as conn:
        conn.execute("CREATE SCHEMA smarton")
    with owner() as conn: denied("competing_schema_denied",conn,"competing_schema")
    with owner() as conn:
        conn.execute("DROP SCHEMA smarton")  # disposable empty test schema only
        conn.execute("UPDATE snapshot_v1.schema_migrations SET sha256=%s WHERE version=%s",("0"*64,_PLAN[0][0]))
    with owner() as conn: denied("tampered_history_denied",conn,"migration_history")
    with owner() as conn:
        conn.execute("UPDATE snapshot_v1.schema_migrations SET sha256=%s WHERE version=%s",(_PLAN[0][2],_PLAN[0][0]))
        conn.execute("ALTER TABLE snapshot_v1.snapshot NO FORCE ROW LEVEL SECURITY")
    with owner() as conn: denied("rls_drift_denied",conn,"schema_drift")
    with owner() as conn:
        conn.execute("ALTER TABLE snapshot_v1.snapshot FORCE ROW LEVEL SECURITY")
    with owner() as conn:
        conn.execute("DROP POLICY revoke_grant_write ON snapshot_v1.read_grant")
    with owner() as conn: denied("policy_drift_denied",conn,"policy_drift")
    with owner() as conn:
        conn.execute("""CREATE POLICY revoke_grant_write ON snapshot_v1.read_grant
        FOR UPDATE TO snapshot_revoke USING (tenant_id = nullif(current_setting('smarton.tenant',true),'') AND active)
        WITH CHECK (tenant_id = nullif(current_setting('smarton.tenant',true),'') AND NOT active)""")
    with owner() as conn:
        conn.execute("ALTER POLICY revoke_grant_write ON snapshot_v1.read_grant USING (false)")
    with owner() as conn: denied("same_name_policy_drift",conn,"catalog_fingerprint")
    with owner() as conn:
        conn.execute("ALTER POLICY revoke_grant_write ON snapshot_v1.read_grant USING (tenant_id = nullif(current_setting('smarton.tenant',true),'') AND active)")
    with owner() as conn:
        conn.execute("GRANT SELECT ON snapshot_v1.snapshot TO PUBLIC")
    with owner() as conn: denied("public_grant_drift",conn,"catalog_fingerprint")
    with owner() as conn: conn.execute("REVOKE SELECT ON snapshot_v1.snapshot FROM PUBLIC")
    with pg.admin_connect() as admin: admin.execute("ALTER ROLE snapshot_reader BYPASSRLS")
    try:
        with owner() as conn: denied("runtime_bypass_drift",conn,"runtime_role_drift")
    finally:
        with pg.admin_connect() as admin: admin.execute("ALTER ROLE snapshot_reader NOBYPASSRLS")
    # Untracked schema is not auto-adopted. Rename ledger in disposable DB,
    # confirm migration refuses, then restore it intact.
    with owner() as conn:
        conn.execute("ALTER TABLE snapshot_v1.schema_migrations RENAME TO schema_migrations_fixture")
    with owner() as conn: denied("untracked_schema_denied",conn,"untracked_schema")
    with owner() as conn:
        conn.execute("ALTER TABLE snapshot_v1.schema_migrations_fixture RENAME TO schema_migrations")
    with owner() as conn:
        expect("final_idempotent",migrate(conn,expected_database=pg.DB)["applied"],[])
    with pg.connect("snapshot_reader",pg.ROLES["snapshot_reader"]) as reader:
        with reader.transaction():
            pg.bind(reader,"Lale")
            expect("fixture_preserved",reader.execute(
              "SELECT total FROM snapshot_v1.snapshot WHERE tenant_id=%s AND name=%s",("Lale","özet")).fetchall(),[(12,)])
    print(json.dumps({"candidate":os.environ.get("PR_CANDIDATE"),"passed":len(checks),
                      "failed":[],"checks":checks},sort_keys=True))

if __name__=="__main__":
    main()
