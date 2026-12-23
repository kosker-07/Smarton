import unittest
from unittest.mock import patch
from internal.db.migration_authority import _read_plan,_PLAN,MigrationBlocked,migrate

class PlanTest(unittest.TestCase):
    def test_pinned_forward_only(self):
        plan=_read_plan();self.assertEqual(len(plan),17)
        self.assertEqual([v for v,_,_ in plan],["002_snapshot_v1","003_snapshot_revocation","004_snapshot_queue","005_customer_session","006_connector_aggregate","007_budget_authority","008_oidc_challenge","009_artifact_receipts","010_session_digest_revoke","011_recovery_quarantine","012_role_attempt_authority","013_budget_read_authority","014_production_provider_authority","015_ga4_observation","016_browser_session_generation","017_customer_api_vault","018_tenant_onboarding"])
        self.assertFalse(any("DROP SCHEMA" in sql for _,_,sql in plan))
        self.assertTrue(all("\nBEGIN;\n" not in sql and "\nCOMMIT;\n" not in sql for _,_,sql in plan))
    def test_queue_ddl_qualified_with_catalog_first(self):
        import re
        sql=next(sql for version,_,sql in _read_plan() if version=="004_snapshot_queue")
        self.assertIn("SET LOCAL search_path = pg_catalog, snapshot_v1;",sql)
        self.assertEqual(re.findall(r"(?m)^CREATE TABLE ([\w.]+)",sql),
            ["snapshot_v1.queue_grant","snapshot_v1.queue_job","snapshot_v1.queue_event"])
        self.assertNotRegex(sql,r"\b(?:REFERENCES|ON|ALTER TABLE) (?:membership|queue_job|queue_event|queue_grant)\b")
        self.assertNotRegex(sql,r"(?<![.\w])label\b")
    def test_session_no_custom_guc_set_clause(self):
        sql=next(sql for version,_,sql in _read_plan() if version=="005_customer_session")
        self.assertNotRegex(sql,r"(?i)\bSET\s+smarton\.")
        self.assertEqual(sql.count("SET search_path=pg_catalog,pg_temp"),3)
        self.assertIn("previous_digest := current_setting",sql)
        self.assertIn("set_config('smarton.session_digest',coalesce(previous_digest,''),true)",sql)
        self.assertIn("session_user='session_resolver' AND encode(token_digest",sql)
    def test_digest_revoke_forward_not_old_pin_mutation(self):
        sql=next(sql for version,_,sql in _read_plan() if version=="010_session_digest_revoke")
        self.assertIn("revoke_customer_session_by_digest(d bytea)",sql)
        self.assertIn("session_user<>'session_revoker'",sql)
        self.assertNotIn("RETURN FOUND",sql)
        self.assertNotIn("snapshot_v1.membership",sql)
        self.assertIn("REVOKE ALL ON FUNCTION",sql)
    def test_recovery_gate_has_no_reopen(self):
        sql=next(sql for version,_,sql in _read_plan() if version=="011_recovery_quarantine")
        self.assertIn("FOR SHARE",sql)
        self.assertIn("FOR UPDATE",sql)
        self.assertIn("WHERE revoked_at IS NULL",sql)
        self.assertIn("recovery_queue_update_gate",sql)
        self.assertIn("recovery_queue_event_gate",sql)
        self.assertNotIn("SET state='OPEN'",sql)
    def test_tampered_pin_denied(self):
        bad=list(_PLAN);v,name,_=bad[0];bad[0]=(v,name,"0"*64)
        with patch("internal.db.migration_authority._PLAN",tuple(bad)):
            with self.assertRaisesRegex(MigrationBlocked,"^migration_pin$"):_read_plan()
    def test_blank_database_denied_before_any_db_io(self):
        with self.assertRaisesRegex(MigrationBlocked,"^database$"):migrate(None,expected_database="")
