import unittest
from unittest.mock import patch
from internal.db.migration_authority import _read_plan,_PLAN,MigrationBlocked,migrate

class PlanTest(unittest.TestCase):
    def test_pinned_forward_only(self):
        plan=_read_plan();self.assertEqual(len(plan),3)
        self.assertEqual([v for v,_,_ in plan],["002_snapshot_v1","003_snapshot_revocation","004_snapshot_queue"])
        self.assertFalse(any("DROP SCHEMA" in sql for _,_,sql in plan))
        self.assertTrue(all("\nBEGIN;\n" not in sql and "\nCOMMIT;\n" not in sql for _,_,sql in plan))
    def test_tampered_pin_denied(self):
        bad=list(_PLAN);v,name,_=bad[0];bad[0]=(v,name,"0"*64)
        with patch("internal.db.migration_authority._PLAN",tuple(bad)):
            with self.assertRaisesRegex(MigrationBlocked,"^migration_pin$"):_read_plan()
    def test_blank_database_denied_before_any_db_io(self):
        with self.assertRaisesRegex(MigrationBlocked,"^database$"):migrate(None,expected_database="")
