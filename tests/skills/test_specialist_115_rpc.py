"""Review-only specialist 115 repository routing; not a positive database test."""
import unittest
from unittest.mock import patch
from internal.skills.role_execution import ExecutionKey
from internal.skills.role_attempts import RoleAttemptRepository, AttemptUnavailable, _SQL_CURRENT, _SQL_CLAIM, _SQL_AUDIT, _SQL_FINISH
from internal.runtime.openai_specialist_115_role_attempts import Specialist115RoleAttemptRepository
from internal.runtime.openai_specialist_canonical_current import SpecialistCanonicalCurrent

def forbidden(*args): raise AssertionError("must not access DB in route tests")

class Isolated115AdapterTests(unittest.TestCase):
    def key(self, role="A07", prefix="sp1-"):
        return ExecutionKey("fixture-tenant","fixture-subject",prefix+"a"*48+"-"+role,"fixture-worker",1)
    def repo(self, key=None, enabled=False):
        return Specialist115RoleAttemptRepository(forbidden, key or self.key(), forbidden,
                    expected_database="smarton", enabled=enabled)
    def test_only_eight_valid_job_keys(self):
        for role in ("A03","A06","A07","A08","A09","A10","A11","A12"):
            self.assertIsInstance(self.repo(self.key(role)),Specialist115RoleAttemptRepository)
        for key in (self.key("A01"),self.key("GM"),self.key(prefix="legacy-")):
            with self.assertRaises(ValueError):self.repo(key)
    def test_runtime_fixed_rpc_remapping_only(self):
        r=self.repo(enabled=True)
        for old in (_SQL_CURRENT,_SQL_AUDIT,_SQL_CLAIM,_SQL_FINISH):
            with patch.object(RoleAttemptRepository,"_run",return_value=[]) as spy:
                self.assertEqual(r._run(old,()),[])
                spy.assert_called_once_with(old.replace("snapshot_v1.","snapshot_v1.specialist_",1),())
    def test_legacy_dispatch_cipher_unknown_sql_denied_before_db(self):
        r=self.repo(enabled=True)
        for sql in ("SELECT * FROM snapshot_v1.consume_production_dispatch(...)",
                    "SELECT * FROM snapshot_v1.reverify_production_dispatch(...)",
                    "SELECT * FROM snapshot_v1.resolve_customer_key_cipher(...)",
                    "SELECT * FROM snapshot_v1.specialist_unknown(...)"):
            with patch.object(RoleAttemptRepository,"_run") as spy, self.assertRaises(AttemptUnavailable):
                r._run(sql,())
            spy.assert_not_called()
    def test_disabled_corrected_current_no_db(self):
        r=SpecialistCanonicalCurrent(forbidden,self.key(),forbidden,expected_database="smarton",profile="corrected-115-review")
        self.assertIsInstance(r._repository,Specialist115RoleAttemptRepository)
        self.assertIsNone(r.candidate(manifest=b"",content={},evidence=forbidden))
    def test_legacy_default_unchanged_and_new_profile_db_exact(self):
        r=SpecialistCanonicalCurrent(forbidden,self.key(),forbidden,expected_database="smarton_strategy_fixture")
        self.assertIs(type(r._repository),RoleAttemptRepository)
        with self.assertRaises(ValueError):
            SpecialistCanonicalCurrent(forbidden,self.key(),forbidden,expected_database="smarton_strategy_fixture",profile="corrected-115-review")
        with self.assertRaises(ValueError):
            SpecialistCanonicalCurrent(forbidden,self.key(),forbidden,expected_database="smarton",profile="other")
