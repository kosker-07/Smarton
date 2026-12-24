import unittest
from dataclasses import replace
from datetime import date
from unittest.mock import Mock
from internal.budget.report import ReportScope, BudgetReportRepository, BudgetReadUnavailable, project, valid_scope

class BudgetReportTests(unittest.TestCase):
    def setUp(self):
        self.scope=ReportScope("tenant","viewer","grant",1,"operating",date(2026,12,1),"USD")
    def test_valid_zero_and_unknown_subset(self):
        self.assertEqual(project(self.scope,(0,0,0,0,0,0))["availableMinor"],0)
        self.assertEqual(project(self.scope,(100,17,3,7,1,80)),dict(schemaVersion=1,kind="operating",
          periodStart="2026-12-01",currency="USD",unit="minor_currency_unit",capMinor=100,heldMinor=17,
          settledMinor=3,unknownHeldMinor=7,unknownHoldCount=1,availableMinor=80))
    def test_invalid_projections_never_return_zero(self):
        for row in [(2**53,0,0,0,0,2**53),(10,7,4,0,0,0),(10,3,0,4,1,7),
                    (10,3,0,1,2,7),(10,3,0,0,1,7),(10,3,0,1,0,7),(True,0,0,0,0,1)]:
            with self.assertRaises(BudgetReadUnavailable):project(self.scope,row)
    def test_exact_known_currency_month_and_generation(self):
        for bad in (replace(self.scope,currency="JPY"),replace(self.scope,currency="KWD"),replace(self.scope,currency="ZZZ"),
                    replace(self.scope,generation=True),replace(self.scope,period=date(2026,12,2))):
            self.assertFalse(valid_scope(bad))
    def test_disabled_and_wrong_scope_no_database(self):
        conn=Mock()
        self.assertIsNone(BudgetReportRepository(conn,self.scope,expected_database="pg").read(self.scope))
        self.assertIsNone(BudgetReportRepository(conn,self.scope,expected_database="pg",fixture_mode=True).read(replace(self.scope,tenant="other")))
        conn.assert_not_called()
    def test_unconfirmed_database_sanitized(self):
        conn=Mock(side_effect=RuntimeError("private diagnostic"))
        with self.assertRaisesRegex(BudgetReadUnavailable,"^budget report unavailable$"):
            BudgetReportRepository(conn,self.scope,expected_database="pg",fixture_mode=True).read(self.scope)
