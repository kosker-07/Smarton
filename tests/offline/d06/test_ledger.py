import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

from internal.budget.ledger import Balance, balance, initialize, reserve, settle


PROOF = dict(approval='mock-review', evidence='mock-report', current=True)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir='tests/offline/d06')
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'fixture.db'
        self.db = self.connect()

    def connect(self):
        db = sqlite3.connect(self.path)
        self.addCleanup(db.close)
        return db

    def test_zero_ads_cannot_borrow_operating_cent(self):
        initialize(self.db, 'O1-A0', 'M1', operating=Balance(100, 60, 20))
        self.assertEqual(reserve(self.db, 'operating', 'O1', 19), 'RESERVE')
        self.assertEqual(reserve(self.db, 'ads', 'A0', 1, **PROOF), 'DENY')
        self.assertEqual(balance(self.db, 'ads'), Balance(0))
        self.assertEqual(balance(self.db, 'operating'), Balance(100, 60, 39))
        self.assertEqual(self.db.execute('''SELECT scenario, period, currency, kind,
            request, approval, evidence, reason, held_before, held_after
            FROM audit JOIN budgets USING(kind) ORDER BY sequence''').fetchall(), [
            ('O1-A0', 'M1', 'USD', 'operating', 'O1', None, None, 'RESERVE', 20, 39),
            ('O1-A0', 'M1', 'USD', 'ads', 'A0', 'mock-review', 'mock-report', 'limit', 0, 0)])

    def test_t20_t36_malformed_references_are_audited_without_releasing_hold(self):
        initialize(self.db, 'A1', 'M1', ads=Balance(1))
        self.assertEqual(reserve(self.db, 'ads', ['A'], 1, **PROOF), 'DENY')
        self.assertEqual(reserve(self.db, 'ads', 'A', 1, approval={},
                                 evidence=[], current=True), 'DENY')
        self.assertEqual(reserve(self.db, 'ads', 'A', 1, **PROOF), 'RESERVE')
        self.assertEqual(settle(self.db, 'ads', 'A', {}, 0), 'DENY')
        self.assertEqual(balance(self.connect(), 'ads'), Balance(1, 0, 1))
        self.assertEqual(self.db.execute('''SELECT request, reason, held_after
            FROM audit ORDER BY sequence''').fetchall(), [
            (None, 'invalid_request', 0), ('A', 'missing_or_stale_proof', 0),
            ('A', 'RESERVE', 1), ('A', 'unknown_charge', 1)])

    def test_t36_only_integer_zero_can_clear_a_hold_as_free(self):
        initialize(self.db, 'O-zero', 'M1', operating=Balance(1))
        self.assertEqual(reserve(self.db, 'operating', 'job', 1), 'RESERVE')
        ambiguous = (None, False, 0.0, '0', 0.1)
        for amount in ambiguous:
            with self.subTest(amount=amount):
                self.assertEqual(settle(self.db, 'operating', 'job', 'final', amount), 'DENY')
        db = self.connect()
        self.assertEqual(balance(db, 'operating'), Balance(1, 0, 1))
        self.assertEqual(reserve(db, 'operating', 'fallback', 1), 'DENY')
        self.assertEqual(settle(db, 'operating', 'job', 'final', 0), 'SETTLE')
        self.assertEqual(balance(db, 'operating'), Balance(1))
        self.assertEqual(db.execute('''SELECT reason, amount, held_after FROM audit
            WHERE receipt='final' ORDER BY sequence''').fetchall(),
            [('unknown_charge', None, 1)] * len(ambiguous) + [('SETTLE', 0, 0)])

    def test_operating_over_by_one(self):
        initialize(self.db, 'O3', 'M1', operating=Balance(100, 60, 20))
        self.assertEqual(reserve(self.db, 'operating', 'O3', 21), 'DENY')
        self.assertEqual(balance(self.db, 'operating'), Balance(100, 60, 20))

    def test_ad_limits(self):
        for case, settled, amount in [('A2', 4999, 2), ('A3', 0, 5100)]:
            with self.subTest(case=case), closing(sqlite3.connect(':memory:')) as db:
                opening = Balance(5000, settled)
                initialize(db, case, 'M1', ads=opening)
                self.assertEqual(reserve(db, 'ads', case, amount, **PROOF), 'DENY')
                self.assertEqual(balance(db, 'ads'), opening)

    def test_invalid_prices(self):
        initialize(self.db, 'invalid', 'M1', operating=Balance(100))
        for price in (None, 0, -1, 0.5, True, '1', 2**63):
            with self.subTest(price=price):
                self.assertEqual(reserve(self.db, 'operating', 'invalid', price), 'DENY')
        self.assertEqual(balance(self.db, 'operating'), Balance(100))

    def test_stale_missing_or_stopped(self):
        initialize(self.db, 'A1', 'M1', ads=Balance(5000, 4999))
        for change in [dict(current=False), dict(approval=None), dict(evidence=None),
                       dict(stopped=True)]:
            with self.subTest(change=change):
                self.assertEqual(reserve(self.db, 'ads', 'A1', 1, **{**PROOF, **change}), 'DENY')
        self.assertEqual(balance(self.db, 'ads'), Balance(5000, 4999))

    def test_replays_with_room_under_cap(self):
        initialize(self.db, 'replays', 'M1', ads=Balance(100))
        self.assertEqual(reserve(self.db, 'ads', 'first', 1, **PROOF), 'RESERVE')
        self.assertEqual(reserve(self.db, 'ads', 'second', 1, **PROOF), 'DENY')
        for amount in (1, 2):
            fresh = dict(PROOF, approval='another-review')
            self.assertEqual(reserve(self.db, 'ads', 'first', amount, **fresh), 'DENY')
        self.assertEqual(balance(self.db, 'ads'), Balance(100, 0, 1))

    def test_t20_zero_charge_restores_capacity_but_not_approval(self):
        initialize(self.db, 'zero-final', 'M1', ads=Balance(1))
        self.assertEqual(reserve(self.db, 'ads', 'first', 1, **PROOF), 'RESERVE')
        self.assertEqual(settle(self.db, 'ads', 'first', 'zero-final', 0), 'SETTLE')
        self.db.close()

        db = self.connect()
        self.assertEqual(balance(db, 'ads'), Balance(1))
        fresh = dict(PROOF, approval='new-review')
        self.assertEqual(reserve(db, 'ads', 'second', 1, **PROOF), 'DENY')
        self.assertEqual(reserve(db, 'ads', 'first', 1, **fresh), 'DENY')
        self.assertEqual(reserve(db, 'ads', 'second', 1, **fresh), 'RESERVE')
        self.assertEqual(balance(db, 'ads'), Balance(1, 0, 1))
        self.assertEqual(db.execute('''SELECT reason, held_before, held_after
            FROM audit ORDER BY sequence''').fetchall(), [
            ('RESERVE', 0, 1), ('SETTLE', 1, 0), ('approval_replay', 0, 0),
            ('replay_or_conflict', 0, 0), ('RESERVE', 0, 1)])

    def test_race_for_last_cent(self):
        initialize(self.db, 'A1', 'M1', ads=Balance(5000, 4999))
        ready = Barrier(2, timeout=5)

        def attempt(key):
            with closing(sqlite3.connect(self.path)) as db:
                ready.wait()
                return reserve(db, 'ads', key, 1, **dict(PROOF, approval='review-' + key))

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(attempt, ['left', 'right']), ['RESERVE', 'DENY'])
        self.assertEqual(balance(self.db, 'ads'), Balance(5000, 4999, 1))
        self.assertEqual(self.db.execute('SELECT reason FROM audit ORDER BY sequence').fetchall(),
                         [('RESERVE',), ('limit',)])

    def test_t36_same_request_across_budgets_has_one_hold(self):
        initialize(self.db, 'cross-budget', 'M1', operating=Balance(1), ads=Balance(1))
        ready = Barrier(2, timeout=5)

        def attempt(kind):
            with closing(sqlite3.connect(self.path)) as db:
                ready.wait()
                proof = PROOF if kind == 'ads' else {}
                return reserve(db, kind, 'shared', 1, **proof)

        kinds = ['operating', 'ads']
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, kinds))
        self.assertCountEqual(results, ['RESERVE', 'DENY'])
        winner = kinds[results.index('RESERVE')]
        other = kinds[results.index('DENY')]
        self.assertEqual(settle(self.db, other, 'shared', 'final', 0), 'DENY')
        self.assertEqual(balance(self.db, winner), Balance(1, 0, 1))
        self.assertEqual(balance(self.db, other), Balance(1))
        self.assertEqual(settle(self.db, winner, 'shared', 'final', 0), 'SETTLE')
        self.assertEqual(self.db.execute('SELECT kind, reason FROM audit ORDER BY sequence').fetchall(),
                         [(winner, 'RESERVE'), (other, 'replay_or_conflict'),
                          (other, 'no_open_hold'), (winner, 'SETTLE')])

    def test_single_approval_race_with_room_for_both(self):
        initialize(self.db, 'approval-race', 'M1', ads=Balance(2))
        ready = Barrier(2, timeout=5)

        def attempt(key):
            with closing(sqlite3.connect(self.path)) as db:
                ready.wait()
                return reserve(db, 'ads', key, 1, **PROOF)

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(attempt, ['left', 'right']), ['RESERVE', 'DENY'])
        self.assertEqual(balance(self.db, 'ads'), Balance(2, 0, 1))
        self.assertEqual(self.db.execute('SELECT reason FROM audit ORDER BY sequence').fetchall(),
                         [('RESERVE',), ('approval_replay',)])

    def test_t36_one_zero_charge_receipt_cannot_release_two_holds(self):
        initialize(self.db, 'receipt-race', 'M1', operating=Balance(2))
        keys = ('primary', 'repair')
        for key in keys:
            self.assertEqual(reserve(self.db, 'operating', key, 1), 'RESERVE')
        ready = Barrier(2, timeout=5)

        def attempt(key):
            with closing(sqlite3.connect(self.path)) as db:
                ready.wait()
                return settle(db, 'operating', key, 'zero-final', 0)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, keys))
        self.assertCountEqual(results, ['SETTLE', 'DENY'])
        winner, loser = keys[results.index('SETTLE')], keys[results.index('DENY')]
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(balance(db, 'operating'), Balance(2, 0, 1))
            self.assertEqual(db.execute('''SELECT request, reason, held_before, held_after
                FROM audit WHERE receipt='zero-final' ORDER BY sequence''').fetchall(),
                [(winner, 'SETTLE', 2, 1), (loser, 'receipt_replay', 1, 1)])
            self.assertEqual(settle(db, 'operating', loser, 'other-final', 1), 'SETTLE')
            self.assertEqual(balance(db, 'operating'), Balance(2, 1, 0))

    def test_settlement_requires_exact_text_request(self):
        initialize(self.db, 'typed-request', 'M1', operating=Balance(20))
        self.assertEqual(reserve(self.db, 'operating', '1', 20), 'RESERVE')
        for key in (1, True):
            self.assertEqual(settle(self.db, 'operating', key, 'final', 0), 'DENY')
            self.assertEqual(balance(self.db, 'operating'), Balance(20, 0, 20))
        self.assertEqual(reserve(self.db, 'operating', 'fallback', 1), 'DENY')
        self.assertEqual(settle(self.db, 'operating', '1', 'final', 17), 'SETTLE')
        self.assertEqual(balance(self.db, 'operating'), Balance(20, 17))

    def test_t20_t36_silent_write_skip_aborts_last_cent_and_zero_release(self):
        db = self.db
        initialize(db, 'silent-skip', 'M1', ads=Balance(1))
        for table, event in [('holds', 'INSERT'), ('budgets', 'UPDATE'), ('audit', 'INSERT')]:
            db.execute(f'''CREATE TEMP TRIGGER unavailable BEFORE {event} ON {table}
                           BEGIN SELECT RAISE(IGNORE); END''')
            with self.assertRaises(sqlite3.IntegrityError):
                reserve(db, 'ads', 'last', 1, **PROOF)
            db.execute('DROP TRIGGER unavailable')
            self.assertEqual(balance(db, 'ads'), Balance(1))
            self.assertEqual(db.execute('SELECT * FROM holds').fetchall(), [])
            self.assertEqual(db.execute('SELECT * FROM audit').fetchall(), [])

        self.assertEqual(reserve(db, 'ads', 'last', 1, **PROOF), 'RESERVE')
        for table, event in [('holds', 'UPDATE'), ('budgets', 'UPDATE'), ('audit', 'INSERT')]:
            db.execute(f'''CREATE TEMP TRIGGER unavailable BEFORE {event} ON {table}
                           BEGIN SELECT RAISE(IGNORE); END''')
            with self.assertRaises(sqlite3.IntegrityError):
                settle(db, 'ads', 'last', 'free', 0)
            db.execute('DROP TRIGGER unavailable')
            self.assertEqual(balance(db, 'ads'), Balance(1, 0, 1))
            self.assertEqual(db.execute('SELECT receipt FROM holds').fetchall(), [(None,)])
            self.assertEqual(db.execute('SELECT reason FROM audit').fetchall(), [('RESERVE',)])
        self.assertEqual(settle(db, 'ads', 'last', 'free', 0), 'SETTLE')
        self.assertEqual(balance(db, 'ads'), Balance(1))

    def test_failed_settlement_audit_preserves_unknown_hold(self):
        initialize(self.db, 'receipt-rollback', 'M1', operating=Balance(20))
        self.assertEqual(reserve(self.db, 'operating', 'job', 20), 'RESERVE')
        self.assertEqual(settle(self.db, 'operating', 'job', None, None), 'DENY')
        self.db.execute('''CREATE TEMP TRIGGER unavailable BEFORE INSERT ON audit
                           BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END''')
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'audit unavailable'):
            settle(self.db, 'operating', 'job', 'final', 17)
        self.db.close()
        db = self.connect()
        self.assertEqual(balance(db, 'operating'), Balance(20, 0, 20))
        self.assertEqual(reserve(db, 'operating', 'fallback', 1), 'DENY')
        self.assertEqual(settle(db, 'operating', 'job', 'final', 17), 'SETTLE')
        self.assertEqual(balance(db, 'operating'), Balance(20, 17, 0))
        self.assertEqual(db.execute('SELECT reason FROM audit ORDER BY sequence').fetchall(),
                         [('RESERVE',), ('unknown_charge',), ('limit',), ('SETTLE',)])

    def test_unresolved_hold_survives_restart(self):
        initialize(self.db, 'O2', 'M1', operating=Balance(100, 60, 20))
        self.assertEqual(reserve(self.db, 'operating', 'O2', 20), 'RESERVE')
        self.assertEqual(settle(self.db, 'operating', 'O2', None, None), 'DENY')
        self.db.close()
        db = self.connect()
        self.assertEqual(reserve(db, 'operating', 'fallback', 1), 'DENY')
        self.assertEqual(settle(db, 'ads', 'O2', 'final', 17), 'DENY')
        self.assertEqual(settle(db, 'operating', 'O2', 'final', 21), 'DENY')
        self.assertEqual(balance(db, 'operating'), Balance(100, 60, 40))
        self.assertEqual(settle(db, 'operating', 'O2', 'final', 17), 'SETTLE')
        self.assertEqual(settle(db, 'operating', 'O2', 'final', 17), 'DENY')
        self.assertEqual(balance(db, 'operating'), Balance(100, 77, 20))
        self.assertEqual(balance(db, 'operating').remaining, 3)
        self.assertEqual(reserve(db, 'operating', 'next', 3), 'RESERVE')
        self.assertEqual(settle(db, 'operating', 'next', 'final', 1), 'DENY')
        self.assertEqual(balance(db, 'operating').remaining, 0)

    def test_t36_restart_cannot_top_up_unknown_charge(self):
        initialize(self.db, 'restart', 'M1', operating=Balance(1))
        self.assertEqual(reserve(self.db, 'operating', 'pending', 1), 'RESERVE')
        self.assertEqual(settle(self.db, 'operating', 'pending', None, None), 'DENY')
        self.db.close()
        db = self.connect()
        with self.assertRaisesRegex(sqlite3.OperationalError, 'already exists'):
            initialize(db, 'restart', 'M1', operating=Balance(2), ads=Balance(1))
        self.assertEqual(balance(db, 'operating'), Balance(1, 0, 1))
        self.assertEqual(balance(db, 'ads'), Balance(0))
        self.assertEqual(reserve(db, 'operating', 'retry', 1), 'DENY')
        self.assertEqual(settle(db, 'operating', 'pending', 'final', 1), 'SETTLE')
        self.assertEqual(balance(db, 'operating'), Balance(1, 1, 0))
        self.assertEqual(db.execute('SELECT reason FROM audit ORDER BY sequence').fetchall(),
                         [('RESERVE',), ('unknown_charge',), ('limit',), ('SETTLE',)])

    def test_audit_failure_rolls_back_hold_and_approval(self):
        initialize(self.db, 'rollback', 'M1', ads=Balance(1))
        self.db.execute('''CREATE TRIGGER unavailable BEFORE INSERT ON audit
                           BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END''')
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'audit unavailable'):
            reserve(self.db, 'ads', 'retry', 1, **PROOF)
        self.assertEqual(balance(self.db, 'ads'), Balance(1))
        self.db.execute('DROP TRIGGER unavailable')
        self.assertEqual(reserve(self.db, 'ads', 'retry', 1, **PROOF), 'RESERVE')
