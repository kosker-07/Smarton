"""Offline W11 fixture. One database per synthetic case and USD period.

RESERVE only records a hold. No decision authorizes external execution.
Use one SQLite connection per worker. Storage errors abort the operation.
"""

from sqlite3 import IntegrityError
from typing import NamedTuple


class Balance(NamedTuple):
    cap: int
    settled: int = 0
    held: int = 0

    @property
    def remaining(self):
        return self.cap - self.settled - self.held


def cents(value):
    return type(value) is int and 0 <= value < 2**63


def _write_one(db, sql, params):
    # SQLite RAISE(IGNORE) can silently skip a write without aborting the transaction.
    if db.execute(sql, params).rowcount != 1:
        raise IntegrityError('expected exactly one ledger row to change')


def initialize(db, case, period, *, operating=Balance(0), ads=Balance(0)):
    """Seed once; reopening a database cannot reset caps or pending holds."""
    with db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('''CREATE TABLE budgets (
            kind TEXT PRIMARY KEY, scenario TEXT, period TEXT, currency TEXT,
            cap INTEGER, settled INTEGER, held INTEGER)''')
        db.execute('''CREATE TABLE holds (
            request TEXT PRIMARY KEY, kind TEXT, maximum INTEGER,
            approval TEXT UNIQUE, evidence TEXT, receipt TEXT UNIQUE)''')
        db.execute('''CREATE TABLE audit (
            sequence INTEGER PRIMARY KEY, kind TEXT, request TEXT, amount INTEGER,
            approval TEXT, evidence TEXT, receipt TEXT, reason TEXT,
            settled_before INTEGER, held_before INTEGER,
            settled_after INTEGER, held_after INTEGER)''')
        for kind, opening in [('operating', operating), ('ads', ads)]:
            if not all(map(cents, opening)) or opening.remaining < 0:
                raise ValueError('invalid opening balance')
            _write_one(db, 'INSERT INTO budgets VALUES (?,?,?,?,?,?,?)',
                       (kind, case, period, 'USD', *opening))


def balance(db, kind):
    row = db.execute('SELECT cap, settled, held FROM budgets WHERE kind=?',
                     (kind,)).fetchone()
    if row is None:
        raise ValueError('unknown budget')
    return Balance(*row)


def _reference(value):
    return value if isinstance(value, str) and value.strip() else None


def _record(db, kind, request, amount, approval, evidence, receipt, reason, before, after):
    if before != after:
        _write_one(db, 'UPDATE budgets SET settled=?, held=? WHERE kind=?',
                   (after.settled, after.held, kind))
    _write_one(db, 'INSERT INTO audit VALUES (NULL,?,?,?,?,?,?,?,?,?,?,?)',
               (kind, _reference(request), amount if cents(amount) else None,
                _reference(approval), _reference(evidence), _reference(receipt),
                reason, before.settled, before.held, after.settled, after.held))
    return reason if reason in ('RESERVE', 'SETTLE') else 'DENY'


def reserve(db, kind, request, maximum, *, approval=None, evidence=None,
            current=False, stopped=False):
    """Ad fixtures supply a single-use approval and mock evidence verdict."""
    with db:
        db.execute('BEGIN IMMEDIATE')
        before = after = balance(db, kind)
        if not _reference(request):
            reason = 'invalid_request'
        elif not cents(maximum) or maximum == 0:
            reason = 'invalid_price'
        elif stopped is not False:
            reason = 'stopped'
        elif db.execute('SELECT 1 FROM holds WHERE request=?', (request,)).fetchone():
            reason = 'replay_or_conflict'
        elif maximum > before.remaining:
            reason = 'limit'
        elif kind == 'ads' and (current is not True or not _reference(approval)
                                or not _reference(evidence)):
            reason = 'missing_or_stale_proof'
        elif any(ref is not None and not _reference(ref) for ref in (approval, evidence)):
            reason = 'invalid_reference'
        elif db.execute('SELECT 1 FROM holds WHERE approval=?', (approval,)).fetchone():
            reason = 'approval_replay'
        else:
            _write_one(db, 'INSERT INTO holds VALUES (?,?,?,?,?,NULL)',
                       (request, kind, maximum, approval, evidence))
            after = before._replace(held=before.held + maximum)
            reason = 'RESERVE'
        return _record(db, kind, request, maximum, approval, evidence, None,
                       reason, before, after)


def settle(db, kind, request, receipt, actual):
    """Only a matching final mock receipt releases the reserved maximum."""
    with db:
        db.execute('BEGIN IMMEDIATE')
        before = after = balance(db, kind)
        # SQLite TEXT affinity would otherwise match numeric 1 to request '1'.
        if not _reference(request):
            return _record(db, kind, None, actual, None, None, receipt,
                           'invalid_request', before, after)
        hold = db.execute('''SELECT maximum, approval, evidence, receipt FROM holds
                             WHERE request=? AND kind=?''', (request, kind)).fetchone()
        approval = evidence = None
        if hold is None or hold[3] is not None:
            reason = 'no_open_hold'
        else:
            maximum, approval, evidence, _ = hold
            if not _reference(receipt) or not cents(actual):
                reason = 'unknown_charge'
            elif actual > maximum:
                reason = 'over_quote'
            elif db.execute('SELECT 1 FROM holds WHERE receipt=?', (receipt,)).fetchone():
                reason = 'receipt_replay'
            else:
                _write_one(db, 'UPDATE holds SET receipt=? WHERE request=?', (receipt, request))
                after = Balance(before.cap, before.settled + actual, before.held - maximum)
                reason = 'SETTLE'
        return _record(db, kind, request, actual, approval, evidence, receipt,
                       reason, before, after)
