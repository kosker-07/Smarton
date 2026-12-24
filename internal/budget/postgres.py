"""W11 storage boundary for W07 snapshot_v1. No result authorizes dispatch.

Supply an exclusive idle psycopg 3 connection (tuple rows, autocommit off)
and tenant from verified context. A storage error requires discarding the
connection and reconciling the original key: commit may have succeeded.
"""

from dataclasses import dataclass
from datetime import date
import re


@dataclass(frozen=True)
class Request:
    key: str
    kind: str
    period: date
    currency: str
    amount: int


@dataclass(frozen=True)
class Decision:
    reason: str
    state: str | None = None


class StorageError(Exception):
    """No confirmed outcome. Do not retry automatically."""


def _label(value):
    return type(value) is str and bool(value.strip()) and '\x00' not in value


def _row(cur, sql, params=()):
    cur.execute(sql, params)
    if cur.rowcount not in (0, 1):
        raise StorageError
    return cur.fetchone() if cur.rowcount else None


def _expect(cur, sql, params, expected):
    if _row(cur, sql, params) != expected:
        raise StorageError


def reserve(conn, tenant: str, request: Request, *, enabled: bool) -> Decision:
    """enabled must come from the trusted service stop/permission gate."""
    if enabled is not True:
        return Decision('stopped')
    return _transaction(conn, tenant, request, ambiguous=False)


def mark_unknown(conn, tenant: str, request: Request) -> Decision:
    """Record ambiguity even while stopped; never create or release a hold."""
    return _transaction(conn, tenant, request, ambiguous=True)


def _transaction(conn, tenant, req, *, ambiguous):
    if not (_label(tenant) and type(req) is Request and _label(req.key)
            and type(req.kind) is str and req.kind in ('operating', 'ads')
            and type(req.period) is date and type(req.currency) is str
            and re.fullmatch('[A-Z]{3}', req.currency)
            and type(req.amount) is int and 0 < req.amount < 2**63):
        return Decision('invalid')
    if conn.autocommit is not False or conn.info.transaction_status != 0:
        raise StorageError('exclusive idle connection required')
    try:
        with conn.cursor() as cur:
            cur.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED')
            _expect(cur, "SELECT current_setting('transaction_isolation'), "
                    "nullif(current_setting('smarton.tenant', true), '')",
                    (), ('read committed', None))
            _expect(cur, "SELECT set_config('smarton.tenant', %s, true)",
                    (tenant,), (tenant,))
            result = _locked(cur, tenant, req, ambiguous)
        if result.state is None:
            conn.rollback()
        else:
            conn.commit()
        return result
    except Exception:
        try:
            conn.rollback()
        except Exception:
            raise StorageError('rollback unconfirmed') from None
        raise StorageError('transaction unconfirmed') from None


def _locked(cur, tenant, req, ambiguous):
    scope = (tenant, req.kind, req.period, req.currency)
    pair = (tenant, req.key)
    budget = _row(cur, '''
        SELECT cap, settled, held FROM snapshot_v1.budget
        WHERE (tenant_id,kind,period_start,currency) = (%s,%s,%s,%s)
        FOR UPDATE''', scope)
    if budget is None:
        return Decision('missing_budget')
    cap, settled, held = budget
    # Separate statement: after a lock wait we need the winner's committed pair.
    previous = _row(cur, '''
        SELECT r.kind, r.period_start, r.currency, r.amount, o.state
        FROM snapshot_v1.reservation r JOIN snapshot_v1.outbox o
        USING (tenant_id,request_key) WHERE r.tenant_id = %s AND r.request_key = %s''', pair)
    if previous is not None:
        if previous[:4] != (*scope[1:], req.amount):
            return Decision('conflict')
        state = previous[4]
        if state not in ('HELD', 'UNKNOWN_EXTERNAL') or held < req.amount:
            raise StorageError
        if not ambiguous or state == 'UNKNOWN_EXTERNAL':
            return Decision('replay', state)
        _expect(cur, '''
            UPDATE snapshot_v1.outbox SET state = 'UNKNOWN_EXTERNAL'
            WHERE tenant_id = %s AND request_key = %s AND state = 'HELD'
            RETURNING request_key, state''', pair, (req.key, 'UNKNOWN_EXTERNAL'))
        return Decision('marked', 'UNKNOWN_EXTERNAL')
    if ambiguous:
        return Decision('missing_hold')
    # W07 has no owner approval or reconciled evidence records. A positive
    # stored ad cap alone cannot open the W28 gate.
    if req.kind == 'ads' and cap > 0:
        return Decision('approval_required')
    updated = _row(cur, '''
        UPDATE snapshot_v1.budget SET held = held + %s
        WHERE (tenant_id,kind,period_start,currency) = (%s,%s,%s,%s)
          AND %s > 0 AND %s <= cap - settled - held
        RETURNING cap, settled, held''', (req.amount, *scope, req.amount, req.amount))
    if updated is None and req.amount > cap - settled - held:
        return Decision('limit')
    if updated != (cap, settled, held + req.amount):
        raise StorageError
    _expect(cur, '''
        INSERT INTO snapshot_v1.reservation
        (tenant_id,request_key,kind,period_start,currency,amount)
        VALUES (%s,%s,%s,%s,%s,%s) RETURNING request_key, amount''',
        (*pair, *scope[1:], req.amount), (req.key, req.amount))
    _expect(cur, '''
        INSERT INTO snapshot_v1.outbox (tenant_id,request_key)
        VALUES (%s,%s) RETURNING request_key, state''', pair, (req.key, 'HELD'))
    return Decision('reserved', 'HELD')
