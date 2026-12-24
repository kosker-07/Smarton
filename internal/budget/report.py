"""Fixture-only scoped read of canonical budget aggregates; no writes.

Reads budget_report() view through a verified server scope. No production
permission issuance; fixture_mode gates all reads.
"""

from contextlib import closing
from dataclasses import dataclass
from datetime import date
import re

_MAX = 2**53 - 1
_CURRENCIES = frozenset(("USD", "EUR", "TRY", "GBP", "AED"))


class BudgetReadUnavailable(RuntimeError):
    """No authenticated committed read; no internal diagnostics."""


@dataclass(frozen=True)
class ReportScope:
    tenant: str
    subject: str
    grant_id: str
    generation: int
    kind: str
    period: date
    currency: str


def valid_scope(s):
    return (
        type(s) is ReportScope
        and all(
            type(x) is str and x.strip() and len(x) <= 256 and "\x00" not in x
            for x in (s.tenant, s.subject)
        )
        and type(s.grant_id) is str
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}", s.grant_id) is not None
        and type(s.generation) is int
        and 1 <= s.generation <= _MAX
        and type(s.kind) is str
        and s.kind in ("operating", "ads")
        and type(s.period) is date
        and s.period.day == 1
        and s.period.year >= 2000
        and type(s.currency) is str
        and s.currency in _CURRENCIES
    )


def project(scope, row):
    if not valid_scope(scope) or not isinstance(row, (tuple, list)) or len(row) != 6:
        raise BudgetReadUnavailable("budget report unavailable")
    if any(type(x) is not int or not 0 <= x <= _MAX for x in row):
        raise BudgetReadUnavailable("budget report unavailable")
    cap, held, settled, unknown, count, available = row
    if held + settled + available != cap:
        raise BudgetReadUnavailable("budget report unavailable")
    if unknown > held or (unknown == 0) != (count == 0) or count > unknown:
        raise BudgetReadUnavailable("budget report unavailable")
    return dict(
        schemaVersion=1,
        kind=scope.kind,
        periodStart=scope.period.isoformat(),
        currency=scope.currency,
        unit="minor_currency_unit",
        capMinor=cap,
        heldMinor=held,
        settledMinor=settled,
        unknownHeldMinor=unknown,
        unknownHoldCount=count,
        availableMinor=available,
    )


class BudgetReportRepository:
    """Bound verified server scope; no production permission issuance."""

    def __init__(self, connections, scope, *, expected_database, fixture_mode=False):
        if (
            not callable(connections)
            or not valid_scope(scope)
            or type(expected_database) is not str
            or not 1 <= len(expected_database) <= 63
            or type(fixture_mode) is not bool
        ):
            raise ValueError("budget report configuration")
        self._connections = connections
        self._scope = scope
        self._database = expected_database
        self._fixture_mode = fixture_mode

    def read(self, scope):
        if not self._fixture_mode or type(scope) is not ReportScope or scope != self._scope:
            return None
        try:
            with closing(self._connections()) as db:
                if db.autocommit is not False or db.info.transaction_status.name != "IDLE":
                    raise ValueError("connection")
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    identity = db.execute(
                        """SELECT current_database(),current_user,session_user,
                        current_setting('transaction_isolation'),current_setting('transaction_read_only'),pg_my_temp_schema()=0,
                        nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.budget_read_subject',true),''),
                        NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                          AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                        NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                        FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""",
                    ).fetchone()
                    if identity != (
                        self._database,
                        "budget_report_reader",
                        "budget_report_reader",
                        "read committed",
                        "off",
                        True,
                        None,
                        None,
                        True,
                        True,
                    ):
                        raise ValueError("connection")
                    if db.execute(
                        "SELECT set_config('smarton.tenant',%s,true)", (scope.tenant,)
                    ).fetchone() != (scope.tenant,):
                        raise ValueError("binding")
                    if db.execute(
                        "SELECT set_config('smarton.budget_read_subject',%s,true)", (scope.subject,)
                    ).fetchone() != (scope.subject,):
                        raise ValueError("binding")
                    rows = db.execute(
                        "SELECT * FROM snapshot_v1.budget_report(%s,%s,%s,%s,%s,%s,%s)",
                        (
                            scope.tenant,
                            scope.subject,
                            scope.grant_id,
                            scope.generation,
                            scope.kind,
                            scope.period,
                            scope.currency,
                        ),
                    ).fetchall()
                    if len(rows) > 1:
                        raise ValueError("rows")
                    data = project(scope, rows[0]) if rows else None
            return data
        except Exception:
            raise BudgetReadUnavailable("budget report unavailable") from None
