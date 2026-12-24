"""Server-side W11 canonical budget authority; no external dispatch methods."""
from contextlib import closing
from datetime import date
import re
from internal.budget.postgres import Request, Decision, StorageError
from internal.contracts.service import Context

_ROLES = {"reserve": "budget_runtime", "unknown": "budget_runtime",
          "receipt": "budget_receipt_issuer", "settle": "budget_reconciler"}
_REASONS = frozenset("reserved marked replay conflict missing_budget missing_hold stopped approval_required limit receipt_recorded receipt_conflict receipt_required unknown_blocked over_quote settled invalid".split())
_STATES = frozenset(("HELD", "UNKNOWN_EXTERNAL", "SETTLED", None))


class BudgetAuthority:
    """Trusted server factories; verified final receipt issuer is independent.

    This API accepts only opaque internal request keys and a verified receipt
    digest from a separately trusted issuer. No real receipt verifier is part
    of W11; never expose receipt issuance to model or customer input.
    """
    def __init__(self, runtime, receipt_issuer, reconciler, *, expected_database):
        if not all(map(callable, (runtime, receipt_issuer, reconciler))) or type(expected_database) is not str or not expected_database:
            raise ValueError("budget configuration")
        self._factories = {"budget_runtime": runtime, "budget_receipt_issuer": receipt_issuer,
                           "budget_reconciler": reconciler}
        self._database = expected_database

    def reserve(self, context, request, *, enabled):
        return self._apply(context, request, "reserve", enabled=enabled is True)

    def mark_unknown(self, context, request):
        return self._apply(context, request, "unknown")

    def record_verified_receipt(self, context, request, digest, actual, *, verified):
        if verified is not True:
            return Decision("receipt_required")
        return self._apply(context, request, "receipt", digest=digest, actual=actual)

    def settle(self, context, request):
        return self._apply(context, request, "settle")

    def _apply(self, context, r, operation, *, enabled=False, digest=None, actual=None):
        if (type(context) is not Context or context.mfa is not True
             or not all(type(v) is str and 0 < len(v) <= 256 and v.strip() and "\x00" not in v
                        for v in (context.tenant, context.subject))
             or type(r) is not Request or type(r.key) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,96}", r.key)
             or type(r.kind) is not str or r.kind not in ("operating", "ads")
             or type(r.period) is not date or type(r.currency) is not str or not re.fullmatch("[A-Z]{3}", r.currency)
             or type(r.amount) is not int or not 0 < r.amount < 2**63):
            return Decision("invalid")
        if operation == "receipt" and (type(digest) is not bytes or len(digest) != 32 or type(actual) is not int or not 0 <= actual < 2**63):
            return Decision("invalid")
        role = _ROLES[operation]
        try:
            with closing(self._factories[role]()) as db:
                if db.autocommit is not False or db.info.transaction_status.name != "IDLE":
                    raise ValueError("connection")
                with db.transaction():
                    db.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE")
                    db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL statement_timeout='5s'")
                    row = db.execute("""SELECT current_database(),current_user,session_user,
                       current_setting('transaction_isolation'),current_setting('transaction_read_only'),pg_my_temp_schema()=0,
                       nullif(current_setting('smarton.tenant',true),''),
                       nullif(current_setting('smarton.budget_subject',true),''),
                       NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb
                        AND NOT r.rolinherit AND NOT r.rolreplication AND r.rolcanlogin,
                       NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid)
                       FROM pg_catalog.pg_roles r WHERE r.rolname=current_user""").fetchone()
                    if row != (self._database, role, role, "read committed", "off", True, None, None, True, True):
                        raise ValueError("connection")
                    if db.execute("SELECT set_config('smarton.tenant',%s,true)", (context.tenant,)).fetchone() != (context.tenant,):
                        raise ValueError("binding")
                    if db.execute("SELECT set_config('smarton.budget_subject',%s,true)", (context.subject,)).fetchone() != (context.subject,):
                        raise ValueError("binding")
                    result = db.execute("""SELECT * FROM snapshot_v1.budget_apply(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                        (context.tenant, context.subject, r.key, r.kind, r.period, r.currency, r.amount, operation, enabled, digest, actual)).fetchall()
                    if len(result) != 1 or type(result[0][0]) is not str or result[0][0] not in _REASONS or result[0][1] not in _STATES:
                        raise ValueError("result")
                    answer = Decision(*result[0])
            return answer
        except Exception:
            raise StorageError("transaction unconfirmed") from None
