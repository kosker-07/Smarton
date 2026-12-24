"""Optional fixture-only HTTP budget read composition; no grant issuance."""
from datetime import date
from internal.budget.report import BudgetReportRepository, ReportScope, valid_scope


class BudgetHttpAdapter:
    """Resolver is trusted server-side entitlement lookup, not request data.

    No real resolver or production permission is bundled. An explicitly
    enabled fixture can exercise the actual scoped PostgreSQL read only.
    """
    def __init__(self, connections, resolve_scope, *, expected_database, fixture_mode=False):
        if not callable(connections) or not callable(resolve_scope) or type(expected_database) is not str or not 1 <= len(expected_database) <= 63 or type(fixture_mode) is not bool:
            raise ValueError("budget adapter configuration")
        self._connections = connections
        self._resolve_scope = resolve_scope
        self._database = expected_database
        self._fixture = fixture_mode

    def read(self, context, kind, period, currency):
        # Import lazily: service is the HTTP application boundary.
        from internal.contracts.service import Context, Response
        if type(context) is not Context or context.mfa is not True:
            return Response(403)
        if not self._fixture:
            return Response(503)
        try:
            grant = self._resolve_scope(context, kind, period, currency)
            if not valid_scope(grant) or (grant.tenant, grant.subject, grant.kind, grant.period, grant.currency) != (context.tenant, context.subject, kind, period, currency):
                return Response(403)
            repo = BudgetReportRepository(self._connections, grant, expected_database=self._database, fixture_mode=True)
            result = repo.read(grant)
            return Response(200, result) if result is not None else Response(403)
        except Exception:
            return Response(503)
