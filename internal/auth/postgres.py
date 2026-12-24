"""W07 snapshot reads. Only the service supplies the principal and clock."""

import re
from contextlib import closing, contextmanager
from time import time

from .snapshots import Principal, READ_SCOPES, Response


_CONTEXT = """
SELECT current_setting('transaction_isolation'), current_setting('transaction_read_only'),
       nullif(current_setting('smarton.tenant', true), ''), current_user
"""
_MEMBER = """
SELECT 1 FROM snapshot_v1.membership
WHERE tenant_id = %s AND subject = %s AND active AND member_role = 'viewer'
"""
# One new READ COMMITTED snapshot for membership, grant and requested version.
# Mask the total in PostgreSQL, including when either LEFT JOIN misses.
_LOOKUP = """
WITH request(tenant, subject, name, version, observed) AS (
    VALUES (%s::text, %s::text, %s::text, %s::numeric, %s::bigint)
)
SELECT CASE WHEN s.version IS NULL THEN 404
            WHEN ok.allowed IS NOT TRUE THEN 403
            WHEN ok.fresh IS NOT TRUE THEN 409 ELSE 200 END,
       CASE WHEN ok.allowed AND ok.fresh THEN s.total END,
       g.active IS FALSE
FROM request r
JOIN snapshot_v1.membership m ON m.tenant_id = r.tenant AND m.subject = r.subject
LEFT JOIN snapshot_v1.snapshot s
  ON s.tenant_id = m.tenant_id AND s.name = r.name AND s.version = r.version
LEFT JOIN snapshot_v1.read_grant g
  ON (g.tenant_id, g.subject, g.source_ref) = (m.tenant_id, m.subject, s.source_ref)
LEFT JOIN snapshot_v1.source src
  ON (src.tenant_id, src.source_ref) = (s.tenant_id, s.source_ref)
CROSS JOIN LATERAL (SELECT
    g.active AND g.scopes = ARRAY['snapshot:read'] AND r.observed < g.expires_at AS allowed,
    src.state = 'verified' AND r.observed < s.valid_until AS fresh) ok
WHERE m.active AND m.member_role = 'viewer'
"""


def _decision(rows, name, version):
    if not rows:  # Membership lost after the initial check.
        return Response(403), None
    ((status, total, reconnect),) = rows
    if type(status) is not int or type(reconnect) is not bool:
        raise ValueError('invalid decision')
    if status == 200 and not reconnect and type(total) is int and -2**63 <= total < 2**63:
        return Response(200, dict(name=name, version=version, total=total)), 'READ_ONLY'
    if total is None:
        if status == 403:
            return Response(403), 'RECONNECT_REQUIRED' if reconnect else 'DENIED'
        if status == 404 and not reconnect:
            return Response(404), None
        if status == 409 and not reconnect:
            return Response(409, {'status': 'UNKNOWN'}), 'READ_ONLY'
    raise ValueError('inconsistent decision')


class PostgresSnapshotReader:
    """connect() transfers an idle, exclusive snapshot_reader connection per call.

    Use psycopg-style tuple rows, autocommit off, and physical close (or a
    pool wrapper that discards failed leases). Traces are service-only.
    """

    def __init__(self, connect, *, clock=time, grant_trace=None, reconnect_trace=None):
        self._connect = connect
        self._clock = clock
        self._grant_trace = grant_trace
        self._reconnect_trace = reconnect_trace

    @contextmanager
    def _transaction(self):
        with closing(self._connect()) as db:
            if db.autocommit is not False:
                raise ValueError('transaction required')
            try:
                with closing(db.cursor()) as cursor:
                    cursor.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY')
                    cursor.execute(_CONTEXT)
                    if cursor.fetchall() != [('read committed', 'on', None, 'snapshot_reader')]:
                        raise ValueError('unexpected reader context')
                    yield cursor
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def ready(self) -> bool:
        """Resolve the actual lookup columns and privileges without reading rows."""
        try:
            with self._transaction() as cursor:
                cursor.execute(_LOOKUP + ' LIMIT 0', (None,) * 5)
                cursor.execute("""
                    SELECT row_security_active('snapshot_v1.membership'),
                           row_security_active('snapshot_v1.snapshot'),
                           row_security_active('snapshot_v1.read_grant'),
                           row_security_active('snapshot_v1.source')
                """)
                (flags,) = cursor.fetchall()
                return len(flags) == 4 and all(flag is True for flag in flags)
        except Exception:
            return False

    def read_adapter(self, context_type):
        """Wire Service(read=reader.read_adapter(Context), reader_ready=reader.ready, ...).

        Bind the server's verified context class once at composition time.
        Service projects status and body into its own response type.
        """
        def read(context, name, version):
            if type(context) is not context_type:
                return Response(401)
            if context.mfa is not True:
                return Response(403)
            if (type(name) is not str or not name.strip() or any(c in name for c in '/?#\x00')
                    or type(version) is not int or not 1 <= version < 10**19):
                return Response(400)
            principal = Principal(context.tenant, context.subject, context.mfa)
            return self.handle(principal, 'GET', f'/v1/snapshots/{name}/versions/{version}')

        return read

    def handle(self, principal, method, path, **parameters) -> Response:
        if type(principal) is not Principal or not all(
            type(value) is str and value.strip() and '\x00' not in value
            for value in (principal.tenant, principal.subject)
        ):
            return Response(401)
        if principal.mfa is not True:
            return Response(403)
        try:
            with self._transaction() as cursor:
                response, event = self._read(cursor, principal, method, path, parameters)
            if event and self._grant_trace is not None:
                self._grant_trace(event)
            if event == 'RECONNECT_REQUIRED' and self._reconnect_trace is not None:
                self._reconnect_trace(READ_SCOPES)
            return response
        except Exception:
            # No driver diagnostics, partial result or retry on an uncertain close.
            return Response(503)

    def _read(self, cursor, principal, method, path, parameters):
        tenant, subject = principal.tenant, principal.subject
        cursor.execute("SELECT set_config('smarton.tenant', %s, true)", (tenant,))
        if cursor.fetchall() != [(tenant,)]:
            raise ValueError('tenant binding failed')
        cursor.execute(_MEMBER, (tenant, subject))
        if cursor.fetchall() != [(1,)]:
            return Response(403), None
        if method != 'GET':
            return Response(405), None
        if parameters or type(path) is not str or '?' in path or '\x00' in path:
            return Response(400), None
        match = re.fullmatch(r'/v1/snapshots/([^/]+)/versions/([^/]+)', path)
        if not match:
            return Response(404), None
        name, raw_version = match.groups()
        if not re.fullmatch(r'[1-9][0-9]{0,18}', raw_version):
            return Response(400), None
        version = int(raw_version)
        now = self._clock()
        if type(now) not in (int, float) or not 0 <= now < 2**63:
            raise ValueError('invalid service time')
        cursor.execute(_LOOKUP, (tenant, subject, name, version, int(now)))
        return _decision(cursor.fetchall(), name, version)
