"""Application boundary. Transport supplies verified context separately from input.

Pass the decoded path including any query suffix. Decode JSON only after
rejecting duplicate keys; enforce request size and origin at the transport.
No provider, campaign or budget mutation actions are exposed here.
"""

import re
from datetime import date
from internal.budget.report import ReportScope,project
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable


@dataclass(frozen=True, slots=True, repr=False)
class Context:
    """Construct per request from verified server identity and policy only."""

    tenant: str
    subject: str
    mfa: bool
    can_submit: bool = False


@dataclass(frozen=True, slots=True)
class Response:
    status: int
    body: dict = field(default_factory=dict)
    headers: dict = field(default_factory=lambda: {'Cache-Control': 'no-store'})


JOB_STATES = ("planned", "running", "review_pending", "accepted", "retry_wait", "failed", "unknown_external")
MAX_SAFE_COUNT = (1 << 53) - 1


class Submission(Enum):
    COMMITTED = 'committed'
    DUPLICATE = 'duplicate'
    DENIED = 'denied'


def _read_response(result, name, version):
    # Project only the requested snapshot; never relay backend diagnostics.
    status = result.status
    if type(status) is not int:
        return Response(503)
    if status in (401, 403, 404):
        return Response(status)
    if status == 409:
        return Response(409, {'status': 'UNKNOWN'})
    if status != 200:
        return Response(503)
    body = result.body
    if (type(body) is not dict or body.keys() != {'name', 'version', 'total'}
            or body['name'] != name or type(body['version']) is not int
            or body['version'] != version or type(body['total']) is not int):
        return Response(503)
    return Response(200, {'name': name, 'version': version, 'total': body['total']})


@dataclass(frozen=True, slots=True)
class Service:
    """Injected adapters own transaction-time policy checks and timeouts.

    read checks current membership, grant and freshness under the bound tenant.
    submit atomically admits a strategy draft only once per tenant, subject and
    request key. Return COMMITTED only after commit. Never retry an ambiguous
    write here. Both readiness probes must check the required schema as well
    as connectivity without writing or dispatching work.
    """

    read: Callable[[Context, str, int], Response]
    submit: Callable[[Context, str], Submission]
    reader_ready: Callable[[], bool]
    queue_ready: Callable[[], bool]
    job_status: Callable[[Context], Response] | None = None
    budget_report: Callable[[Context,str,date,str], Response] | None = None
    vault_admin: Callable[[Context,str,dict,object], Response] | None = None

    @classmethod
    def from_reader(cls, reader, *, submit, queue_ready, job_status=None,budget_report=None,vault_admin=None) -> 'Service':
        """Use the same PostgresSnapshotReader for reads and readiness.

        Its adapter alone converts verified Context to a snapshot principal.
        """
        return cls(read=reader.read_adapter(Context), reader_ready=reader.ready,
                   submit=submit, queue_ready=queue_ready, job_status=job_status,budget_report=budget_report,vault_admin=vault_admin)

    def handle(self, context: Context | None, method: str, path: str, *, body=None,vault_binding=None) -> Response:
        if type(path) is not str or type(method) is not str or '?' in path or '#' in path:
            return Response(400)
        if path in ('/health', '/ready'):
            if method != 'GET':
                return Response(405)
            if body is not None:
                return Response(400)
            if path == '/health':
                return Response(200, {'status': 'OK'})
            try:
                if self.reader_ready() is True and self.queue_ready() is True:
                    return Response(200, {'status': 'READY'})
            except Exception:
                return Response(503)
            return Response(503)

        if type(context) is not Context or not all(
                type(s) is str and s.strip() and '\x00' not in s
                for s in (context.tenant, context.subject)):
            return Response(401)
        if context.mfa is not True:
            return Response(403)
        if path in ('/v1/admin/provider-key/rotate','/v1/admin/provider-key/cap','/v1/admin/provider-key/revoke','/v1/admin/provider-key/status'):
            if method!=('GET' if path.endswith('/status') else 'POST'):return Response(405)
            if path.endswith('/status') and body is not None:return Response(400)
            if self.vault_admin is None:return Response(503)
            try:
                operation=path.rsplit('/',1)[1]
                result=self.vault_admin(context,operation,body,vault_binding)
                if type(result) is not Response or type(result.status) is not int:return Response(503)
                if result.status in (400,401,403):return Response(result.status)
                if operation=='status':
                    d=result.body
                    if result.status!=200 or type(d) is not dict or set(d)!={'deliveryAuthorized','configured','monthlyCapMinor'} or d['deliveryAuthorized'] is not True or type(d['configured']) is not bool:return Response(503)
                    cap=d['monthlyCapMinor']
                    if (cap is not None and (type(cap) is not int or not 1<=cap<=2**53-1)) or (not d['configured'] and cap is not None):return Response(503)
                    return Response(200,{'deliveryAuthorized':True,'configured':d['configured'],'monthlyCapMinor':cap})
                if result.status!=200 or type(result.body) is not dict or set(result.body)!={'configured'} or type(result.body['configured']) is not bool or result.body['configured']!=(operation!='revoke'):
                    return Response(503)
                return Response(200,{'configured':result.body['configured']})
            except Exception:return Response(503)

        if path.startswith('/v1/budgets/'):
            if method != 'GET':return Response(405)
            match=re.fullmatch(r'/v1/budgets/(operating|ads)/([0-9]{4}-[0-9]{2}-01)/(USD|EUR|TRY|GBP|AED)',path)
            if body is not None or match is None:return Response(400)
            kind,raw_period,currency=match.groups()
            try:
                period=date.fromisoformat(raw_period)
                if period.year<2000:return Response(400)
            except ValueError:return Response(400)
            if self.budget_report is None:return Response(503)
            try:
                result=self.budget_report(context,kind,period,currency)
                if type(result) is not Response or type(result.status) is not int:return Response(503)
                if result.status in (401,403,404):return Response(result.status)
                if result.status!=200 or type(result.body) is not dict:return Response(503)
                dto=result.body
                fields=('capMinor','heldMinor','settledMinor','unknownHeldMinor','unknownHoldCount','availableMinor')
                if set(dto)!=set(fields)|{'schemaVersion','kind','periodStart','currency','unit'}:return Response(503)
                # Reconstruct the exact allowlisted payload from the requested
                # route and bounded numbers. Never pass arbitrary adapter data.
                shape=ReportScope(context.tenant,context.subject,'projection-only',1,kind,period,currency)
                projected=project(shape,tuple(dto[field] for field in fields))
                if type(dto['schemaVersion']) is not int or dto!=projected:return Response(503)
                return Response(200,projected)
            except Exception:return Response(503)

        if path == '/v1/jobs/status':
            if method != 'GET':
                return Response(405)
            if body is not None:
                return Response(400)
            if context.can_submit is not True:
                return Response(403)
            try:
                result = self.job_status(context)
                if type(result) is not Response or type(result.status) is not int:
                    return Response(503)
                if result.status == 403:
                    return Response(403)
                if result.status != 200 or type(result.body) is not dict or result.body.keys() != {'counts'}:
                    return Response(503)
                counts = result.body['counts']
                if (type(counts) is not dict or counts.keys() != set(JOB_STATES)
                        or any(type(n) is not int or not 0 <= n <= MAX_SAFE_COUNT for n in counts.values())):
                    return Response(503)
                return Response(200, {'counts': {state: counts[state] for state in JOB_STATES}})
            except Exception:
                return Response(503)

        if path == '/v1/jobs':
            if method != 'POST':
                return Response(405)
            if context.can_submit is not True:
                return Response(403)
            if (type(body) is not dict or body.keys() != {'kind', 'request_key'}
                    or body['kind'] != 'strategy_draft' or type(body['request_key']) is not str
                    or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', body['request_key'])):
                return Response(400)
            try:
                decision = self.submit(context, body['request_key'])
            except Exception:
                return Response(503)
            if decision is Submission.COMMITTED:
                return Response(202, {'status': 'QUEUED'})
            if decision is Submission.DUPLICATE:
                return Response(409)
            if decision is Submission.DENIED:
                return Response(403)
            return Response(503)

        match = re.fullmatch(r'/v1/snapshots/([^/]+)/versions/([^/]+)', path)
        if not match:
            return Response(404)
        if method != 'GET':
            return Response(405)
        name, raw = match.groups()
        if (body is not None or not name.strip() or '\x00' in name
                or not re.fullmatch(r'[1-9][0-9]{0,18}', raw)):
            return Response(400)
        version = int(raw)
        try:
            return _read_response(self.read(context, name, version), name, version)
        except Exception:
            return Response(503)
