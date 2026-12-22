"""W02 synthetic, single-process contract. Only handle() faces the caller."""

import re
from dataclasses import dataclass, field
from time import time


MAX_VERSION = 10**19 - 1
READ_SCOPES = frozenset({'snapshot:read'})


@dataclass(frozen=True, slots=True)
class Principal:
    """Verified server context, never populated from request parameters."""

    tenant: str
    subject: str
    mfa: bool


@dataclass(frozen=True, slots=True)
class Membership:
    role: str
    active: bool


@dataclass(frozen=True, slots=True)
class Grant:
    scopes: frozenset[str]
    active: bool
    expires_at: int  # UTC epoch seconds

    def decision(self, now):
        if self.scopes != READ_SCOPES:
            return 'DENIED'
        if self.active is False:
            return 'RECONNECT_REQUIRED'
        if (self.active is not True
                or type(self.expires_at) is not int or not now < self.expires_at):
            return 'DENIED'
        return 'READ_ONLY'


@dataclass(frozen=True, slots=True)
class Snapshot:
    tenant: str
    name: str
    version: int
    source: str
    valid_until: int  # UTC epoch seconds
    total: int

    def __post_init__(self):
        if not all(type(s) is str and s.strip() for s in (self.tenant, self.name, self.source)):
            raise ValueError('missing snapshot key')
        if not all(type(n) is int for n in (self.version, self.total, self.valid_until)):
            raise ValueError('expected integer fields')
        if not 1 <= self.version <= MAX_VERSION or '/' in self.name or '?' in self.name:
            raise ValueError('invalid snapshot path')


@dataclass
class Response:
    status: int
    body: dict = field(default_factory=dict)
    headers: dict = field(default_factory=lambda: {'Cache-Control': 'no-store'})


class SnapshotAPI:
    def __init__(self, clock=time, *, grant_trace=None, reconnect_trace=None):
        self._clock = clock
        self._grant_trace = grant_trace
        self._reconnect_trace = reconnect_trace
        self.memberships: dict[tuple[str, str], Membership] = {}
        self.sources: dict[tuple[str, str], str] = {}
        self.grants: dict[tuple[str, str, str], Grant] = {}
        self._versions: dict[tuple[str, str, int], Snapshot] = {}

    def publish(self, row: Snapshot):
        if (row.tenant, row.source) not in self.sources:
            raise ValueError('unknown local source')
        key = row.tenant, row.name, row.version
        if key in self._versions:
            raise ValueError('immutable version')
        self._versions[key] = row

    def handle(self, principal: Principal | None, method: str, path: str, **parameters) -> Response:
        """Receive a decoded path and trusted principal separately. No query fields allowed."""
        if not isinstance(principal, Principal):
            return Response(401)
        tenant, subject = principal.tenant, principal.subject
        if not all(type(s) is str and s.strip() for s in (tenant, subject)):
            return Response(401)
        member = self.memberships.get((tenant, subject))
        if (principal.mfa is not True or member is None
                or member.role != 'viewer' or member.active is not True):
            return Response(403)
        if method != 'GET':
            return Response(405)
        if parameters or '?' in path:
            return Response(400)
        match = re.fullmatch(r'/v1/snapshots/([^/]+)/versions/([^/]+)', path)
        if not match:
            return Response(404)
        name, version = match.groups()
        if not re.fullmatch(r'[1-9][0-9]{0,18}', version):
            return Response(400)
        row = self._versions.get((tenant, name, int(version)))
        if row is None:
            return Response(404)

        grant = self.grants.get((tenant, subject, row.source))
        now = self._clock()
        decision = grant.decision(now) if grant is not None else 'DENIED'
        if self._grant_trace is not None:
            self._grant_trace(decision)  # Server-only status, never request data.
        if decision == 'RECONNECT_REQUIRED' and self._reconnect_trace is not None:
            self._reconnect_trace(READ_SCOPES)  # Offline intent only; never renew a grant.
        if decision != 'READ_ONLY':
            return Response(403)
        if self.sources.get((tenant, row.source)) != 'verified' or now >= row.valid_until:
            return Response(409, {'status': 'UNKNOWN'})
        return Response(200, {'name': name, 'version': row.version, 'total': row.total})
