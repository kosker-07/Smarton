"""W09 trusted-server aggregate read boundary. No provider or network integration.

The composition root supplies approved local repositories, not model-selected
Python functions or caller-supplied credentials. The grant repository must read
current membership and authorization together, never from a cached token.
"""
from dataclasses import dataclass
from datetime import date, datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Callable, Protocol
from time import time
import re

from internal.contracts.service import Context

# Exact P09 aggregate-only application fields; no generic field/query language.
_METRICS = MappingProxyType({
    "app_store_connect": ("app", "firstTimeDownloads"),
    "google_play_console": ("app", "storeListingAcquisitions"),
    "apple_ads": ("campaign_group", "taps"),
    "ga4_firebase": ("property", "sessions"),
    "meta_instagram": ("profile", "reach"),
})
_ACCOUNT = re.compile(r"[A-Za-z0-9_-]{1,96}")
_MAX_AGE = 48 * 3600
_MAX_COUNT = 2**53 - 1  # JSON/JavaScript exact integer boundary.


def _identity(value):
    return type(value) is str and 0 < len(value) <= 256 and bool(value.strip()) and "\x00" not in value


@dataclass(frozen=True, slots=True, repr=False)
class Grant:
    """A current combined membership/account grant observed by the server repo."""
    tenant: str
    subject: str
    source: str
    account: str
    scopes: frozenset
    membership_active: bool
    active: bool
    expires_at: int
    generation: int


@dataclass(frozen=True, slots=True, repr=False)
class Aggregate:
    """Exact local repository record; no raw provider document."""
    tenant: str
    account: str
    source: str
    metric: str
    day: str
    as_of: int
    total: int


@dataclass(frozen=True, slots=True, repr=False)
class ReviewedAdapter:
    """Server-owned registered adapter implementation; never decoded from a payload."""
    source: str
    read: Callable[[str, str, str], Aggregate | None]


class GrantRepository(Protocol):
    """Atomic current authorization lookup, keyed by verified identity + resource."""
    def __call__(self, tenant: str, subject: str, source: str, account: str) -> Grant | None: ...


class Decision(Enum):
    OK = "OK"
    UNAUTHORIZED = "UNAUTHORIZED"
    INVALID_REQUEST = "INVALID_REQUEST"
    WRITE_DENIED = "WRITE_DENIED"
    NO_GRANT = "NO_GRANT"
    RECONNECT_REQUIRED = "RECONNECT_REQUIRED"
    UNAVAILABLE = "UNAVAILABLE"
    INVALID_AGGREGATE = "INVALID_AGGREGATE"
    STALE = "STALE"


@dataclass(frozen=True, slots=True)
class Result:
    decision: Decision
    data: dict | None = None


class ReadBroker:
    """Read one allowed aggregate, with fresh authorization before and after read.

    Only the verified server may construct Context and call handle(). Repositories
    are trusted internal implementations; they must parameterize reads, enforce
    tenant isolation, return current grant rows, and enforce bounded local I/O.
    The synchronous callback contract does not provide execution timeouts.
    Audit must acknowledge each exact fixed outcome with True before disclosure.
    """
    def __init__(self, grant_repository: GrantRepository, adapters, *, clock=time, audit=None):
        if not callable(grant_repository) or not callable(clock) or (audit is not None and not callable(audit)):
            raise ValueError("broker_configuration")
        registry = {}
        for adapter in adapters:
            if (type(adapter) is not ReviewedAdapter or type(adapter.source) is not str
                    or adapter.source not in _METRICS or adapter.source in registry or not callable(adapter.read)):
                raise ValueError("broker_configuration")
            registry[adapter.source] = adapter.read
        self._registry = MappingProxyType(registry)
        self._grant = grant_repository
        self._clock = clock
        self._audit = audit

    def _now(self):
        value = self._clock()
        if type(value) not in (int, float) or not 0 <= value < 2**63:
            raise ValueError("broker_clock")
        return value

    def _authorize(self, context, source, account, scope):
        grant = self._grant(context.tenant, context.subject, source, account)
        now = self._now()
        if type(grant) is not Grant:
            return Decision.NO_GRANT, None, now
        if (any(type(v) is not str for v in (grant.tenant, grant.subject, grant.source, grant.account))
                or (grant.tenant, grant.subject, grant.source, grant.account)
                != (context.tenant, context.subject, source, account)
                or grant.membership_active is not True or type(grant.scopes) is not frozenset
                or any(type(item) is not str for item in grant.scopes)
                or grant.scopes != frozenset({scope})
                or type(grant.generation) is not int or grant.generation < 1):
            return Decision.NO_GRANT, None, now
        if (grant.active is not True or type(grant.expires_at) is not int
                or not now < grant.expires_at < 2**63):
            return Decision.RECONNECT_REQUIRED, None, now
        return Decision.OK, grant, now

    @staticmethod
    def _project(row, tenant, source, account, metric, scope_type, now):
        if (type(row) is not Aggregate
                or any(type(v) is not str for v in (row.tenant,row.account,row.source,row.metric,row.day))
                or (row.tenant,row.account,row.source,row.metric)!=(tenant,account,source,metric)
                or type(row.total) is not int or not 0 <= row.total <= _MAX_COUNT
                or type(row.as_of) is not int or not 0 <= row.as_of <= now
                or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",row.day)):
            return Result(Decision.INVALID_AGGREGATE)
        try:
            day = date.fromisoformat(row.day)
            observed = datetime.fromtimestamp(row.as_of,timezone.utc)
            age_days = (observed.date()-day).days
        except (ValueError,OverflowError,OSError):
            return Result(Decision.INVALID_AGGREGATE)
        if age_days < 0:
            return Result(Decision.INVALID_AGGREGATE)
        if now-row.as_of > _MAX_AGE or age_days > 2:
            return Result(Decision.STALE)
        return Result(Decision.OK,{"source":source,"scope":scope_type,"day":row.day,
                                   "asOf":observed.strftime("%Y-%m-%dT%H:%M:%SZ"),metric:row.total})

    def _read(self, context, request):
        if (type(context) is not Context or context.mfa is not True
                or not _identity(context.tenant) or not _identity(context.subject)):
            return Result(Decision.UNAUTHORIZED)
        if (type(request) is not dict or request.keys()!={"action","source","account","metric"}
                or any(type(v) is not str for v in request.values())):
            return Result(Decision.INVALID_REQUEST)
        if request["action"]!="read_authorized_aggregate":
            return Result(Decision.WRITE_DENIED)
        source,account,metric=request["source"],request["account"],request["metric"]
        if source not in _METRICS or not _ACCOUNT.fullmatch(account) or metric!=_METRICS[source][1]:
            return Result(Decision.INVALID_REQUEST)
        adapter=self._registry.get(source)
        if adapter is None:
            return Result(Decision.UNAVAILABLE)
        scope_type=_METRICS[source][0]
        scope=f"{scope_type}:read:{metric}"
        decision,original,started=self._authorize(context,source,account,scope)
        if decision is not Decision.OK:
            return Result(decision)
        row=adapter(context.tenant,account,metric)
        # Revocation or grant replacement while a read is outstanding must not
        # deliver a result. Final authoritative lookup is the admission point.
        decision,current,rechecked=self._authorize(context,source,account,scope)
        if rechecked < started:
            return Result(Decision.UNAVAILABLE)
        if decision is not Decision.OK:
            return Result(decision)
        if current!=original:
            return Result(Decision.RECONNECT_REQUIRED)
        if row is None:
            return Result(Decision.UNAVAILABLE)
        now=self._now()
        if now<rechecked:
            return Result(Decision.UNAVAILABLE)
        if now>=current.expires_at:
            return Result(Decision.RECONNECT_REQUIRED)
        return self._project(row,context.tenant,source,account,metric,scope_type,now)

    def handle(self, context, request):
        # Fixed outcomes only; no exception, user text, identifiers or records in audit.
        if self._audit is None:
            return Result(Decision.UNAVAILABLE)
        try:
            result=self._read(context,request)
        except Exception:
            result=Result(Decision.UNAVAILABLE)
        try:
            if self._audit(result.decision.value) is not True:
                return Result(Decision.UNAVAILABLE)
        except Exception:
            return Result(Decision.UNAVAILABLE)
        return result
