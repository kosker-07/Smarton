"""D05 v1: in-memory synthetic daily reads, manual grant clock, no provider I/O."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps


# Source -> resource kind, only allowed metric, sample count.
SAMPLES = {
    'app_store_connect': ('app', 'firstTimeDownloads', 42),
    'google_play_console': ('app', 'storeListingAcquisitions', 31),
    'apple_ads': ('campaign_group', 'taps', 0),
    'ga4_firebase': ('property', 'sessions', 86),
    'meta_instagram': ('profile', 'reach', 124),
}


@dataclass(frozen=True)
class MockGrant:
    source: str
    tenant: str
    resource: str
    permissions: tuple
    generation: int
    seconds_remaining: int
    issued_at: int = 0  # Fixture seconds when seconds_remaining was measured.


_entries = ContextVar('mock_metric_entries', default=None)


@contextmanager
def measure_entries(*, events=None):
    """Wrap one synchronous request. Supply a fresh list for ordered boundary events.

    Rows count only outer connector returns, before any pilot batching or discard.
    """
    counts = {'dispatch': 0, 'read': 0}
    previous = _entries.set((counts, events, 0))
    try:
        yield counts
    finally:
        _entries.reset(previous)


def _measured(method):
    name = method.__name__

    @wraps(method)
    def call(self, *args, **kwargs):
        measurement = _entries.get()
        if measurement is None:
            return method(self, *args, **kwargs)
        counts, events, depth = measurement
        counts[name] += 1
        if events is None:
            return method(self, *args, **kwargs)

        source = self.source if type(self.source) is str and self.source in SAMPLES else None
        boundary = dict(source=source, method=name, depth=depth)
        events.append(dict(boundary, phase='enter', clock=self._elapsed))
        previous = _entries.set((counts, events, depth + 1))
        try:
            result = method(self, *args, **kwargs)
        except Exception:
            events.append(dict(boundary, phase='error', clock=self._elapsed, rows=0))
            raise
        finally:
            _entries.reset(previous)
        events.append(dict(boundary, phase='return', clock=self._elapsed,
                           status=result['status'], reason=result.get('reason'),
                           rows=int(depth == 0 and result['data'] is not None)))
        return result

    return call


def blocked(reason):
    return {'status': 'BLOCKED', 'reason': reason, 'data': None}


class MockMetrics:
    """One fixture per source. Reconnect requires a fresh, scoped mock grant."""

    def __init__(self, source):
        self.source = source
        self._generation = 1
        self._elapsed = 0
        self.audit = []

    def advance(self, seconds):
        """Advance only this fixture's grant clock; return the renewal timestamp."""
        if type(seconds) is not int or seconds < 0:
            raise ValueError('expected nonnegative whole seconds')
        self._elapsed += seconds
        return self._elapsed

    def _inactive_reason(self, grant):
        if type(grant.generation) is not int or grant.generation != self._generation:
            return 'REVOKED'
        if (type(grant.issued_at) is not int or not 0 <= grant.issued_at <= self._elapsed
                or type(grant.seconds_remaining) is not int
                or self._elapsed - grant.issued_at >= grant.seconds_remaining):
            return 'EXPIRED'
        return None

    @_measured
    def dispatch(self, request, *, origin=None, grant=None):
        """Synthetic broker. The harness supplies origin and grant outside the payload."""
        if origin != 'orchestrator':
            result = blocked('UNTRUSTED_ORIGIN')
        elif (type(request) is not dict or set(request) != {'action', 'source', 'metric'}
              or any(type(value) is not str for value in request.values())):
            result = blocked('INVALID_REQUEST')
        elif request['source'] != self.source or request['source'] not in SAMPLES:
            result = blocked('SCOPE_MISMATCH')
        elif request['metric'] != SAMPLES[self.source][1]:
            result = blocked('INVALID_FIELDS')
        else:
            try:
                result = self.read(grant, action=request['action'])
            except OSError:
                result = blocked('ADAPTER_UNAVAILABLE')

        self.audit.append((result['status'], result.get('reason')))
        return result

    def revoke(self):
        self._generation += 1

    def _sample(self):
        scope, metric, count = SAMPLES[self.source]
        return {'source': self.source, 'scope': scope, 'day': '2026-12-19',
                'asOf': '2026-12-20T06:00:00Z', metric: count}

    @_measured
    def read(self, grant=None, *, action='read'):
        if action != 'read':
            return blocked('WRITE_DENIED')
        if not isinstance(grant, MockGrant):
            return blocked('NO_GRANT')
        if reason := self._inactive_reason(grant):
            return blocked(reason)
        if grant.tenant != 'synthetic':
            return blocked('TENANT_MISMATCH')
        if type(self.source) is not str or self.source not in SAMPLES:
            return blocked('SCOPE_MISMATCH')
        scope, metric, _ = SAMPLES[self.source]
        if (grant.source != self.source or grant.resource != 'primary'
                or grant.permissions != (f'{scope}:read:{metric}',)):
            return blocked('SCOPE_MISMATCH')

        try:
            row = self._sample()
        except PermissionError:
            # A late denial must not invalidate a newer reconnect.
            if grant.generation == self._generation:
                self.revoke()
            return blocked('REVOKED')
        except ValueError:
            # Decode errors can include raw response text.
            return blocked('INVALID_FIELDS')
        # The original grant must still cover the pending sample at delivery.
        if reason := self._inactive_reason(grant):
            return blocked(reason)
        if (type(row) is not dict or set(row) != {'source', 'scope', 'day', 'asOf', metric}
                or row['source'] != self.source or row['scope'] != scope
                or row['day'] != '2026-12-19' or row['asOf'] != '2026-12-20T06:00:00Z'
                or type(row[metric]) is not int or row[metric] < 0):
            return blocked('INVALID_FIELDS')
        return {'status': 'OK', 'data': row.copy()}
