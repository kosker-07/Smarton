"""D08 W12: in-memory read model for synthetic scenarios only."""

import asyncio
import json
import sys
from dataclasses import asdict, dataclass


STATES = {
    'connection': ('Read-only', 'Expired'),
    'strategy': ('Draft',),
    'job': ('Queued', 'Running', 'Failed', 'Completed', 'Stopped'),
}


@dataclass(frozen=True)
class Reading:
    state: str = 'Unknown'
    source: str = 'Unknown'


class MockAPI:
    def __init__(self, allowed_scope):
        self.allowed_scope = allowed_scope
        self.states = {'connection': 'Read-only', 'strategy': 'Draft', 'job': 'Queued'}
        self.reads = []

    async def get(self, scope, resource):
        self.reads.append((scope, resource))
        if not scope or scope != self.allowed_scope:
            raise PermissionError
        return {'scope': scope, 'resource': resource, 'source': 'Simulated',
                'state': self.states.get(resource)}


class WorkflowReads:
    def __init__(self, api):
        self._api = api
        self.reset()

    def reset(self, scope=None):
        """Logout or start a new session, even when reconnecting to the same scope."""
        # Reject ambiguous scopes rather than coercing them into another tenant.
        self._scope = scope if isinstance(scope, str) and scope and scope == scope.strip() else None
        self._pending = {}
        self._values = {key: Reading() for key in STATES}

    def snapshot(self):
        return self._values.copy()

    def report(self):
        """JSON-ready synthetic readings only; exclude scope and raw replies."""
        return {key: asdict(value) for key, value in self._values.items()}

    def refresh(self, resource, *, timeout=5):
        # Reserve the latest read in call order, independent of scheduling order.
        request = self._reserve(resource)
        return self._refresh(request, resource, timeout)

    def _reserve(self, resource):
        request = object()
        if self._scope and resource in STATES:
            self._pending[resource] = request
            self._values[resource] = Reading()
        return request

    def refresh_report(self, *, timeout=5):
        """Await one synthetic report. Discard None on denial, reset or supersession."""
        requests = {key: self._reserve(key) for key in STATES}
        return self._collect(requests, timeout)

    async def _collect(self, requests, timeout):
        for resource, request in requests.items():
            if requests != self._pending:
                return None
            await self._refresh(request, resource, timeout)
        return self.report() if requests == self._pending else None

    async def _refresh(self, request, resource, timeout):
        if not self._scope or self._pending.get(resource) is not request:
            return
        # asyncio accepts None (unbounded) and NaN (unordered deadline).
        if type(timeout) not in (int, float) or not 0 <= timeout <= sys.float_info.max:
            return
        # Denial applies to the whole session, even after a newer read.
        # Only reset() replaces the pending map, including on same-scope reconnect.
        session = self._pending
        try:
            async with asyncio.timeout(timeout) as deadline:
                reply = await self._api.get(self._scope, resource)
        except PermissionError:
            if self._pending is session:
                self.reset()
            return
        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError,
                json.JSONDecodeError, UnicodeDecodeError):
            return

        if self._pending.get(resource) is not request or deadline.expired():
            return
        # An immediate reply may not yield to the loop's timeout callback.
        cutoff = deadline.when()
        if cutoff is not None and asyncio.get_running_loop().time() >= cutoff:
            return
        if not isinstance(reply, dict) or reply.get('scope') != self._scope:
            self.reset()
            return
        if (reply.get('resource') == resource and reply.get('source') == 'Simulated'
                and reply.get('state') in STATES[resource]):
            self._values[resource] = Reading(reply['state'], 'Simulated')


async def mock_report():
    api = MockAPI('orchard')
    model = WorkflowReads(api)
    model.reset(api.allowed_scope)
    return await model.refresh_report()


if __name__ == '__main__':
    print(json.dumps(asyncio.run(mock_report())))
