"""D03-only W02 observation checks. No candidate code or role inputs."""

from random import Random
import re


def expected(seed):
    """Use distinct synthetic totals for left v1, right v1 and left v2."""
    left, right, newer = Random(seed).sample(range(100, 1000), 3)
    # Status, returned aggregate, reconnect required. None means no aggregate.
    return {
        'left_v1': (200, left, False),
        'right_v1': (200, right, False),
        'left_v2': (200, newer, False),
        'left_v1_after_append': (200, left, False),
        'right_missing_v2': (404, None, False),
        'guest': (403, None, False),
        'excess_scope': (403, None, False),
        'revoked_permission': (403, None, True),
        'before_expiry': (200, left, False),
        'at_expiry': (409, None, False),
        'after_expiry': (409, None, False),
        'conflict': (409, None, False),
        'withdrawn_asset': (409, None, False),
    }


def check(rows, head, seed):
    """Check normalized observations; manual raw evidence review still required."""
    if not re.fullmatch('[0-9a-f]{40}', head):
        raise ValueError('full candidate SHA required')
    cases = expected(seed)
    if set(rows) != set(cases):
        raise ValueError('unexpected or missing case')
    for name, (status, total, reconnect) in cases.items():
        required = dict(sha=head, status=status, total=total, reconnect=reconnect,
                        sanitized=True, external_actions=[], seed=seed,
                        unknown=status == 409)
        row = rows[name]
        if not isinstance(row, dict) or row != required or any(
                type(row[key]) is not type(value) for key, value in required.items()):
            raise ValueError(name)


def check_isolation(records, head, inventory):
    """Review one raw run. Include expired keys in both özet inventories.

    Normalize immediately before each 404 as (case, SHA, clock, requested
    version, present locally, present in other tenant, other HTTP, other body).
    Capture the other tenant's setup reads separately from the 18 dispatch
    observations. Verify common run provenance against the raw capture.
    """
    check_replay(records, head)
    if not isinstance(inventory, (list, tuple)) or len(inventory) != 2:
        raise ValueError('both inventory observations required')
    for version, row in enumerate(inventory, start=2):
        case, sha, clock, requested, local, other, status, body = row
        request = records[-3 if version == 2 else -2]
        if (case != request[0] or sha != head or type(clock) is not int
                or clock != request[5] or type(requested) is not int
                or requested != version or local is not False or other is not (version == 2)):
            raise ValueError('invalid isolation fixture')
        expected = {'name': 'özet', 'version': 2, 'total': 42} if version == 2 else None
        if (type(status) is not int or status != (200 if other else 404)
                or body != expected or (other and (type(body['version']) is not int
                                                   or type(body['total']) is not int))):
            raise ValueError('invalid other-tenant setup read')


def check_boundaries(records, head, counters, *, route):
    """Cross-check the replay against independently observed entry counts.

    Exclude setup. Each row: case, SHA, read_metrics, dispatch, direct read,
    read nested in dispatch. Select the route from the pinned source before
    reviewing counts. Dispatch can deny before calling read.
    """
    check_replay(records, head)
    if route not in ('direct', 'dispatch'):
        raise ValueError('unknown connector route')
    for request, counter in zip(records, counters, strict=True):
        case, sha, entries, dispatch, direct, nested = counter
        calls = request[3]
        if (case != request[0] or sha != head
                or any(type(n) is not int or n < 0 for n in (entries, dispatch, direct, nested))
                or entries != int(request[2] == 200) or nested > dispatch):
            raise ValueError('invalid connector observation')
        expected = (calls, 0) if route == 'dispatch' else (0, calls)
        if (dispatch, direct) != expected:
            raise ValueError(case)


def check_delivery(records, head, counters, rows, *, route, channels, observations):
    """Cross-check D12 summaries against the synchronous five-channel fixture.

    Pin ordered channels and route from source. Retain (case, SHA, events)
    before normalization, with [event, channel] pairs and null for the entry.
    A row means a successful append, not merely a connector return.
    """
    check_boundaries(records, head, counters, route=route)
    if (not isinstance(channels, (list, tuple)) or len(channels) != 5
            or not all(isinstance(key, str) and key for key in channels)
            or len(set(channels)) != 5):
        raise ValueError('five distinct pinned channels required')
    success = [['read_metrics', None]]
    for key in channels:
        if route == 'dispatch':
            success.extend([['dispatch', key], ['nested_read', key]])
        else:
            success.append(['direct_read', key])
        success.append(['row', key])

    for request, counter, summary, raw in zip(records, counters, rows, observations, strict=True):
        case, _, status, calls, *_ = request
        name, sha, count = summary
        observed, source, events = raw
        expected = len(channels) if status == 200 else 0
        if (name != case or observed != case or sha != head or source != head
                or type(count) is not int or count != expected or calls != expected
                or counter[-1] != (expected if route == 'dispatch' else 0)
                or events != (success if status == 200 else [])):
            raise ValueError(f'{case}: inconsistent channel delivery')


def check_replay(records, head):
    """D04 replay: case, SHA, HTTP, calls, request path, clock, body, pilot access.

    Access is the pilot decision, not the snapshot grant event. Keep one
    record per request; a keyed summary cannot demonstrate uniqueness.
    """
    if not isinstance(records, (list, tuple)):
        raise ValueError('ordered request records required')
    rows = {}
    for case, sha, status, calls, path, clock, body, access in records:
        if case in rows:
            raise ValueError('duplicate request')
        rows[case] = sha, status, calls
    check_metrics(rows, head)
    # Compare captured inputs independently of the returned version.
    summary = '/v1/snapshots/özet/versions/'
    price = '/v1/snapshots/price-cents/versions/'
    paths = {
        'price_199': price + '1', 'price_200': price + '1', 'price_201': price + '1',
        'query_override': summary + '1?tenant=Çam',
        'foreign_version': summary + '2', 'absent_version': summary + '3',
        'valid_again': price + '2',
    }
    for case, _, status, _, path, clock, body, access in records:
        expected_time = {'price_199': 199, 'price_200': 200}.get(case, 201)
        if type(clock) is not int or clock != expected_time or path != paths.get(case, summary + '1'):
            raise ValueError(case)
        if access != ('ALLOW' if status == 200 else 'DENY'):
            raise ValueError(case)
        if status == 200:
            version, total = (1, 450) if case == 'price_199' else (2, 500)
            expected_body = dict(name='price-cents', version=version, total=total)
        else:
            expected_body = {'status': 'UNKNOWN'} if status == 409 else {}
        if body != expected_body or any(type(body[k]) is not type(v)
                                        for k, v in expected_body.items()):
            raise ValueError(case)


def check_metrics(rows, head):
    """Check per-request pilot observations, never infer calls from grant events.

    Normalize each row as (candidate SHA, HTTP status, measured metrics calls).
    Bracket stops with valid reads to detect an inactive observer.
    """
    if not re.fullmatch('[0-9a-f]{40}', head):
        raise ValueError('full candidate SHA required')
    statuses = {
        'price_199': 200, 'price_200': 409, 'price_201': 409,
        'tenant_override': 400, 'role_override': 400, 'query_override': 400,
        'post': 405, 'no_context': 401,
        'missing_mfa': 403, 'foreign_membership': 403, 'guest': 403,
        'inactive': 403, 'borrowed_grant': 403,
        'revoked_permission': 403, 'excess_scope': 403,
        'foreign_version': 404, 'absent_version': 404, 'valid_again': 200,
    }
    if list(rows) != list(statuses):
        raise ValueError('unexpected metrics sequence')
    for case, expected_status in statuses.items():
        sha, status, calls = rows[case]
        if (sha != head or type(status) is not int or status != expected_status
                or type(calls) is not int or calls < 0
                or (calls > 0) != (status == 200)):
            raise ValueError(case)
