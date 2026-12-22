"""Normalize measured T18/T34 events for D03. Exclude setup; never infer events.

stdin: one JSON array per request, in D03 request order:
[case, SHA, HTTP, path, clock, body, access, events]. Each event is one of
read_metrics, dispatch, direct_read, nested_read, row (one per returned row).
stdout: D03 request records, boundary counters and separate row counts.
"""
import argparse
import json
import re
import sys

STOPS = ('price_200', 'price_201', 'tenant_override', 'role_override', 'query_override',
         'post', 'no_context', 'missing_mfa', 'foreign_membership', 'guest', 'inactive',
         'borrowed_grant', 'revoked_permission', 'excess_scope', 'foreign_version', 'absent_version')
STATUS = (409, 409, 400, 400, 400, 405, 401, *([403] * 7), 404, 404)
SUMMARY = '/v1/snapshots/özet/versions/'
PRICE = '/v1/snapshots/price-cents/versions/'
PATHS = {'price_200': PRICE + '1', 'price_201': PRICE + '1',
         'query_override': SUMMARY + '1?tenant=Çam', 'foreign_version': SUMMARY + '2',
         'absent_version': SUMMARY + '3'}


def normalize(lines, head, route):
    if not re.fullmatch('[0-9a-f]{40}', head) or route not in ('direct', 'dispatch'):
        raise ValueError('pin candidate and route first')
    records, counters, rows = [], [], []
    cases = set()
    for index, line in enumerate(lines):
        request = json.loads(line)
        if not isinstance(request, list) or len(request) != 8:
            raise ValueError(f'request {index + 1}: invalid shape')
        case, sha, status, path, clock, body, access, events = request
        if (not isinstance(case, str) or not case or case in cases or sha != head
                or type(status) is not int or type(clock) is not int or not isinstance(events, list)):
            raise ValueError(f'request {index + 1}: invalid identity or measurement')
        cases.add(case)
        if index in (0, 17):
            name, version, total, now = (('price_199', 1, 450, 199) if index == 0
                                         else ('valid_again', 2, 500, 201))
            if (case != name or status != 200 or access != 'ALLOW' or clock != now
                    or path != f'/v1/snapshots/price-cents/versions/{version}'
                    or body != dict(name='price-cents', version=version, total=total)
                    or type(body['version']) is not int or type(body['total']) is not int):
                raise ValueError(f'{name}: price control mismatch')
            # Both controls use the five-channel fixture. A nested read is
            # evidence of a dispatch reaching read, not another top-level call.
            channel = ['direct_read'] if route == 'direct' else ['dispatch', 'nested_read']
            if events.count('row') != 5 or [e for e in events if e != 'row'] != ['read_metrics'] + channel * 5:
                raise ValueError(f'{name}: incomplete channel trace')
        elif (index > 16 or case != STOPS[index - 1] or status != STATUS[index - 1]
              or path != PATHS.get(case, SUMMARY + '1') or clock != (200 if index == 1 else 201)
              or events or access != 'DENY' or body != ({'status': 'UNKNOWN'} if status == 409 else {})):
            raise ValueError(f'request {index + 1}: expected stop before metrics')
        entries, dispatch, direct, nested, returned = (
            events.count(e) for e in ('read_metrics', 'dispatch', 'direct_read', 'nested_read', 'row'))
        records.append([case, sha, status, dispatch + direct, path, clock, body, access])
        counters.append([case, sha, entries, dispatch, direct, nested])
        rows.append([case, sha, returned])
    if len(records) != 18:
        raise ValueError('expected 18 requests excluding setup')
    return dict(records=records, counters=counters, rows=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('head')
    parser.add_argument('route', choices=['direct', 'dispatch'])
    args = parser.parse_args()
    print(json.dumps(normalize(sys.stdin, args.head, args.route), ensure_ascii=False))
