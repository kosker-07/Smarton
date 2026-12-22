"""Normalize measured T18/T34 events for D03. Exclude setup; never infer events.

stdin: one JSON array per request, in D03 request order:
[case, SHA, HTTP, path, snapshot_clock, body, access, observation, events].
Record events independently in time order: ["read_metrics", null] on entry,
["dispatch", source] on broker entry, ["direct_read" or "nested_read", source]
on successful read return, ["row", source] on actual append. Stops require [].
observation = [read_metrics_entries, measure_entries_dict, channel_attempts].
Each synchronous attempt records [source, dispatch_delta, read_delta,
grant_clock_at_entry, grant_clock_at_return, status, reason_or_null, rows].
Use D05 counter differences around each call and count rows at delivery.
Use measure() alone for connector refusals outside the 18-request replay.
Pilot replay requires immediate appends. Generic batches are diagnostic only.
stdout: D03 records, counters, row counts and unmodified event observations.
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
# pilot-50224abf459e/engine.py.txt:28–32,64–76; recheck order on repin.
SOURCES = ('app_store_connect', 'google_play_console', 'apple_ads', 'ga4_firebase', 'meta_instagram')


def check_events(route, events, *, synchronous=True):
    calls = [['read_metrics', None]]
    for source in SOURCES:
        if route == 'dispatch':
            calls.extend([['dispatch', source], ['nested_read', source]])
        else:
            calls.append(['direct_read', source])
        if synchronous:
            calls.append(['row', source])
    if synchronous:
        if events != calls:
            raise ValueError('expected immediate row after each successful read')
        return
    # Generic diagnostics only: batches still consume completed reads in order.
    delivered = 0
    for event in events:
        if calls and event == calls[0]:
            calls.pop(0)
        elif delivered < len(SOURCES) and event == ['row', SOURCES[delivered]]:
            if any(source == SOURCES[delivered] for _, source in calls):
                raise ValueError('delivery before read completion')
            delivered += 1
        else:
            raise ValueError('unexpected channel event')
    if calls or delivered != len(SOURCES):
        raise ValueError('incomplete channel events')


def measure(case, sha, route, observation):
    def count(value):
        return type(value) is int and value >= 0

    if not isinstance(observation, list) or len(observation) != 3:
        raise ValueError('missing request observation')
    entries, totals, attempts = observation
    if (route not in ('direct', 'dispatch') or not count(entries) or not isinstance(attempts, list)
            or not isinstance(totals, dict) or set(totals) != {'dispatch', 'read'}
            or not all(map(count, totals.values()))):
        raise ValueError('missing entry counters')
    dispatch = direct = nested = returned = 0
    for attempt in attempts:
        if not isinstance(attempt, list) or len(attempt) != 8:
            raise ValueError('missing channel observation')
        source, broker, read, start, end, status, reason, rows = attempt
        if (not isinstance(source, str) or source not in SOURCES
                or not all(map(count, (broker, read, start, end, rows))) or start > end
                or broker != int(route == 'dispatch') or read > 1 or not (broker or read)):
            raise ValueError('invalid channel counters or clock')
        if status == 'OK':
            if reason is not None or read != 1 or rows != 1:
                raise ValueError('missing successful delivery')
        elif status != 'BLOCKED' or not isinstance(reason, str) or not reason.strip() or rows != 0:
            raise ValueError('invalid refusal or leaked row')
        dispatch += broker
        if broker:
            nested += read
        else:
            direct += read
        returned += rows
    if totals != {'dispatch': dispatch, 'read': direct + nested}:
        raise ValueError('channel deltas disagree with request counters')
    return [case, sha, entries, dispatch, direct, nested], [case, sha, returned]


def normalize(lines, head, route):
    if not re.fullmatch('[0-9a-f]{40}', head) or route not in ('direct', 'dispatch'):
        raise ValueError('pin candidate and route first')
    records, counters, rows, observations = [], [], [], []
    cases = set()
    for index, line in enumerate(lines):
        request = json.loads(line)
        if not isinstance(request, list) or len(request) != 9:
            raise ValueError(f'request {index + 1}: invalid shape')
        case, sha, status, path, clock, body, access, observation, events = request
        if (not isinstance(case, str) or not case or case in cases or sha != head
                or type(status) is not int or type(clock) is not int or not isinstance(events, list)):
            raise ValueError(f'request {index + 1}: invalid identity or measurement')
        cases.add(case)
        counter, delivery = measure(case, sha, route, observation)
        _, _, entries, dispatch, direct, nested = counter
        attempts = observation[2]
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
            if (entries != 1 or len(attempts) != 5 or delivery[2] != 5
                    or tuple(a[0] for a in attempts) != SOURCES):
                raise ValueError(f'{name}: incomplete channel trace')
            check_events(route, events)
        elif (index > 16 or case != STOPS[index - 1] or status != STATUS[index - 1]
              or path != PATHS.get(case, SUMMARY + '1') or clock != (200 if index == 1 else 201)
              or entries or attempts or events or access != 'DENY' or body != ({'status': 'UNKNOWN'} if status == 409 else {})):
            raise ValueError(f'request {index + 1}: expected stop before metrics')
        records.append([case, sha, status, dispatch + direct, path, clock, body, access])
        counters.append(counter)
        rows.append(delivery)
        observations.append([case, sha, events])
    if len(records) != 18:
        raise ValueError('expected 18 requests excluding setup')
    return dict(records=records, counters=counters, rows=rows, observations=observations)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('head')
    parser.add_argument('route', choices=['direct', 'dispatch'])
    args = parser.parse_args()
    print(json.dumps(normalize(sys.stdin, args.head, args.route), ensure_ascii=False))
