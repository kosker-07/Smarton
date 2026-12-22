"""Parser inputs only; no pilot execution or measurement."""
import json
import unittest

from check_metrics_trace import check_events, measure, normalize, STOPS, STATUS, PATHS, SUMMARY, SOURCES


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.head = 'a' * 40
        self.data = [[case, self.head, code, PATHS.get(case, SUMMARY + '1'),
                      200 if case == 'price_200' else 201, {'status': 'UNKNOWN'} if code == 409 else {},
                      'DENY', [0, dict(dispatch=0, read=0), []], []] for case, code in zip(STOPS, STATUS)]
        for i, name, now, version, total in [(0, 'price_199', 199, 1, 450), (17, 'valid_again', 201, 2, 500)]:
            self.data.insert(i, [name, self.head, 200, f'/v1/snapshots/price-cents/versions/{version}', now,
                                 dict(name='price-cents', version=version, total=total), 'ALLOW',
                                 [1, dict(dispatch=5, read=5),
                                  [[s, 1, 1, 0, 0, 'OK', None, 1] for s in SOURCES]],
                                 [['read_metrics', None]] + [[step, s] for s in SOURCES
                                   for step in ('dispatch', 'nested_read', 'row')]])

    def parse(self, route='dispatch'):
        return normalize(map(json.dumps, self.data), self.head, route)

    def test_t18_nested_calls_not_counted_twice(self):
        result = self.parse()
        self.assertEqual(result['records'][0][3], 5)
        self.assertEqual(result['counters'][17][2:], [1, 5, 0, 5])
        self.assertEqual(result['rows'][0][2], 5)
        with self.assertRaises(ValueError):
            self.parse('direct')
        self.use_direct()
        self.assertEqual(self.parse('direct')['counters'][0][2:], [1, 0, 5, 0])

    def use_direct(self):
        for i in (0, 17):
            self.data[i][7][1]['dispatch'] = 0
            for attempt in self.data[i][7][2]:
                attempt[1] = 0
            self.data[i][8] = [['read_metrics', None]] + [
                [step, s] for s in SOURCES for step in ('direct_read', 'row')]

    def test_t18_each_delivery_requires_its_completed_read(self):
        for route in ('dispatch', 'direct'):
            if route == 'direct':
                self.use_direct()
            for i in (0, 17):
                events = self.data[i][8]
                calls = [e for e in events if e[0] != 'row']
                rows = [e for e in events if e[0] == 'row']
                for invalid in (calls[:1] + rows + calls[1:], calls[:-1] + rows + calls[-1:],
                                calls + rows[:-1] + rows[:1]):
                    self.data[i][8] = invalid
                    with self.assertRaises(ValueError):
                        check_events(route, invalid, synchronous=False)
                    with self.assertRaises(ValueError):
                        self.parse(route)
                check_events(route, calls + rows, synchronous=False)
                self.data[i][8] = events
                self.assertEqual(self.parse(route)['observations'][i][2], events)

    def test_t18_pilot_rejects_first_append_after_second_read(self):
        for route, width in [('dispatch', 3), ('direct', 2)]:
            if route == 'direct':
                self.use_direct()
            for i in (0, 17):
                events = self.data[i][8]
                delayed = events.copy()
                delayed.insert(2 * width - 1, delayed.pop(width))
                check_events(route, delayed, synchronous=False)
                self.data[i][8] = delayed
                with self.assertRaisesRegex(ValueError, 'immediate row'):
                    self.parse(route)
                self.data[i][8] = events

    def test_t18_swapping_only_attempts_preserves_totals_but_fails_replay(self):
        for route in ('dispatch', 'direct'):
            if route == 'direct':
                self.use_direct()
            for i in (0, 17):
                request = self.data[i]
                attempts = request[7][2]
                before = measure(request[0], self.head, route, request[7])
                attempts[0], attempts[1] = attempts[1], attempts[0]
                self.assertEqual(measure(request[0], self.head, route, request[7]), before)
                with self.assertRaisesRegex(ValueError, 'incomplete channel trace'):
                    self.parse(route)
                attempts[0], attempts[1] = attempts[1], attempts[0]

    def test_t34_stops_require_measured_empty_events(self):
        self.assertEqual(self.parse()['observations'][1], ['price_200', self.head, []])
        for row in self.data[1:17]:
            for invalid in (None, [['read_metrics', None]]):
                row[8] = invalid
                with self.assertRaises(ValueError):
                    self.parse()
            row[8] = []

    def test_t18_read_counter_must_match_direct_or_nested_calls(self):
        for route in ('dispatch', 'direct'):
            if route == 'direct':
                self.use_direct()
            for wrong in (4, 6):
                self.data[0][7][1]['read'] = wrong
                with self.assertRaisesRegex(ValueError, 'deltas disagree'):
                    self.parse(route)

    def test_t18_refused_dispatch_without_read_is_still_a_call(self):
        for row in self.data[1:17]:
            original = row[7]
            row[7] = [1, dict(dispatch=1, read=0),
                       [['apple_ads', 1, 0, 0, 0, 'BLOCKED', 'UNTRUSTED_ORIGIN', 0]]]
            counter, delivery = measure(row[0], self.head, 'dispatch', row[7])
            self.assertEqual(counter[2:], [1, 1, 0, 0])
            self.assertEqual(delivery[2], 0)
            with self.assertRaises(ValueError):
                self.parse()
            row[7] = original

    def test_t18_expiry_after_decode_is_not_delivery(self):
        attempt = ['apple_ads', 1, 1, 9, 10, 'BLOCKED', 'EXPIRED', 0]
        observation = [1, dict(dispatch=1, read=1), [attempt]]
        counter, delivery = measure('expired', self.head, 'dispatch', observation)
        self.assertEqual(counter[2:], [1, 1, 0, 1])
        self.assertEqual(delivery, ['expired', self.head, 0])
        for attempt[-1] in (1, None, False):
            with self.assertRaises(ValueError):
                measure('expired', self.head, 'dispatch', observation)

    def test_t18_missing_or_unattributed_entries_are_not_zero(self):
        for totals in ({}, dict(dispatch=False, read=0), dict(dispatch=1, read=0)):
            self.data[1][7][1] = totals
            with self.assertRaises(ValueError):
                self.parse()

    def test_t34_duplicate_channel_cannot_replace_missing_result(self):
        attempts = self.data[0][7][2]
        attempts[-1] = attempts[0]
        with self.assertRaises(ValueError):
            self.parse()

    def test_t34_price_controls_are_not_channel_counts(self):
        for i, wrong in [(0, 500), (17, 5)]:
            body = self.data[i][5]
            original = body['total']
            body['total'] = wrong
            with self.assertRaises(ValueError):
                self.parse()
            body['total'] = original

    def test_t34_missing_or_mixed_measurement(self):
        self.data[2][1] = 'b' * 40
        with self.assertRaises(ValueError):
            self.parse()
        self.data[2][1] = self.head
        self.data.pop()
        with self.assertRaises(ValueError):
            self.parse()
