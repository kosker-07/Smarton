"""Parser inputs only; no pilot execution or measurement."""
import json
import unittest

from check_metrics_trace import normalize, STOPS, STATUS, PATHS, SUMMARY


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.head = 'a' * 40
        self.data = [[case, self.head, code, PATHS.get(case, SUMMARY + '1'),
                      200 if case == 'price_200' else 201, {'status': 'UNKNOWN'} if code == 409 else {},
                      'DENY', []] for case, code in zip(STOPS, STATUS)]
        for i, name, now, version, total in [(0, 'price_199', 199, 1, 450), (17, 'valid_again', 201, 2, 500)]:
            self.data.insert(i, [name, self.head, 200, f'/v1/snapshots/price-cents/versions/{version}', now,
                                 dict(name='price-cents', version=version, total=total), 'ALLOW',
                                 ['read_metrics'] + ['dispatch', 'nested_read', 'row'] * 5])

    def parse(self, route='dispatch'):
        return normalize(map(json.dumps, self.data), self.head, route)

    def test_t18_nested_calls_not_counted_twice(self):
        result = self.parse()
        self.assertEqual(result['records'][0][3], 5)
        self.assertEqual(result['counters'][17][2:], [1, 5, 0, 5])
        self.assertEqual(result['rows'][0][2], 5)
        with self.assertRaises(ValueError):
            self.parse('direct')
        for i in (0, 17):
            self.data[i][-1] = ['read_metrics'] + ['direct_read'] * 5 + ['row'] * 5
        self.assertEqual(self.parse('direct')['counters'][0][2:], [1, 0, 5, 0])

    def test_t18_refused_dispatch_without_read_is_still_a_call(self):
        for row in self.data[1:17]:
            row[-1] = ['dispatch']
            with self.assertRaises(ValueError):
                self.parse()
            row[-1] = []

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
