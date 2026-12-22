"""Synthetic observer controls only; no pilot code or captured measurements."""
import unittest

from review.offline.w05 import (check_boundaries, check_delivery, check_isolation,
                                check_metrics, check_replay)


class MetricsControls(unittest.TestCase):
    def setUp(self):
        self.head = 'a' * 40
        self.rows = {}
        for status, calls, names in (
            (200, 5, 'price_199'),
            (409, 0, 'price_200 price_201'),
            (400, 0, 'tenant_override role_override query_override'),
            (405, 0, 'post'),
            (401, 0, 'no_context'),
            (403, 0, 'missing_mfa foreign_membership guest inactive borrowed_grant'),
            (403, 0, 'revoked_permission excess_scope'),
            (404, 0, 'foreign_version absent_version'),
            (200, 5, 'valid_again'),
        ):
            for name in names.split():
                self.rows[name] = (self.head, status, calls)

        price = '/v1/snapshots/price-cents/versions/'
        summary = '/v1/snapshots/özet/versions/'
        paths = ([price + '1'] * 3 + [summary + '1'] * 2 + [summary + '1?tenant=Çam']
                 + [summary + '1'] * 9 + [summary + '2', summary + '3', price + '2'])
        clocks = [199, 200] + [201] * 16
        self.trace = [[name, sha, status, calls, path, clock, {}, 'DENY']
                      for (name, (sha, status, calls)), path, clock in
                      zip(self.rows.items(), paths, clocks, strict=True)]
        self.trace[0][-2:] = [{'name': 'price-cents', 'version': 1, 'total': 450}, 'ALLOW']
        self.trace[1][-2] = {'status': 'UNKNOWN'}
        self.trace[2][-2] = {'status': 'UNKNOWN'}
        self.trace[-1][-2:] = [{'name': 'price-cents', 'version': 2, 'total': 500}, 'ALLOW']

    def counters(self):
        return [[case, sha, int(status == 200), calls, 0, calls]
                for case, sha, status, calls, *_ in self.trace]

    def delivery(self, route='dispatch'):
        self.channels = list('abcde')
        self.counts = self.counters()
        self.rows, self.raw = [], []
        for counter in self.counts:
            case, sha, entries, calls, *_ = counter
            events = []
            if entries:
                events.append(['read_metrics', None])
                if route == 'direct':
                    counter[3:] = [0, calls, 0]
                for key in self.channels:
                    steps = ('direct_read', 'row') if route == 'direct' else (
                        'dispatch', 'nested_read', 'row')
                    events.extend([step, key] for step in steps)
            self.raw.append([case, sha, events])
            self.rows.append([case, sha, calls])

    def verify_delivery(self, route='dispatch'):
        check_delivery(self.trace, self.head, self.counts, self.rows, route=route,
                       channels=self.channels, observations=self.raw)

    def test_row_before_read_preserves_totals(self):
        for route in ('direct', 'dispatch'):
            self.delivery(route)
            self.verify_delivery(route)
            for case, _, events in (self.raw[0], self.raw[-1]):
                for i, (step, channel) in enumerate(events):
                    if step != 'row':
                        continue
                    with self.subTest(route=route, case=case, channel=channel):
                        events[i-1], events[i] = events[i], events[i-1]
                        with self.assertRaises(ValueError):
                            self.verify_delivery(route)
                        events[i-1], events[i] = events[i], events[i-1]

    def test_delayed_first_append_in_normalized_trace(self):
        # D12 permits ordered batches. The mirrored loop appends before
        # starting the next read, even if the five totals still agree.
        for route in ('direct', 'dispatch'):
            for index in (0, -1):
                self.delivery(route)
                result = dict(records=self.trace, counters=self.counts,
                              rows=self.rows, observations=self.raw)
                case, _, events = self.raw[index]
                with self.subTest(route=route, case=case):
                    check_delivery(head=self.head, route=route, channels=self.channels, **result)
                    first = events.pop(events.index(['row', 'a']))
                    events.insert(events.index(['row', 'b']), first)
                    with self.assertRaisesRegex(ValueError, f'{case}: inconsistent channel delivery'):
                        check_delivery(head=self.head, route=route, channels=self.channels, **result)

    def test_duplicate_channel_hides_missing_delivery(self):
        self.delivery()
        self.raw[0][2][-1] = ['row', 'a']
        with self.assertRaises(ValueError):
            self.verify_delivery()

    def test_duplicate_whole_attempt_preserves_read_and_row_totals(self):
        for route, width in [('direct', 2), ('dispatch', 3)]:
            for index in (0, -1):
                self.delivery(route)
                case, _, events = self.raw[index]
                with self.subTest(route=route, case=case):
                    events[-width:] = events[1:1 + width]
                    with self.assertRaises(ValueError):
                        self.verify_delivery(route)

    def test_dispatch_denied_before_read_cannot_deliver_five(self):
        self.delivery()
        self.counts[-1][-1] = 4
        with self.assertRaises(ValueError):
            self.verify_delivery()

    def test_missing_stop_observation_is_not_zero(self):
        self.delivery()
        self.raw[1][2] = None
        with self.assertRaises(ValueError):
            self.verify_delivery()

    def test_row_summary_bound_to_request(self):
        self.delivery()
        self.rows.reverse()
        with self.assertRaises(ValueError):
            self.verify_delivery()

    def test_dispatch_denial_and_nested_reads_count_once(self):
        counts = self.counters()
        counts[0][-1] -= 1
        check_boundaries(self.trace, self.head, counts, route='dispatch')
        self.trace[0][3] += counts[0][-1]
        with self.assertRaises(ValueError):
            check_boundaries(self.trace, self.head, counts, route='dispatch')

    def test_direct_read_is_not_dispatch_evidence(self):
        counts = self.counters()
        for row in counts:
            row[3:] = [0, row[3], 0]
        check_boundaries(self.trace, self.head, counts, route='direct')
        with self.assertRaises(ValueError):
            check_boundaries(self.trace, self.head, counts, route='dispatch')

    def test_zero_reported_calls_cannot_hide_entry_at_any_boundary(self):
        for index in range(1, 17):
            for column in range(2, 6):
                counts = self.counters()
                counts[index][column] = 1
                with self.subTest(index=index, column=column), self.assertRaises(ValueError):
                    check_boundaries(self.trace, self.head, counts, route='dispatch')

    def test_setup_cannot_be_included_in_request_counts(self):
        counts = self.counters()
        counts.append(['setup', self.head, 0, 0, 0, 0])
        with self.assertRaises(ValueError):
            check_boundaries(self.trace, self.head, counts, route='dispatch')

    def test_recovery_requires_v2(self):
        check_replay(self.trace, self.head)
        self.trace[-1][-2] = self.trace[0][-2]
        with self.assertRaises(ValueError):
            check_replay(self.trace, self.head)

    def test_duplicate_before_corrected_record(self):
        self.trace.insert(1, self.trace[1].copy())
        self.trace[1][3] = 1
        with self.assertRaises(ValueError):
            check_replay(self.trace, self.head)

    def test_same_status_out_of_order(self):
        self.trace[1], self.trace[2] = self.trace[2], self.trace[1]
        with self.assertRaises(ValueError):
            check_replay(self.trace, self.head)

    def test_v2_response_cannot_hide_v1_request(self):
        self.trace[-1][4] = self.trace[0][4]
        with self.assertRaises(ValueError):
            check_replay(self.trace, self.head)

    def test_clock_reset_or_repeated_boundary(self):
        for index, wrong in ((1, 201), (2, 200), (3, 199), (-1, 199), (-1, 201.0)):
            trace = [row.copy() for row in self.trace]
            trace[index][5] = wrong
            with self.subTest(index=index, clock=wrong), self.assertRaises(ValueError):
                check_replay(trace, self.head)

    def test_identical_404s_require_distinct_inventory(self):
        inventory = [['foreign_version', self.head, 201, 2, False, True, 200,
                      {'name': 'özet', 'version': 2, 'total': 42}],
                     ['absent_version', self.head, 201, 3, False, False, 404, None]]
        check_isolation(self.trace, self.head, inventory)
        for index in (0, 1):
            for field, wrong in ((1, 'b' * 40), (2, 199), (3, 1), (4, True),
                                 (5, index == 1), (5, None), (6, 409),
                                 (7, inventory[1 - index][7])):
                changed = [row.copy() for row in inventory]
                changed[index][field] = wrong
                with self.subTest(index=index, field=field, wrong=wrong), self.assertRaises(ValueError):
                    check_isolation(self.trace, self.head, changed)
        for incomplete in (inventory[:1], inventory[::-1], inventory * 2):
            with self.assertRaises(ValueError):
                check_isolation(self.trace, self.head, incomplete)

    def test_expired_foreign_key_is_not_a_readable_control(self):
        inventory = [['foreign_version', self.head, 201, 2, False, True, 409,
                      {'status': 'UNKNOWN'}],
                     ['absent_version', self.head, 201, 3, False, False, 404, None]]
        with self.assertRaises(ValueError):
            check_isolation(self.trace, self.head, inventory)

    def test_distinct_missing_versions(self):
        self.trace[-2][4] = self.trace[-3][4]
        with self.assertRaises(ValueError):
            check_replay(self.trace, self.head)

    def test_stale_body_and_access_independent(self):
        for index in (1, 2):
            for field, value in ((-2, {}), (-2, {'status': 'UNKNOWN', 'total': 500}),
                                 (-1, 'ALLOW'), (-1, 'READ_ONLY')):
                trace = [row.copy() for row in self.trace]
                trace[index][field] = value
                with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                    check_replay(trace, self.head)

    def test_denial_cannot_reuse_last_success(self):
        for index, row in enumerate(self.trace):
            if row[2] in (200, 409):
                continue
            for field in (-2, -1):
                trace = [record.copy() for record in self.trace]
                trace[index][field] = trace[0][field]
                with self.subTest(case=row[0], field=field), self.assertRaises(ValueError):
                    check_replay(trace, self.head)

    def test_foreign_version_cannot_disclose_existence(self):
        self.trace[-3][-2] = {'exists': True}
        with self.assertRaises(ValueError):
            check_replay(self.trace, self.head)

    def test_bracketed_stops(self):
        check_metrics(self.rows, self.head)

    def test_each_request_needs_its_own_count(self):
        for name, (sha, status, calls) in self.rows.items():
            for wrong in (None, bool(calls), 0 if calls else 1):
                with self.subTest(name=name, count=wrong), self.assertRaises(ValueError):
                    check_metrics({**self.rows, name: (sha, status, wrong)}, sha)

    def test_missing_denial(self):
        del self.rows['inactive']
        with self.assertRaises(ValueError):
            check_metrics(self.rows, self.head)

    def test_mixed_candidate(self):
        self.rows['guest'] = ('b' * 40, 403, 0)
        with self.assertRaises(ValueError):
            check_metrics(self.rows, self.head)
