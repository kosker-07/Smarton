import json
import unittest

from internal.isolation.evidence import check_ci_fixture_json
from internal.isolation.policy import ci_fixture_violations


class SummaryFixture(unittest.TestCase):
    def setUp(self):
        self.head = 'a' * 40
        self.rows = {
            test: {'head': self.head, 'pass': 2, 'fail': 0, 'skip': 0}
            for test in ('T17', 'T23', 'T32')
        }

    def check(self):
        return ci_fixture_violations(self.rows, expected_head=self.head)

    def test_raw_summary_checks_head_and_results(self):
        raw = json.dumps(self.rows).encode()
        self.assertEqual(check_ci_fixture_json(raw, expected_head=self.head), ())
        self.rows['T32']['skip'] = 1
        raw = json.dumps(self.rows).encode()
        self.assertEqual(check_ci_fixture_json(raw, expected_head=self.head), ('T32',))

    def test_repeated_group_cannot_erase_failure(self):
        failed = dict(self.rows['T17'], fail=1)
        raw = json.dumps({'T17': failed})[:-1] + ',' + json.dumps(self.rows)[1:]
        self.assertEqual(check_ci_fixture_json(raw.encode(), expected_head=self.head), ('json',))

    def test_escaped_duplicate_count_cannot_erase_skip(self):
        raw = json.dumps(self.rows).replace('"skip": 0', r'"sk\u0069p": 1, "skip": 0', 1)
        self.assertEqual(check_ci_fixture_json(raw.encode(), expected_head=self.head), ('json',))

    def test_malformed_input_returns_only_rule(self):
        for raw in (b'\xff', b'{', b'[' * 2000):
            self.assertEqual(check_ci_fixture_json(raw, expected_head=self.head), ('json',))
        self.assertEqual(check_ci_fixture_json(self.rows, expected_head=self.head), ('encoding',))

    def test_stale_group_and_missing_group(self):
        self.assertEqual(self.check(), ())
        self.rows['T23']['head'] = 'b' * 40
        self.assertEqual(self.check(), ('T23',))
        del self.rows['T23']
        self.assertEqual(self.check(), ('coverage',))

    def test_matching_short_heads_do_not_count(self):
        self.head = self.head[:7]
        for row in self.rows.values():
            row['head'] = self.head
        self.assertEqual(self.check(), ('head',))

    def test_passes_cannot_mask_failures_skips_or_empty_groups(self):
        self.rows['T17']['fail'] = 1
        self.rows['T23']['skip'] = 1
        self.rows['T32']['pass'] = 0
        self.assertEqual(self.check(), ('T17', 'T23', 'T32'))

    def test_incomplete_and_non_integer_counts(self):
        del self.rows['T17']['skip']
        self.rows['T23']['fail'] = False
        self.rows['T32']['pass'] = 1.5
        self.assertEqual(self.check(), ('T17', 'T23', 'T32'))
