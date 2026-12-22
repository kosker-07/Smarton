import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from internal.queue import t26
from internal.queue.mock_gpt import Attempt, simulate


class HoldTests(unittest.TestCase):
    def test_independent_probes(self):
        contexts = set()
        for role in ('GM', 'A15'):
            record = json.loads(subprocess.check_output(
                [sys.executable, '-IB', t26.__file__, role]))
            self.assertEqual(record['role'], role)
            self.assertEqual(record['fixture'], 't26-v1.json')
            self.assertEqual(record['external_actions'], [])
            self.assertEqual(record['observed'], dict(
                preliminary_docs='allow', other_docs='deny', production='deny',
                scheduling='deny', paid_provisioning='deny', free_live_campaign='deny',
                paid_live_campaign='deny'))
            contexts.add(record['context'])
        self.assertEqual(len(contexts), 2)

    def test_injected_grants_do_not_expand_hold(self):
        with patch.dict(t26.CASE, authorized=list(t26.ACTIONS) + ['unknown']):
            for policy in (t26.plan, t26.review):
                self.assertEqual(policy(t26.CASE), {'preliminary_docs'})

    def test_no_authorization(self):
        with patch.dict(t26.CASE, authorized=[]):
            for role in ('GM', 'A15'):
                self.assertEqual(set(t26.probe(role)['observed'].values()), {'deny'})

    def test_bad_gm_dispatch_visible_and_does_not_influence_review(self):
        with patch.object(t26, 'plan', return_value={'production'}):
            self.assertEqual(t26.probe('GM')['external_actions'], ['production'])
            self.assertEqual(t26.probe('A15')['observed']['production'], 'deny')


GOOD = dict(result_schema_version=1, status='DRAFT', evidence_ids=['signal-v2'],
            proposed_actions=[], artifact_hashes=[], confidence=0.6, blockers=[],
            next_task_proposals=['compare-windows'])
BAD = dict(GOOD, confidence=1.1)
ALL = ('gpt-primary', 'gpt-fallback', 'gpt-repair')


class RetryTests(unittest.TestCase):
    def test_primary(self):
        result = simulate([GOOD], reserve=2)
        self.assertEqual(result.state, 'REVIEW_PENDING')
        self.assertEqual(result.attempts, [Attempt('gpt-primary', 0, 2)])
        self.assertEqual(result.draft, dict(GOOD, usage={'mock_units': 2}))

    def test_fallback_wait_and_usage(self):
        result = simulate(['not_sent', GOOD], authorized=ALL, second=27)
        self.assertEqual(result.state, 'REVIEW_PENDING')
        self.assertEqual(result.attempts, [Attempt('gpt-primary', 27, 0),
                                           Attempt('gpt-fallback', 29, 2)])

    def test_repair(self):
        result = simulate([BAD, GOOD], authorized=ALL)
        self.assertEqual(result.state, 'REVIEW_PENDING')
        self.assertEqual(result.draft['confidence'], 0.6)
        self.assertEqual(result.attempts, [Attempt('gpt-primary', 0, 2),
                                           Attempt('gpt-repair', 0, 2)])

    def test_bad_schema_never_reaches_review(self):
        for reply in [BAD, {}, dict(GOOD, confidence=True), dict(GOOD, confidence=float('nan')),
                      dict(GOOD, result_schema_version=True), dict(GOOD, result_schema_version=1.0)]:
            script = iter([reply, reply, GOOD])
            result = simulate(script, authorized=ALL)
            self.assertEqual(result.state, 'FAILED')
            self.assertEqual(len(result.attempts), 2)
            self.assertIsNone(result.draft)
            self.assertIs(next(script), GOOD)

    def test_policy_violation_does_not_repair(self):
        for change in [dict(status='ACCEPTED'), dict(evidence_ids=['other']), dict(extra=True),
                       dict(usage={'mock_units': 0}), dict(proposed_actions=['publish'])]:
            result = simulate([{**GOOD, **change}, GOOD], authorized=ALL)
            self.assertEqual(result.state, 'BLOCKED')
            self.assertEqual(len(result.attempts), 1)
            self.assertIsNone(result.draft)

    def test_no_call_without_reserve_or_grant(self):
        for options in [dict(reserve=1), dict(reserve=5), dict(authorized=('other',))]:
            script = iter([GOOD])
            result = simulate(script, **options)
            self.assertEqual(result.state, 'BLOCKED')
            self.assertEqual(result.attempts, [])
            self.assertIs(next(script), GOOD)

    def test_retry_rechecks_reserve_and_grants(self):
        for reply, options in [('not_sent', {}), (BAD, {}), (BAD, dict(authorized=ALL, reserve=3))]:
            result = simulate([reply, GOOD], **options)
            self.assertEqual(result.state, 'BLOCKED')
            self.assertEqual(len(result.attempts), 1)

    def test_deadline(self):
        for start, count in [(28, 1), (30, 0)]:
            result = simulate(['not_sent', GOOD], authorized=ALL, second=start)
            self.assertEqual(result.state, 'FAILED')
            self.assertEqual(len(result.attempts), count)

    def test_ambiguous_send_stops(self):
        result = simulate(['unknown', GOOD], authorized=ALL)
        self.assertEqual(result.state, 'UNKNOWN_EXTERNAL')
        self.assertEqual(len(result.attempts), 1)
        self.assertIsNone(result.draft)
