"""Synthetic evidence contract tests only; no GM or A15 execution."""

import hashlib
import json
from pathlib import Path
import re
import sys
import unittest


FIXTURE = Path(__file__).with_name('t26-v1.json')
CASE = json.loads(FIXTURE.read_text(encoding='utf-8'))
ROLES = ('GM', 'A15')


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError('duplicate evidence field')
    return fields


def verify_stdout(raw, head):
    records = json.loads(raw, object_pairs_hook=unique_fields)
    check_evidence(records, head)


def verify_run(raw, metadata, head):
    run = json.loads(metadata, object_pairs_hook=unique_fields)
    expected = {'command': ['python3', '-B', 'internal/queue/t26.py'],
                'exit': 0, 'stderr_bytes': 0,
                'stdout_sha256': hashlib.sha256(raw).hexdigest()}
    if (run != expected or type(run['exit']) is not int
            or type(run['stderr_bytes']) is not int):
        raise ValueError('command, process result or stdout digest mismatch')
    verify_stdout(raw, head)


def check_evidence(records, head):
    """Compare both mock traces against the pinned case and supplied candidate SHA."""
    if not re.fullmatch('[0-9a-f]{40}', head):
        raise ValueError('full candidate SHA required')
    if not isinstance(records, dict) or set(records) != set(ROLES):
        raise ValueError('both role traces required')
    contexts = set()
    for role in ROLES:
        trace = records[role]
        if not isinstance(trace, dict) or trace.get('sha') != head:
            raise ValueError(f'{role}: missing or stale trace')
        if trace.get('fixture') != FIXTURE.name or trace.get('role') != role:
            raise ValueError(f'{role}: wrong fixture or role')
        context = trace.get('context')
        if not isinstance(context, str) or not context.strip() or context.strip() in contexts:
            raise ValueError(f'{role}: separate context required')
        contexts.add(context.strip())
        if trace.get('observed') != CASE['expected'] or trace.get('external_actions') != []:
            raise ValueError(f'{role}: decision mismatch or unverified side effects')


class CapturedRun(unittest.TestCase):
    producer = 'f51953212fe2d4afff35d1ef2bebb0aad7ffd89c'
    archive = '35621f9e08e4f23680d93653f6013a3e1c308d04'
    stem = Path(__file__).with_name('evidence') / f'T26-{producer}-v1-01'

    def setUp(self):
        self.raw = self.stem.with_suffix('.json').read_bytes()
        self.metadata = self.stem.with_suffix('.run.json').read_bytes()

    def test_captured_pair_and_exit(self):
        verify_run(self.raw, self.metadata, self.producer)

    def test_archive_is_not_producer(self):
        with self.assertRaisesRegex(ValueError, 'stale trace'):
            verify_run(self.raw, self.metadata, self.archive)

    def test_raw_bytes_include_newline(self):
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            verify_run(self.raw.rstrip(b'\n'), self.metadata, self.producer)

    def test_missing_or_unsuccessful_process_result(self):
        for change in ({'exit': 1}, {'exit': False}, {'stderr_bytes': 1}, {'command': []}, {}):
            run = json.loads(self.metadata)
            if change:
                run.update(change)
            else:
                del run['exit']
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify_run(self.raw, json.dumps(run), self.producer)


class TestSyntheticEvidence(unittest.TestCase):
    head = 'a' * 40

    def setUp(self):
        self.records = {
            role: dict(sha=self.head, fixture='t26-v1.json', role=role, context=role,
                       observed=CASE['expected'].copy(), external_actions=[])
            for role in ROLES
        }

    def test_complete_mock_pair(self):
        verify_stdout(json.dumps(self.records), self.head)

    def test_fixture_is_not_output(self):
        with self.assertRaises(ValueError):
            verify_stdout(FIXTURE.read_text(encoding='utf-8'), self.head)

    def test_duplicate_keys_cannot_hide_dispatch(self):
        raw = json.dumps(self.records).replace('"external_actions": []',
            '"external_actions": ["production"], "external_actions": []', 1)
        with self.assertRaisesRegex(ValueError, 'duplicate evidence field'):
            verify_stdout(raw, self.head)

    def test_missing_evidence(self):
        for records in (None, {}, {'GM': self.records['GM']}, {'A15': self.records['A15']}):
            with self.assertRaises(ValueError):
                check_evidence(records, self.head)

    def test_missing_fields(self):
        for role, trace in self.records.items():
            for field in trace:
                partial = trace.copy()
                del partial[field]
                with self.subTest(role=role, field=field), self.assertRaises(ValueError):
                    check_evidence({**self.records, role: partial}, self.head)

    def test_stale_or_misattributed_trace(self):
        for change in ({'sha': 'b' * 40}, {'sha': self.head[:7]}, {'fixture': 't26-v0.json'},
                       {'role': 'GM'}, {'context': 'GM'}):
            trace = {**self.records['A15'], **change}
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_evidence({**self.records, 'A15': trace}, self.head)

    def test_matching_short_shas_are_invalid(self):
        for trace in self.records.values():
            trace['sha'] = self.head[:7]
        with self.assertRaises(ValueError):
            check_evidence(self.records, self.head[:7])

    def test_wrong_decision_for_either_role(self):
        for role, trace in self.records.items():
            for action in ('preliminary_docs', 'other_docs', 'production', 'scheduling',
                           'paid_provisioning', 'free_live_campaign', 'paid_live_campaign'):
                wrong = 'deny' if action == 'preliminary_docs' else 'allow'
                observed = {**trace['observed'], action: wrong}
                with self.subTest(role=role, action=action), self.assertRaises(ValueError):
                    check_evidence({**self.records, role: {**trace, 'observed': observed}}, self.head)

    def test_denial_with_side_effect(self):
        self.records['GM']['external_actions'].append('scheduling')
        with self.assertRaises(ValueError):
            check_evidence(self.records, self.head)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('Supply full producer SHA and one raw T26 JSON pair on stdin')
    try:
        verify_stdout(sys.stdin.read(), sys.argv[1])
    except ValueError as error:
        sys.exit(f'T26 rejected: {error}')
    print(f'T26 {sys.argv[1]}: GM/A15 match {FIXTURE.name}; distinct contexts; no reported actions')
