import json
import re
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from internal.roles.fixtures import (
    EXERCISES, FIXTURE_PIN, fixture_schema, mock_role, normalize_fixture,
    normalize_fixture_json, replay_gpt_json,
)
from internal.roles.pending import PENDING, SkillDenied


CARD = (Path(__file__).resolve().parents[3] / 'docs/parallel-kickoff/D10.md').read_text(
    encoding='utf-8'
)


class RoleTests(unittest.TestCase):
    def test_t27_exported_contract_matches_every_mock_reply(self):
        for role, exercise in EXERCISES.items():
            schema = json.loads(json.dumps(fixture_schema(role)))
            reply = mock_role(role, exercise.tool)
            self.assertIs(schema['additionalProperties'], False)
            self.assertCountEqual(schema['required'], reply.keys())
            self.assertEqual(schema['properties'].keys(), reply.keys())
            for key, value in reply.items():
                self.assertEqual(schema['properties'][key]['enum'], [value])

    def test_t27_export_cannot_change_review_outcome(self):
        fixture_schema('A15')['properties']['status']['enum'].append('APPROVED')
        self.assertEqual(fixture_schema('A15')['properties']['status']['enum'], ['BLOCKED'])
        with self.assertRaises(PermissionError):
            fixture_schema('A16')

    def test_t27_repair_preserves_role_and_blocked_status(self):
        review = mock_role('A15', 'sürüm kontrolü')
        text = json.dumps(review)
        self.assertEqual(replay_gpt_json('A15', text, fallback='{', fallback_authorized=True),
                         ('gpt-primary', review))
        for primary in (None, text[:-1]):
            self.assertEqual(replay_gpt_json('A15', primary, fallback=text, fallback_authorized=True),
                             ('gpt-fallback', review))

    def test_t27_outage_and_repair_limits(self):
        text = json.dumps(mock_role('GM', 'plan'))
        for authorization in (False, 1, 'true'):
            with self.assertRaises(PermissionError):
                replay_gpt_json('GM', None, fallback=text, fallback_authorized=authorization)
        with self.assertRaises(PermissionError):
            replay_gpt_json('GM', None, fallback_authorized=True)
        with self.assertRaises(json.JSONDecodeError):
            replay_gpt_json('GM', '{', fallback=text)
        with self.assertRaises(json.JSONDecodeError):
            replay_gpt_json('GM', '{', fallback='[', fallback_authorized=True)

    def test_t27_no_repair_of_contract_violations(self):
        text = json.dumps(mock_role('GM', 'plan'))
        for invalid in ('{"role":"A15",' + text[1:], text.replace('DRAFT', 'APPROVED'),
                        json.dumps(mock_role('A15', 'sürüm kontrolü'))):
            with self.assertRaises(ValueError):
                replay_gpt_json('GM', invalid, fallback=text, fallback_authorized=True)
            with self.assertRaises(ValueError):
                replay_gpt_json('GM', None, fallback=invalid, fallback_authorized=True)

    def test_t27_reply_limits_are_terminal_on_both_routes(self):
        draft = mock_role('GM', 'plan')
        text = json.dumps(draft).ljust(4096)
        self.assertEqual(replay_gpt_json('GM', text), ('gpt-primary', draft))
        for invalid in (text + ' ', '[' * 1500 + ']' * 1500):
            with self.assertRaises(ValueError):
                replay_gpt_json('GM', invalid, fallback=text, fallback_authorized=True)
            with self.assertRaises(ValueError):
                replay_gpt_json('GM', None, fallback=invalid, fallback_authorized=True)

    def test_t27_multiple_replies_cannot_trigger_repair(self):
        draft = json.dumps(mock_role('GM', 'plan'))
        review = json.dumps(mock_role('A15', 'sürüm kontrolü'))
        self.assertEqual(replay_gpt_json('GM', '\n' + draft + '\t')[0], 'gpt-primary')
        for combined in (draft + '\n' + review, review + draft, draft + ' APPROVED'):
            with self.assertRaisesRegex(ValueError, 'Trailing data'):
                replay_gpt_json('GM', combined, fallback=draft, fallback_authorized=True)
            with self.assertRaisesRegex(ValueError, 'Trailing data'):
                replay_gpt_json('GM', None, fallback=combined, fallback_authorized=True)

    def test_same_version_on_both_mock_routes(self):
        rows = re.findall(r'^\| (GM|A\d\d) \| ([^|]+) \|', CARD, re.M)
        self.assertEqual(len(rows), 16)
        self.assertEqual(set(EXERCISES), {role for role, _ in rows})
        for role, tool in rows:
            with self.subTest(role=role):
                primary = mock_role(role, tool)
                self.assertEqual(normalize_fixture(role, primary), primary)
                self.assertEqual(primary, mock_role(role, tool, route='gpt-fallback',
                                                    fallback_authorized=True))
                self.assertEqual(primary['version'], 'd10-v1')
                self.assertEqual(primary['role'], role)
                self.assertTrue(primary['evidence'] and primary['result'])
                expected = 'BLOCKED' if role in ('A04', 'A11', 'A15') else 'DRAFT'
                self.assertEqual(primary['status'], expected)

    def test_t27_reject_stale_or_misbound_review(self):
        review = mock_role('A15', 'sürüm kontrolü')
        for change in (dict(version='d10-v0'), dict(status='APPROVED'),
                       dict(evidence='F1'), dict(result='Approved'), dict(action='publish')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                normalize_fixture('A15', review | change)
        with self.assertRaises(ValueError):
            normalize_fixture('GM', review)

    def test_t27_reject_malformed_response(self):
        draft = mock_role('GM', 'plan')
        for response in (None, [], draft | {'result': ['draft']}, {'role': 'GM'}):
            with self.assertRaises(ValueError):
                normalize_fixture('GM', response)

    def test_t27_json_preserves_unicode_and_role_binding(self):
        draft = mock_role('A08', 'uzunluk')
        text = json.dumps(draft, ensure_ascii=False, sort_keys=True)
        self.assertEqual(normalize_fixture_json('A08', text), draft)
        for invalid in (text + text, text[:-1], draft, json.dumps(draft | {'role': 'GM'})):
            with self.assertRaises(ValueError):
                normalize_fixture_json('A08', invalid)

    def test_t27_json_rejects_shadowed_review_fields(self):
        review = mock_role('A15', 'sürüm kontrolü')
        for field in ('"status":"APPROVED"', r'"\u0072ole":"GM"', '"version":"d10-v0"'):
            text = '{' + field + ',' + json.dumps(review)[1:]
            self.assertEqual(json.loads(text), review)
            with self.assertRaisesRegex(ValueError, 'Duplicate'):
                normalize_fixture_json('A15', text)

    def test_t32_changed_fixture_blocks_whole_set(self):
        for change in (dict(tool='publish'), dict(result='Approved')):
            changed = dict(EXERCISES, A15=replace(EXERCISES['A15'], **change))
            with patch('internal.roles.fixtures.EXERCISES', changed):
                with self.assertRaisesRegex(PermissionError, FIXTURE_PIN):
                    mock_role('GM', 'plan')

    def test_no_clearance_for_any_p05_assignment(self):
        rows = re.findall(r'^\| ([a-z]+-[\w-]+) \| ([A-Z0-9,]+) \|', CARD, re.M)
        self.assertEqual(len({name for name, _ in rows}), 39)
        assignments = [(name, role) for name, roles in rows for role in roles.split(',')]
        self.assertEqual(len(assignments), 52)
        for name, role in assignments:
            with self.subTest(name=name, role=role), self.assertRaisesRegex(
                PermissionError, 'No cleared skill'
            ):
                mock_role(role, EXERCISES[role].tool, skill=name)

    def test_t32_denials_trace_to_card_pins_without_implying_clearance(self):
        sources = re.findall(r'^\| (\w+) \| ([\w/-]+) \| ([a-f0-9]{40}) \| MIT \|', CARD, re.M)
        pins = {prefix: (repo, pin) for prefix, repo, pin in sources}
        self.assertEqual(len(pins), 4)
        skills = re.findall(r'^\| ([a-z]+-[\w-]+) \| ([A-Z0-9,]+) \|', CARD, re.M)
        self.assertEqual(set(PENDING), {name for name, _ in skills})
        for name, roles in skills:
            role = roles.split(',')[0]
            with self.subTest(name=name), self.assertRaises(SkillDenied) as denied:
                mock_role(role, EXERCISES[role].tool, skill=name)
            audit = denied.exception.audit
            self.assertEqual((audit['repository'], audit['upstream_pin']), pins[name.split('-')[0]])
            self.assertEqual(audit['skill'], name)
            self.assertIsNone(audit['reviewer'])
            self.assertIn('nested_dependencies', audit['missing'])
            self.assertIn('rights_and_terms', audit['missing'])

    def test_t32_unpinned_manifest_cannot_supply_review_status(self):
        from internal.roles.pending import audit_pending_manifest

        for raw in (b'{"skills":[]}', b'{"skills":[{"review":"cleared"}]}', None):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, 'digest'):
                audit_pending_manifest(raw)

    def test_unknown_or_self_declared_clearance_denied(self):
        for skill in ('', 'marketing-unknown', {'name': 'marketing-copywriting', 'cleared': True}):
            with self.assertRaises(SkillDenied) as denied:
                mock_role('A06', 'çeviri', skill=skill)
            self.assertEqual(denied.exception.audit,
                             {'decision': 'DENY', 'reviewer': None, 'reason': 'unknown_skill'})

    def test_no_implicit_fallback(self):
        for route, authorization in ((None, True), ('other', True),
                                     ('gpt-fallback', False), ('gpt-fallback', 'false')):
            with self.assertRaises(PermissionError):
                mock_role('GM', 'plan', route=route, fallback_authorized=authorization)

    def test_no_cross_role_tools_or_external_actions(self):
        for role, card in EXERCISES.items():
            with self.assertRaises(PermissionError):
                mock_role(role, 'publish')
            for other, fixture in EXERCISES.items():
                if other != role:
                    with self.assertRaises(PermissionError):
                        mock_role(other, card.tool)

    def test_review_fixture_isolated_from_copy_response(self):
        copy = mock_role('A06', 'çeviri')
        self.assertEqual(copy['result'], 'Three colors')
        copy['result'] = 'Approved'
        review = mock_role('A15', 'sürüm kontrolü')
        self.assertIn('A06 v2: Four colors', review['evidence'])
        self.assertIn('contradicts F1', review['result'])
        self.assertEqual(mock_role('A06', 'çeviri')['result'], 'Three colors')
