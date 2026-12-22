"""Compare D04's archived synthetic stdout, without importing SnapshotAPI."""
import json
from pathlib import Path
import unittest


SOURCE = 'a0b5d5d9830d636f2eff347d6c505e889d8ad5d5'
TRACE = Path(__file__).with_name('evidence') / f'T18-T34-{SOURCE}-v1-01.jsonl'
SUPPLEMENT = TRACE.with_name('T18-33947efa47d53ef67d68cea98cdd03087b780c40-v1-01.jsonl')
ISOLATION = TRACE.with_name('T18-T34-33947efa47d53ef67d68cea98cdd03087b780c40-v1-02.jsonl')
OVERRIDES = TRACE.with_name('T18-33947efa47d53ef67d68cea98cdd03087b780c40-v1-03.jsonl')


class SnapshotEvidence(unittest.TestCase):
    def test_t18_handle_rejects_overrides_and_writes(self):
        path = '/v1/snapshots/özet/versions/1'
        cases = [
            ('GET', path, {'tenant': 'Çam'}, 400),
            ('GET', path, {'role': 'viewer'}, 400),
            ('GET', path + '?tenant=Çam', {}, 400),
            ('POST', path, {}, 405),  # Direct handle call bypasses the get helper.
        ]
        expected = [['Lale', method, url, fields, status, {}, {'Cache-Control': 'no-store'}, [], []]
                    for method, url, fields, status in cases]
        self.assertEqual(OVERRIDES.read_text(encoding='utf-8').splitlines(),
                         [json.dumps(row, ensure_ascii=False, separators=(',', ':')) for row in expected])

    def test_t18_cross_tenant_denials(self):
        rows = ISOLATION.read_text(encoding='utf-8').splitlines()
        # Missing MFA, foreign membership, guest, inactive, borrowed grant.
        expected = [[tenant, '1', [], 403, {}] for tenant in ('Lale', 'Çam', 'Lale', 'Lale')]
        expected.append(['Lale', '1', ['DENIED'], 403, {}])
        self.assertEqual(rows[:5], [json.dumps(row, ensure_ascii=False, separators=(',', ':'))
                                    for row in expected])

    def test_t34_context_switch_and_foreign_version(self):
        rows = ISOLATION.read_text(encoding='utf-8').splitlines()
        expected = [
            ['Lale', '1', ['READ_ONLY'], 200, {'name': 'özet', 'version': 1, 'total': 12}],
            ['Çam', '1', ['READ_ONLY'], 200, {'name': 'özet', 'version': 1, 'total': 37}],
            [None, '1', [], 401, {}],
            ['Lale', '2', [], 404, {}],  # Exists only for Çam.
            ['Lale', '3', [], 404, {}],  # Absent for both.
        ]
        self.assertEqual(rows[5:], [json.dumps(row, ensure_ascii=False, separators=(',', ':'))
                                    for row in expected])

    def test_t18_requested_scopes(self):
        read = ['snapshot:read']
        broad = [*read, 'write']
        cases = [
            [False, read, ['RECONNECT_REQUIRED'], [read], 403],
            [True, broad, ['DENIED'], [], 403],
            [False, broad, ['DENIED'], [], 403],
            [True, read, ['READ_ONLY'], [], 200],
        ]
        self.assertEqual(SUPPLEMENT.read_text(encoding='utf-8').splitlines(),
                         [json.dumps(row, separators=(',', ':')) for row in cases])

    def check_rows(self, lines, name, cases):
        self.assertEqual(len(lines), len(cases))
        for line, case in zip(lines, cases):
            now, tenant, active, extra, expiry, decision, status, body = case
            expected = [now, tenant, f'/v1/snapshots/{name}/versions/1', active,
                        ['snapshot:read', *extra], expiry, [decision], status,
                        body, {'Cache-Control': 'no-store'}, []]
            # Match compact producer format, including JSON types and field count.
            self.assertEqual(line, json.dumps(expected, ensure_ascii=False, separators=(',', ':')))

    def test_t18_revocation_isolation_and_reconnect(self):
        revoked = (100, 'Lale', False, [], 300, 'RECONNECT_REQUIRED', 403, {})
        self.check_rows(TRACE.read_text(encoding='utf-8').splitlines()[:5], 'özet', [
            revoked,
            (100, 'Çam', True, [], 300, 'READ_ONLY', 200,
             {'name': 'özet', 'version': 1, 'total': 37}),
            revoked,
            (100, 'Lale', True, ['write'], 300, 'DENIED', 403, {}),
            (100, 'Lale', True, [], 400, 'READ_ONLY', 200,
             {'name': 'özet', 'version': 1, 'total': 12}),
        ])

    def test_t34_expired_v1_cannot_fall_forward_to_v2(self):
        self.check_rows(TRACE.read_text(encoding='utf-8').splitlines()[5:], 'price-cents', [
            (199, 'Lale', True, [], 300, 'READ_ONLY', 200,
             {'name': 'price-cents', 'version': 1, 'total': 450}),
            (200, 'Lale', True, [], 300, 'READ_ONLY', 409, {'status': 'UNKNOWN'}),
            (201, 'Lale', True, [], 300, 'READ_ONLY', 409, {'status': 'UNKNOWN'}),
        ])
