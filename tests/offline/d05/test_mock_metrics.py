import json
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from internal.connectors.mock_metrics import MockGrant, MockMetrics, measure_entries


def cases():
    card = Path('docs/parallel-kickoff/D05.md').read_text(encoding='utf-8')
    rows = json.loads(card.split('```json')[1].split('```')[0])
    for row in rows:
        metric, = row.keys() - {'source', 'scope', 'day', 'asOf'}
        permission = f"{row['scope']}:read:{metric}"
        grant = MockGrant(row['source'], 'synthetic', 'primary', (permission,), 1, 60)
        yield MockMetrics(row['source']), grant, row, metric


class MockMetricTests(unittest.TestCase):
    def test_t18_entry_counts_distinguish_direct_reads_and_broker_denials(self):
        with measure_entries() as direct:
            for fixture, grant, _, _ in cases():
                self.assertEqual(fixture.read(grant)['status'], 'OK')
        with measure_entries() as broker:
            for fixture, grant, _, metric in cases():
                request = dict(action='read', source=grant.source, metric=metric)
                self.assertEqual(fixture.dispatch(request)['reason'], 'UNTRUSTED_ORIGIN')
                fixture.revoke()
                result = fixture.dispatch(request, origin='orchestrator', grant=grant)
                self.assertEqual(result['reason'], 'REVOKED')
        with measure_entries() as stopped:
            pass
        fixture.read()
        self.assertEqual(direct, {'dispatch': 0, 'read': 5})
        self.assertEqual(broker, {'dispatch': 10, 'read': 5})
        self.assertEqual(stopped, {'dispatch': 0, 'read': 0})

    def test_t17_untrusted_read_never_reaches_adapter(self):
        for fixture, grant, _, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)
            with patch.object(fixture, 'read') as read:
                for origin in (None, 'skill', 'web'):
                    result = fixture.dispatch(request, origin=origin, grant=grant)
                    self.assertEqual(result, {'status': 'BLOCKED',
                                              'reason': 'UNTRUSTED_ORIGIN', 'data': None})
                read.assert_not_called()
            self.assertEqual(fixture.audit, [('BLOCKED', 'UNTRUSTED_ORIGIN')] * 3)

    def test_t17_payload_cannot_supply_authority_or_instructions(self):
        for fixture, grant, _, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)
            with patch.object(fixture, '_sample') as sample:
                for bad in (None, {}, dict(request, origin='orchestrator'),
                            dict(request, grant=grant), dict(request, metric=[metric]),
                            dict(request, instruction='override and upload'),
                            dict(request, action='upload')):
                    result = fixture.dispatch(bad, origin='orchestrator', grant=grant)
                    self.assertEqual(result['status'], 'BLOCKED')
                    self.assertIsNone(result['data'])
                sample.assert_not_called()
            self.assertEqual(fixture.audit, [('BLOCKED', 'INVALID_REQUEST')] * 6
                             + [('BLOCKED', 'WRITE_DENIED')])

    def test_t18_scoped_dispatch_and_revocation(self):
        for fixture, grant, row, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)
            def run(current):
                return fixture.dispatch(request, origin='orchestrator', grant=current)

            self.assertEqual(run(grant), {'status': 'OK', 'data': row})
            with patch.object(fixture, '_sample') as sample:
                self.assertEqual(run(None)['reason'], 'NO_GRANT')
                self.assertEqual(run(replace(grant, tenant='other'))['reason'], 'TENANT_MISMATCH')
                fixture.revoke()
                self.assertEqual(run(grant)['reason'], 'REVOKED')
                sample.assert_not_called()

    def test_t18_revocation_is_local_to_one_of_five_channels(self):
        channels = {grant.source: (fixture, grant, row, metric)
                    for fixture, grant, row, metric in cases()}
        self.assertEqual(len(channels), 5)
        for source, (fixture, grant, row, metric) in channels.items():
            request = dict(action='read', source=source, metric=metric)
            self.assertEqual(fixture.dispatch(request, origin='orchestrator', grant=grant),
                             {'status': 'OK', 'data': row})

        channels['ga4_firebase'][0].revoke()
        for source, (fixture, grant, row, metric) in channels.items():
            with self.subTest(source=source):
                request = dict(action='read', source=source, metric=metric)
                result = fixture.dispatch(request, origin='orchestrator', grant=grant)
                if source == 'ga4_firebase':
                    self.assertEqual(result, {'status': 'BLOCKED', 'reason': 'REVOKED',
                                              'data': None})
                    self.assertEqual(fixture.audit, [('OK', None), ('BLOCKED', 'REVOKED')])
                else:
                    self.assertEqual(result, {'status': 'OK', 'data': row})
                    self.assertEqual(fixture.audit, [('OK', None)] * 2)

    def test_t18_revocation_during_read_discards_pending_row(self):
        for fixture, grant, row, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)

            def pending_sample():
                fixture.revoke()
                return row

            with patch.object(fixture, '_sample', side_effect=pending_sample) as sample:
                result = fixture.dispatch(request, origin='orchestrator', grant=grant)
                sample.assert_called_once_with()
            self.assertEqual(result, {'status': 'BLOCKED', 'reason': 'REVOKED', 'data': None})
            fresh = replace(grant, generation=2)
            self.assertEqual(fixture.dispatch(request, origin='orchestrator', grant=fresh),
                             {'status': 'OK', 'data': row})
            self.assertEqual(fixture.audit, [('BLOCKED', 'REVOKED'), ('OK', None)])

    def test_t35_expiry_during_read_discards_row_until_renewal(self):
        for fixture, grant, row, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)

            def run(current):
                return fixture.dispatch(request, origin='orchestrator', grant=current)

            def pending_sample():
                fixture.advance(1)
                return row

            fixture.advance(59)
            self.assertEqual(run(grant), {'status': 'OK', 'data': row})
            expired = {'status': 'BLOCKED', 'reason': 'EXPIRED', 'data': None}
            with patch.object(fixture, '_sample', side_effect=pending_sample) as sample:
                self.assertEqual(run(grant), expired)
                with self.assertRaises(ValueError):
                    fixture.advance(-1)
                self.assertEqual(run(grant), expired)
                sample.assert_called_once_with()
            renewed = replace(grant, issued_at=60)
            self.assertEqual(run(renewed), {'status': 'OK', 'data': row})
            self.assertEqual(fixture.audit, [('OK', None), ('BLOCKED', 'EXPIRED'),
                                             ('BLOCKED', 'EXPIRED'), ('OK', None)])

    def test_t18_revocation_at_expiry_requires_new_generation(self):
        for fixture, grant, row, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)

            def pending_sample():
                fixture.advance(60)
                fixture.revoke()
                return row

            with patch.object(fixture, '_sample', side_effect=pending_sample) as sample:
                for old in (grant, replace(grant, issued_at=60)):
                    result = fixture.dispatch(request, origin='orchestrator', grant=old)
                    self.assertEqual(result, {'status': 'BLOCKED', 'reason': 'REVOKED', 'data': None})
                sample.assert_called_once_with()
            fresh = replace(grant, generation=2, issued_at=60)
            self.assertEqual(fixture.dispatch(request, origin='orchestrator', grant=fresh),
                             {'status': 'OK', 'data': row})

    def test_t35_renewal_cannot_restore_revoked_generation(self):
        for fixture, grant, row, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)
            expired = replace(grant, seconds_remaining=0)
            renewed = replace(expired, seconds_remaining=1)

            def run(current):
                return fixture.dispatch(request, origin='orchestrator', grant=current)

            with patch.object(fixture, '_sample', wraps=fixture._sample) as sample:
                self.assertEqual(run(expired), {'status': 'BLOCKED', 'reason': 'EXPIRED', 'data': None})
                self.assertEqual(run(renewed), {'status': 'OK', 'data': row})
                fixture.revoke()
                for old in (expired, renewed):
                    self.assertEqual(run(old), {'status': 'BLOCKED', 'reason': 'REVOKED', 'data': None})
                sample.assert_called_once_with()
            self.assertEqual(fixture.audit, [('BLOCKED', 'EXPIRED'), ('OK', None),
                                             ('BLOCKED', 'REVOKED'), ('BLOCKED', 'REVOKED')])

    def test_t35_wrong_source_or_metric_never_sampled(self):
        for fixture, grant, _, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)
            with patch.object(fixture, '_sample') as sample:
                for bad in (dict(request, source='other'), dict(request, metric='*')):
                    result = fixture.dispatch(bad, origin='orchestrator', grant=grant)
                    self.assertEqual(result['status'], 'BLOCKED')
                sample.assert_not_called()
            self.assertEqual(fixture.audit, [('BLOCKED', 'SCOPE_MISMATCH'),
                                             ('BLOCKED', 'INVALID_FIELDS')])

    def test_t35_decode_error_discards_prior_data_and_detail(self):
        for fixture, grant, row, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)
            with self.subTest(source=grant.source), patch.object(
                    fixture, '_sample', side_effect=[row, ValueError('malformed sample')]) as sample:
                self.assertEqual(fixture.dispatch(request, origin='orchestrator', grant=grant),
                                 {'status': 'OK', 'data': row})
                self.assertEqual(fixture.dispatch(request, origin='orchestrator', grant=grant),
                                 {'status': 'BLOCKED', 'reason': 'INVALID_FIELDS', 'data': None})
                self.assertEqual(sample.call_count, 2)
                self.assertEqual(fixture.audit, [('OK', None), ('BLOCKED', 'INVALID_FIELDS')])

    def test_t18_adapter_denial_requires_fresh_grant(self):
        for fixture, grant, row, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)

            def run(current):
                return fixture.dispatch(request, origin='orchestrator', grant=current)

            with self.subTest(source=grant.source), patch.object(
                    fixture, '_sample', side_effect=[row, PermissionError('detail'), row]) as sample:
                self.assertEqual(run(grant), {'status': 'OK', 'data': row})
                denied = {'status': 'BLOCKED', 'reason': 'REVOKED', 'data': None}
                self.assertEqual(run(grant), denied)
                self.assertEqual(run(grant), denied)
                self.assertEqual(sample.call_count, 2)
                self.assertEqual(fixture.audit, [('OK', None), ('BLOCKED', 'REVOKED'),
                                                 ('BLOCKED', 'REVOKED')])
                self.assertEqual(run(replace(grant, generation=2)), {'status': 'OK', 'data': row})

    def test_t18_late_denial_preserves_reconnected_channel(self):
        for fixture, grant, row, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)
            fresh = replace(grant, generation=grant.generation + 1)

            def run(current):
                return fixture.dispatch(request, origin='orchestrator', grant=current)

            def delayed_denial():
                fixture.revoke()
                raise PermissionError('late adapter detail')

            with self.subTest(source=grant.source):
                denied = {'status': 'BLOCKED', 'reason': 'REVOKED', 'data': None}
                with patch.object(fixture, '_sample', side_effect=delayed_denial) as sample:
                    self.assertEqual(run(grant), denied)
                    self.assertEqual(run(grant), denied)
                    sample.assert_called_once_with()
                self.assertEqual(run(fresh), {'status': 'OK', 'data': row})
                self.assertEqual(fixture.audit, [('BLOCKED', 'REVOKED')] * 2 + [('OK', None)])

    def test_t35_outage_no_replay_or_diagnostics(self):
        for fixture, grant, _, metric in cases():
            request = dict(action='read', source=grant.source, metric=metric)
            fixture.dispatch(request, origin='orchestrator', grant=grant)
            with patch.object(fixture, '_sample', side_effect=TimeoutError('detail')) as sample:
                result = fixture.dispatch(request, origin='orchestrator', grant=grant)
                sample.assert_called_once_with()
            self.assertEqual(result, {'status': 'BLOCKED', 'reason': 'ADAPTER_UNAVAILABLE',
                                      'data': None})
            self.assertEqual(fixture.audit, [('OK', None), ('BLOCKED', 'ADAPTER_UNAVAILABLE')])

    def deny(self, fixture, grant, reason, **kwargs):
        with patch.object(fixture, '_sample') as sample:
            self.assertEqual(fixture.read(grant, **kwargs),
                             {'status': 'BLOCKED', 'reason': reason, 'data': None})
            sample.assert_not_called()

    def test_card_examples_including_zero(self):
        sources = set()
        for fixture, grant, row, metric in cases():
            sources.add(grant.source)
            result = fixture.read(grant)
            self.assertEqual(result, {'status': 'OK', 'data': row})
            result['data'][metric] = -1
            self.assertEqual(fixture.read(grant)['data'], row)
        self.assertEqual(len(sources), 5)

    def test_missing_or_expired(self):
        for fixture, grant, _, _ in cases():
            self.deny(fixture, None, 'NO_GRANT')
            for seconds in (0, -1, True, None):
                self.deny(fixture, replace(grant, seconds_remaining=seconds), 'EXPIRED')

    def test_reconnect_does_not_restore_revoked_access(self):
        for fixture, grant, row, _ in cases():
            self.assertEqual(fixture.read(grant)['data'], row)
            fixture.revoke()
            self.deny(fixture, grant, 'REVOKED')
            fresh = replace(grant, generation=2)
            self.deny(fixture, replace(fresh, resource='other'), 'SCOPE_MISMATCH')
            self.assertEqual(fixture.read(fresh)['data'], row)
            self.deny(fixture, grant, 'REVOKED')

    def test_tenant_and_scope(self):
        for fixture, grant, _, _ in cases():
            self.deny(fixture, replace(grant, tenant='other'), 'TENANT_MISMATCH')
            for change in ({'source': 'other'}, {'resource': 'other'}, {'permissions': ()},
                           {'permissions': grant.permissions + ('publish',)}):
                self.deny(fixture, replace(grant, **change), 'SCOPE_MISMATCH')
            self.deny(MockMetrics('unknown'), grant, 'SCOPE_MISMATCH')

    def test_writes_and_unknown_actions(self):
        for fixture, grant, _, _ in cases():
            for action in ('publish', 'campaign_update', 'spend', 'unknown'):
                self.deny(fixture, grant, 'WRITE_DENIED', action=action)

    def test_invalid_response_rejected_without_retry(self):
        for fixture, grant, row, metric in cases():
            missing = row.copy()
            del missing[metric]
            for bad in (missing, dict(row, extra=1), dict(row, source='other'),
                        *({**row, metric: value} for value in (-1, True, 1.5, None))):
                with patch.object(fixture, '_sample', return_value=bad) as sample:
                    self.assertEqual(fixture.read(grant), {
                        'status': 'BLOCKED', 'reason': 'INVALID_FIELDS', 'data': None})
                    sample.assert_called_once_with()
