import unittest

from internal.scenarios.foundation import Sample, rehearse


class TestMockFoundation(unittest.TestCase):
    def test_zero_ad_budget_permits_organic_rehearsal(self):
        self.assertEqual(rehearse(Sample()), {
            'scope': 'mock', 'status': 'dry_run', 'proposal': 'revise_listing',
            'steps': ['tenant', 'metrics', 'strategy', 'A15', 'budget'],
            'projected_operating_cents': 1, 'projected_ad_cents': 0,
        })

    def test_strategy_uses_source_metrics(self):
        self.assertEqual(rehearse(Sample(installs=8))['proposal'], 'monitor_listing')

    def assert_stops(self, step, **changes):
        result = rehearse(Sample(**changes))
        self.assertEqual(result['status'], 'blocked')
        self.assertEqual(result['steps'][-1], step)
        self.assertNotIn('projected_operating_cents', result)
        if step in ('tenant', 'metrics'):
            self.assertNotIn('proposal', result)

    def test_wrong_tenant_stops_before_read(self):
        self.assert_stops('tenant', source_tenant='other')

    def test_disconnected_or_inconsistent_metrics_stop_planning(self):
        self.assert_stops('metrics', connected=False)
        self.assert_stops('metrics', visits=0, installs=0)
        self.assert_stops('metrics', installs=81)
        self.assert_stops('metrics', installs=True)
        self.assert_stops('metrics', visits=None)

    def test_review_cannot_be_skipped_or_self_approved(self):
        self.assert_stops('A15', review_allowed=False)
        self.assert_stops('A15', review_context=' ')
        self.assert_stops('A15', review_context=' mock-planning ')

    def test_no_transfer_from_ad_budget(self):
        self.assert_stops('budget', operating_cents=0, ad_cents=100)

    def test_invalid_cents(self):
        for cents in (-1, 1.5, True):
            self.assert_stops('budget', operating_cents=cents)
            self.assert_stops('budget', ad_cents=cents)
