import json,unittest
from internal.runtime.owner_source_register import parse_register,response_rows

def row(source='deepseek',**overrides):
    base=dict(source=source,information='requested',interactive='not_verified',api='not_verified',evidence='reported',as_of='2026-12-20T06:00:00Z',facts=['tested_once_not_connected'])
    base.update(overrides);return base

def raw(rows):return json.dumps({'version':1,'rows':rows})

class Test(unittest.TestCase):
    def test_deepseek_tested_once_not_connected_accepted(self):
        r=response_rows(parse_register(raw([row(source='deepseek')])))[0]
        self.assertEqual(r['api'],'not_verified')
        self.assertEqual(r['interactive'],'not_verified')
        self.assertEqual(r['facts'][0],{'code':'tested_once_not_connected','tr':'Bir kez başarıyla test edildi; uygulamaya henüz bağlı değil.','en':'Tested once successfully; not yet connected to the app.'})
    def test_nvidia_not_marked_tested(self):
        with self.assertRaises(ValueError):parse_register(raw([row(source='nvidia',facts=['tested_once_not_connected'])]))
    def test_nvidia_old_smoke_row_accepted(self):
        r=response_rows(parse_register(raw([row(source='nvidia',api='pending_smoke',facts=['pc_key_authorized_pending_smoke'])])))[0]
        self.assertEqual(r['facts'][0]['code'],'pc_key_authorized_pending_smoke')
        self.assertEqual(r['api'],'pending_smoke')
    def test_pending_smoke_old_fact_accepted(self):
        r=response_rows(parse_register(raw([row(source='deepseek',api='pending_smoke',facts=['pc_key_authorized_pending_smoke'])])))[0]
        self.assertEqual(r['facts'][0]['code'],'pc_key_authorized_pending_smoke')
        self.assertEqual(r['api'],'pending_smoke')
    def test_pending_smoke_rejects_other_api(self):
        with self.assertRaises(ValueError):parse_register(raw([row(source='deepseek',api='requested',facts=['pc_key_authorized_pending_smoke'])]))
    def test_pending_smoke_rejects_verified_interactive(self):
        with self.assertRaises(ValueError):parse_register(raw([row(source='deepseek',api='pending_smoke',interactive='verified',facts=['pc_key_authorized_pending_smoke'])]))
    def test_requires_not_verified_api(self):
        for api in ('requested','not_applicable'):
            with self.subTest(api=api),self.assertRaises(ValueError):parse_register(raw([row(api=api)]))
    def test_requires_not_verified_interactive(self):
        for interactive in ('verified','pending'):
            with self.subTest(interactive=interactive),self.assertRaises(ValueError):parse_register(raw([row(interactive=interactive)]))
    def test_empty_facts_still_allowed(self):
        r=response_rows(parse_register(raw([row(facts=[])])))[0]
        self.assertEqual(r['facts'],[])
    def test_strategy_process_tested_in_ci_not_connected_accepted(self):
        r=response_rows(parse_register(raw([row(source='strategy_process',facts=['tested_in_ci_not_connected'])])))[0]
        self.assertEqual(r['api'],'not_verified')
        self.assertEqual(r['interactive'],'not_verified')
        self.assertEqual(r['facts'][0],{'code':'tested_in_ci_not_connected','tr':"CI'de bir kez başarıyla test edildi; uygulamaya henüz bağlı değil.",'en':'Tested once successfully in CI; not yet connected to the app.'})
    def test_strategy_process_rejects_verified_interactive(self):
        with self.assertRaises(ValueError):parse_register(raw([row(source='strategy_process',interactive='verified',facts=['tested_in_ci_not_connected'])]))
    def test_strategy_process_rejects_requested_api(self):
        with self.assertRaises(ValueError):parse_register(raw([row(source='strategy_process',api='requested',facts=['tested_in_ci_not_connected'])]))
    def test_strategy_process_only_allowed_fact(self):
        with self.assertRaises(ValueError):parse_register(raw([row(source='strategy_process',facts=['tested_once_not_connected'])]))
if __name__=='__main__':unittest.main()
