import os,tempfile,time,unittest
from hashlib import sha256
from pathlib import Path
from internal.runtime.worker import WorkerScope
from internal.runtime.worker_authority import PrivateDraftStore,_plan,_json
from internal.skills.role_execution import ExecutionKey

class ProductionWorker(unittest.TestCase):
    def setUp(self):
        self.scope=WorkerScope("tenant","subject","actor")
        self.plan=dict(mode="customer_api_key",tenant="tenant",subject="subject",actor="actor",job="draft",database="db",
            expires_at=int(time.time())+100,scope_grant_id="scope",model="gpt-approved",
            cap_microusd=1000,configuration_sha256="a"*64,payload_sha256="b"*64,approved_input_tokens=100,
            input_rate=100,output_rate=200,max_output_tokens=100,credential_ref="ref-key",
            ga4_account="ga4",ga4_receipt_sha="c"*64,ga4_day="2026-12-20",ga4_asof="2026-12-21T00:00:00Z",
            ga4_sessions=0,inputs=[dict(id="agg",kind="authorized_aggregate_marketing_results",sha256="d"*64),
                dict(id="metric",kind="metric_definitions",sha256="e"*64),dict(id="period",kind="matching_currency_period",sha256="f"*64)])
    def test_positive_cap_mandatory_and_exact_scope(self):
        self.assertEqual(_plan(_json(self.plan),self.scope),self.plan)
        for change in ({"cap_microusd":0},{"cap_microusd":None},{"cap_microusd":True},{"cap_microusd":1,"input_rate":10**12},
                       {"mode":"local_chatgpt"},{"model":"gpt-fixture-only"},{"tenant":"wrong"},{"expires_at":1},{"ga4_sessions":True},{"ga4_receipt_sha":"bad"}):
            with self.subTest(change=change),self.assertRaises(ValueError):
                _plan(_json({**self.plan,**change}),self.scope)
    def test_draft_volume_exact_immutable_and_scope(self):
        with tempfile.TemporaryDirectory() as d:
            store=PrivateDraftStore(d)
            try:
                key=ExecutionKey("tenant","subject","job","worker",1)
                other=ExecutionKey("other","subject","job","worker",1)
                raw=b'{"draft":"test"}';digest=sha256(raw).hexdigest()
                self.assertTrue(store.put(key,digest,raw))
                self.assertTrue(store.put(key,digest,raw))
                self.assertFalse(store.contains(other,digest))
                with self.assertRaises(ValueError):store.put(key,digest,b"other")
                files=list(Path(d).iterdir());self.assertEqual(len(files),1)
                self.assertEqual(files[0].stat().st_mode&0o777,0o600)
                files[0].unlink();files[0].symlink_to("/dev/null")
                self.assertFalse(store.contains(key,digest))
                with self.assertRaises(ValueError):store.put(key,digest,raw)
            finally:store.close()
    def test_insecure_directory_denied(self):
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d,0o755)
            with self.assertRaises(ValueError):PrivateDraftStore(d)
