import unittest
from signed_a01_supervisor_status import diagnostic,worker_status,setup_status,STAGES
class StatusTest(unittest.TestCase):
    def test_all_exact_stages(self):
        for stage in STAGES:self.assertEqual(diagnostic(("REVIEW_BLOCKED "+stage+" QueryCanceled\n").encode()),stage+" QueryCanceled")
    def test_unapproved_stage_and_error(self):
        for raw in (b"REVIEW_BLOCKED credential_secret QueryCanceled",b"REVIEW_BLOCKED preflight customer_private_token",b"REVIEW_BLOCKED preflight Blocked secret",b"prefix REVIEW_BLOCKED preflight Blocked",b"REVIEW_BLOCKED preflight Blocked\x00"):self.assertIsNone(diagnostic(raw))
    def test_no_raw_process_output(self):
        self.assertEqual(diagnostic(b"private fixture bytes\nREVIEW_BLOCKED canonical_dispatch Blocked\nprivate suffix"),"canonical_dispatch Blocked")
    def test_exact_worker(self):
        x=b'{"private_dsns_denied":true,"ip_denied":true,"no_ipc_payload":false}'
        self.assertEqual(worker_status(x),{"private_dsns_denied":True,"ip_denied":True,"no_ipc_payload":False})
    def test_worker_unknown_fields_types_and_broken_output(self):
        for x in (b"TimeoutError",b"{}",b'{"private_dsns_denied":1,"ip_denied":true,"no_ipc_payload":true}',b'{"private_dsns_denied":true,"ip_denied":true,"no_ipc_payload":true,"raw":"private"}'):self.assertIsNone(worker_status(x))
    def test_setup_exact(self):
        self.assertEqual(setup_status(b'{"broker_setup_failure":"TimeoutError","line":100}'),{"broker_setup_failure":"TimeoutError","line":100})
    def test_setup_rejects_unknown_fields_or_values(self):
        for x in (b"raw",b'{"broker_setup_failure":"private_secret","line":10}',b'{"broker_setup_failure":"Blocked","line":true}',b'{"broker_setup_failure":"Blocked","line":1,"secret":"private"}'):self.assertEqual(setup_status(x),{"broker_output":"unexpected"})
if __name__=="__main__":unittest.main()
