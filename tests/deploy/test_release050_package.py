import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
class PackageTests(unittest.TestCase):
    def test_customer_exact_copy_and_no_worker_paths(self):
        text=(ROOT/'Dockerfile.customer').read_text()
        ignore=(ROOT/'Dockerfile.customer.dockerignore').read_text()
        for n in ('customer.py','launch.py','public_oidc.py','session_http.py','profile_repository.py','ga4_customer_repository.py','a13_customer_repository.py','gm_readiness_repository.py','ga4_extended_customer_repository.py','gm_final_status_repository.py'):
            self.assertIn('internal/runtime/'+n,text);self.assertIn('!internal/runtime/'+n,ignore)
        self.assertIn('internal/connectors/ga4_extended_contract.py',text);self.assertIn('!internal/connectors/ga4_extended_contract.py',ignore)
        self.assertNotIn('COPY internal/runtime/ /app/internal/runtime/',text)
        self.assertNotIn('!internal/runtime/*.py',ignore)
        for n in ('worker_authority.py','gm_worker.py','gm_input_repository.py','a13_projection_repository.py','a02_a14_review.py','gm_final_review.py','ga4_extended.py'):
            self.assertNotIn(n,text);self.assertNotIn(n,ignore)
    def test_role_worker_exact_modules(self):
        text=(ROOT/'Dockerfile.worker').read_text();ignore=(ROOT/'Dockerfile.worker.dockerignore').read_text()
        for n in ('a01_worker.py','a02_worker.py','a14_worker.py','gm_worker.py','a01_public_evidence.py','a02_typed_evidence.py','a14_historical_evidence.py','a14_aggregate_repository.py','gm_input_repository.py','a02_a14_review.py','gm_atomic_hold.py','gm_final_review.py'):
            self.assertIn('internal/runtime/'+n,text);self.assertIn('!internal/runtime/'+n,ignore)
        self.assertIn('internal/budget/postgres.py',text);self.assertIn('!internal/budget/postgres.py',ignore)
        self.assertIn('USER 65534:65534',text)
        self.assertNotIn('internal/db/',text)
if __name__=='__main__':unittest.main()
