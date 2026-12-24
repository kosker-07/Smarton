import pathlib,unittest
ROOT=pathlib.Path(__file__).resolve().parents[2]
class CollectorPackage(unittest.TestCase):
    def test_worker_image_import_files(self):
        docker=(ROOT/'Dockerfile.worker').read_text()
        ignore=(ROOT/'Dockerfile.worker.dockerignore').read_text()
        required=('internal/runtime/a13_claim.py','internal/runtime/a13_promotion.py','internal/runtime/a13_draft_projection.py','internal/runtime/a13_projection_repository.py','internal/runtime/a13_customer_repository.py','internal/runtime/a13_collect_launch.py','internal/contracts/provider_response.py')
        for path in required:
            self.assertIn(path,docker);self.assertIn('!'+path,ignore)
    def test_recollection_isolated_and_readonly(self):
        rec=(ROOT/'deploy/smarton/compose.a13-recollect.yaml').read_text()
        self.assertIn('private-drafts:/var/lib/smarton/private-drafts:ro',rec)
        self.assertIn('networks: [database]',rec)
        self.assertIn('smarton-a13-projection-writer-dsn',rec)
        self.assertIn('target: smarton-a13-collection-plan.json',rec)
        for secret in ('smarton-vault-master','smarton-role-attempt-dsn','smarton-queue-runtime-dsn','smarton-a13-promotion-writer-dsn','db-admin-password','smarton-provider-authorization'):
            self.assertNotIn(secret,rec)
        runtime=(ROOT/'deploy/smarton/compose.delivery-worker.yaml').read_text()
        self.assertIn('SMARTON_A13_PROJECTION_COLLECT_ENABLE',runtime)
        self.assertIn('smarton-a13-projection-writer-dsn',runtime)
        for name in ('compose.yaml','compose.a13-customer.yaml'):
            path=ROOT/'deploy/smarton'/name
            if path.exists():
                customer=path.read_text()
                self.assertNotIn('private-drafts',customer);self.assertNotIn('projection-writer',customer)
if __name__=='__main__':unittest.main()
