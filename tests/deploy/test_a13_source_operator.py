"""No credentials or network: fail-closed source/ledger/role and isolated mounts."""
import pathlib,sys,stat,unittest
from unittest.mock import patch,Mock
ROOT=pathlib.Path(__file__).resolve().parents[2];DEPLOY=ROOT/'deploy/smarton'
sys.path.insert(0,str(DEPLOY))
from preflight import validate_a13_inputs
from internal.db import a13_source_migration as m
from internal.db.a13_migration import PLAN,VERSION as OLD
from internal.db.migration_authority import MigrationBlocked

class SourceOperatorTests(unittest.TestCase):
    def test_pin_and_wrapper(self):
        self.assertEqual(OLD,'023_a13_preapproved_claim')
        self.assertEqual(m.VERSION,'024_a13_ga4_source_lineage')
        self.assertIn('CREATE TABLE snapshot_v1.a13_ga4_lineage',m._source())
        self.assertNotIn('\nCOMMIT;',m._source())
        with patch.object(pathlib.Path,'read_bytes',return_value=b'BEGIN;\nCOMMIT;\n'):
            with self.assertRaisesRegex(MigrationBlocked,'a13_024_source_pin'):m._source()
    def test_ledger_requires_exact_023_then_024(self):
        rows=[(v,h,'c'*64) for v,_,h in PLAN]+[(m.VERSION,m.PIN,'d'*64)]
        db=Mock()
        with patch.object(m,'_lineage_acl') as acl,patch.object(m,'_combined',return_value='d'*64):
            m._verified(db,rows,0);acl.assert_called_once_with(db)
            for invalid in (rows[:-1],rows+[(m.VERSION,m.PIN,'d'*64)],rows[:-1]+[(m.VERSION,'a'*64,'d'*64)]):
                with self.assertRaisesRegex(MigrationBlocked,'a13_024_exact_history'):m._verified(db,invalid,0)
        with patch.object(m,'_lineage_acl'),patch.object(m,'_combined',return_value='c'*64):
            with self.assertRaisesRegex(MigrationBlocked,'a13_024_catalog_drift'):m._verified(db,rows,0)
    def test_source_operator_no_customer_secrets(self):
        root=pathlib.Path('/fixture');env={'SMARTON_A13_SOURCE_OPERATOR_ENABLE':'1'}
        with patch('preflight.exact_protected_folder') as f,patch.object(pathlib.Path,'lstat',return_value=Mock(st_size=64,st_mode=stat.S_IFREG|0o440,st_uid=0,st_gid=65534)):
            validate_a13_inputs(root,env,'0');f.assert_not_called()
        with self.assertRaises(ValueError):validate_a13_inputs(root,env,'1')
        for k in ('SMARTON_A13_CUSTOMER_OPERATOR_ENABLE','SMARTON_A13_CUSTOMER_ENABLE','SMARTON_A13_SOURCE_ENABLE','SMARTON_PROFILE_ENABLE','SMARTON_GA4_CUSTOMER_ENABLE'):
            with self.assertRaises(ValueError):validate_a13_inputs(root,{**env,k:'1'},'0')
    def test_source_customer_requires_existing_a13_scope(self):
        root=pathlib.Path('/fixture')
        with self.assertRaises(ValueError):validate_a13_inputs(root,{'SMARTON_A13_SOURCE_ENABLE':'1'},'0')
        env={'SMARTON_A13_SOURCE_ENABLE':'1','SMARTON_A13_CUSTOMER_ENABLE':'1','SMARTON_A13_CUSTOMER_READ_AUTHORIZED':'1',
             'SMARTON_GA4_CUSTOMER_ENABLE':'1','SMARTON_PROFILE_ENABLE':'1'}
        with patch('preflight.exact_protected_folder') as f,patch.object(pathlib.Path,'lstat',return_value=Mock(st_size=64)):
            validate_a13_inputs(root,env,'1');f.assert_called_once()
        with self.assertRaises(ValueError):validate_a13_inputs(root,{**env,'SMARTON_A13_SOURCE_OPERATOR_ENABLE':'1'},'1')
    def test_exact_compose_and_image_inventory(self):
        op=(DEPLOY/'compose.a13-source-operator.yaml').read_text()
        for line in ('profiles: [a13-source-operator]','command: [a13_source_migrate]',
                     'secrets: [smarton-db-ca.pem, db-admin-password]','read_only: true',
                     'networks: [database]',"restart: 'no'"):
            self.assertIn(line,op)
        self.assertNotIn('smarton-a13-customer-reader-password',op)
        self.assertNotIn('smarton-a13-projection-writer-password',op)
        self.assertNotIn('smarton-a13-promotion-writer-password',op)
        image=(DEPLOY/'Dockerfile.migrate').read_text()
        self.assertIn(m.SOURCE,image);self.assertIn('internal/db/a13_source_migration.py',image)
        self.assertNotIn('internal/db/',(ROOT/'Dockerfile.customer').read_text())

if __name__=='__main__':unittest.main()
