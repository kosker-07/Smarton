"""No real credential or service access; exact mount/activation contract only."""
import pathlib,sys,unittest,stat
from unittest.mock import patch,Mock
import yaml
DEPLOY=pathlib.Path(__file__).resolve().parents[2]/'deploy/smarton';sys.path.insert(0,str(DEPLOY))
from preflight import validate_a13_inputs,A13_CUSTOMER_READER,A13_OPERATOR_WRITERS

class OperatorTest(unittest.TestCase):
    def test_default_no_mount_or_read(self):
        with patch('preflight.exact_protected_folder') as f:validate_a13_inputs(pathlib.Path('/fixture'),{},'0');f.assert_not_called()
    def test_explicit_read_scope(self):
        root=pathlib.Path('/fixture');env={'SMARTON_A13_CUSTOMER_ENABLE':'1','SMARTON_A13_CUSTOMER_READ_AUTHORIZED':'1','SMARTON_GA4_CUSTOMER_ENABLE':'1','SMARTON_PROFILE_ENABLE':'1'}
        with patch('preflight.exact_protected_folder') as f,patch.object(pathlib.Path,'lstat',return_value=Mock(st_size=64)):
            validate_a13_inputs(root,env,'1');f.assert_called_once_with(root/'a13'/'customer',(A13_CUSTOMER_READER,))
        for k in ('SMARTON_A13_CUSTOMER_READ_AUTHORIZED','SMARTON_GA4_CUSTOMER_ENABLE','SMARTON_PROFILE_ENABLE'):
            with self.assertRaises(ValueError):validate_a13_inputs(root,{**env,k:'0'},'1')
        with self.assertRaises(ValueError):validate_a13_inputs(root,env,'0')
        with self.assertRaises(ValueError):validate_a13_inputs(root,{**env,'SMARTON_A13_CUSTOMER_OPERATOR_ENABLE':'1'},'1')
    def test_operator_dedicated_only(self):
        root=pathlib.Path('/fixture');env={'SMARTON_A13_CUSTOMER_OPERATOR_ENABLE':'1'}
        with patch('preflight.exact_protected_folder') as f,patch.object(pathlib.Path,'lstat',return_value=Mock(st_size=64,st_mode=stat.S_IFREG|0o440,st_uid=0,st_gid=65534)):
            validate_a13_inputs(root,env,'0');self.assertEqual(f.call_count,2)
            f.assert_any_call(root/'a13'/'operator',A13_OPERATOR_WRITERS)
        for k in ('SMARTON_PROFILE_OPERATOR_ENABLE','SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE','SMARTON_GA4_CUSTOMER_ENABLE','SMARTON_PROFILE_ENABLE'):
            with self.assertRaises(ValueError):validate_a13_inputs(root,{**env,k:'1'},'0')
    def test_compose_operator_and_customer_only_mounts(self):
        op=yaml.safe_load((DEPLOY/'compose.a13-operator.yaml').read_text())['services']['a13-migrate']
        self.assertEqual(op['profiles'],['a13-operator']);self.assertEqual(op['command'],['a13_migrate']);self.assertTrue(op['read_only']);self.assertEqual(op['networks'],['database']);self.assertEqual(op['restart'],'no')
        self.assertEqual(set(op['secrets']),{'db-admin-password','smarton-db-ca.pem',A13_CUSTOMER_READER,*A13_OPERATOR_WRITERS})
        services=yaml.safe_load((DEPLOY/'compose.a13-customer.yaml').read_text())['services']
        self.assertEqual(services['customer']['secrets'],[A13_CUSTOMER_READER]);self.assertNotIn('secrets',services['migrate']);self.assertNotIn('db-admin-password',str(services))
        self.assertTrue(all(w not in str(services) for w in A13_OPERATOR_WRITERS))
    def test_source_exact_and_customer_no_operator_module(self):
        from internal.db.a13_migration import _sources,PLAN
        self.assertEqual([(v,h) for v,h,_ in _sources()],[(v,h) for v,_,h in PLAN])
        image=(DEPLOY/'Dockerfile.migrate').read_text()
        self.assertIn('internal/db/a13_migration.py',image)
        self.assertTrue(all(name in image for _,name,_ in PLAN))
        customer=(DEPLOY.parents[1]/'Dockerfile.customer').read_text()
        self.assertNotIn('internal/db/',customer)
if __name__=='__main__':unittest.main()
