"""Static operator boundary and protected input policy; no real DB or secret access."""
import pathlib,sys,unittest
from unittest.mock import patch,Mock
import stat,yaml
DEPLOY=pathlib.Path(__file__).resolve().parents[2]/'deploy/smarton';sys.path.insert(0,str(DEPLOY))
from preflight import validate_ga4_customer_inputs,GA4_CUSTOMER_READER
class OperatorTest(unittest.TestCase):
    def test_default_no_secret_read(self):
        with patch('preflight.exact_protected_folder') as exact:validate_ga4_customer_inputs(pathlib.Path('/fixture'),{},'0');exact.assert_not_called()
    def test_missing_read_authority_or_profile_or_identity(self):
        e={'SMARTON_GA4_CUSTOMER_ENABLE':'1','SMARTON_GA4_CUSTOMER_READ_AUTHORIZED':'1','SMARTON_PROFILE_ENABLE':'1'}
        for k in ('SMARTON_GA4_CUSTOMER_READ_AUTHORIZED','SMARTON_PROFILE_ENABLE'):
            with self.assertRaises(ValueError):validate_ga4_customer_inputs(pathlib.Path('/fixture'),{**e,k:'0'},'1')
        with self.assertRaises(ValueError):validate_ga4_customer_inputs(pathlib.Path('/fixture'),e,'0')
        with self.assertRaises(ValueError):validate_ga4_customer_inputs(pathlib.Path('/fixture'),{**e,'SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE':'1'},'1')
    def test_exact_folder_and_role_only(self):
        e={'SMARTON_GA4_CUSTOMER_ENABLE':'1','SMARTON_GA4_CUSTOMER_READ_AUTHORIZED':'1','SMARTON_PROFILE_ENABLE':'1'}
        with patch('preflight.exact_protected_folder') as f,patch.object(pathlib.Path,'lstat',return_value=Mock(st_size=64)):
            validate_ga4_customer_inputs(pathlib.Path('/fixture'),e,'1');f.assert_called_once_with(pathlib.Path('/fixture/ga4-customer'),(GA4_CUSTOMER_READER,))
        with patch('preflight.exact_protected_folder'),patch.object(pathlib.Path,'lstat',return_value=Mock(st_size=10)):
            with self.assertRaises(ValueError):validate_ga4_customer_inputs(pathlib.Path('/fixture'),e,'1')
    def test_operator_is_separate_and_admin_mode_not_customer(self):
        with patch('preflight.exact_protected_folder'),patch.object(pathlib.Path,'lstat',return_value=Mock(st_size=64,st_mode=stat.S_IFREG|0o440,st_uid=0,st_gid=65534)):
            validate_ga4_customer_inputs(pathlib.Path('/fixture'),{'SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE':'1'},'0')
        with self.assertRaises(ValueError):validate_ga4_customer_inputs(pathlib.Path('/fixture'),{'SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE':'1','SMARTON_PROFILE_OPERATOR_ENABLE':'1'},'0')
    def test_compose_mount_separation_and_no_automatic_apply(self):
        op=yaml.safe_load((DEPLOY/'compose.ga4-customer-operator.yaml').read_text())['services']['ga4-customer-migrate']
        self.assertEqual(op['profiles'],['ga4-customer-operator']);self.assertEqual(op['command'],['ga4_customer_migrate']);self.assertEqual(set(op['secrets']),{'smarton-db-ca.pem','db-admin-password',GA4_CUSTOMER_READER});self.assertTrue(op['read_only']);self.assertEqual(op['restart'],'no')
        self.assertEqual(op['networks'],['database']);self.assertEqual(op['environment']['SMARTON_GA4_CUSTOMER_ENABLE'],'0')
        runtime=yaml.safe_load((DEPLOY/'compose.ga4-customer.yaml').read_text())['services'];self.assertEqual(runtime['customer']['secrets'],[GA4_CUSTOMER_READER]);self.assertNotIn('secrets',runtime['migrate']);self.assertNotIn('db-admin-password',str(runtime))

if __name__=='__main__':unittest.main()
