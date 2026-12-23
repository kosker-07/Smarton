"""Configuration tests; no provider or database requests."""
import unittest
from internal.runtime.launch import load_configuration, LaunchConfigurationError, _ROLES, UnconfiguredIdentityRuntime

class GA4CustomerLaunchTests(unittest.TestCase):
    def setUp(self):
        self.env={'SMARTON_ORIGIN':'https://example.invalid','SMARTON_DATABASE':'smarton'};self.parsed={}
        for role in (*_ROLES,'oidc_challenge_runtime','browser_session_runtime','profile_reader','ga4_customer_reader'):
            key='dsn-'+role
            self.parsed[key]={'host':'db.example.invalid','port':'5432','dbname':'smarton','user':role,'password':'fixture-'+role,'sslmode':'verify-full','sslrootcert':'/run/secrets/smarton-db-ca.pem','connect_timeout':'5'}
            if role in _ROLES:self.env['SMARTON_DB_'+role.upper()]=key
    def load(self):return load_configuration(self.env,lambda s:self.parsed[s])
    def enable(self):
        self.env.update(SMARTON_OIDC_ENABLE='1',SMARTON_PROFILE_ENABLE='1',SMARTON_GA4_CUSTOMER_ENABLE='1',SMARTON_GA4_CUSTOMER_READ_AUTHORIZED='1')
        for role in ('oidc_challenge_runtime','browser_session_runtime','profile_reader','ga4_customer_reader'):
            self.env['SMARTON_DB_'+role.upper()]='dsn-'+role
    def test_default_and_unexpected_reader_fail_closed(self):
        self.assertFalse(self.load().ga4_customer_enabled)
        self.env['SMARTON_DB_GA4_CUSTOMER_READER']='dsn-ga4_customer_reader'
        with self.assertRaises(LaunchConfigurationError):self.load()
    def test_explicit_read_authorization_and_same_database(self):
        self.enable();c=self.load();self.assertTrue(c.ga4_customer_enabled);self.assertTrue(c.profile_enabled);self.assertTrue(c.identity_enabled)
        self.assertEqual(c.connections['ga4_customer_reader']['user'],'ga4_customer_reader')
        self.assertNotIn('fixture-',repr(c))
    def test_missing_authority_oidc_profile_and_operator_conflict(self):
        self.enable()
        for k in ('SMARTON_OIDC_ENABLE','SMARTON_PROFILE_ENABLE','SMARTON_GA4_CUSTOMER_READ_AUTHORIZED'):
            self.env[k]='0'
            with self.assertRaises(LaunchConfigurationError):self.load()
            self.env[k]='1'
        self.env['SMARTON_GA4_CUSTOMER_OPERATOR_ENABLE']='1'
        with self.assertRaises(LaunchConfigurationError):self.load()
    def test_missing_role_wrong_credential_host_and_tls(self):
        self.enable();del self.env['SMARTON_DB_GA4_CUSTOMER_READER']
        with self.assertRaises(LaunchConfigurationError):self.load()
        self.env['SMARTON_DB_GA4_CUSTOMER_READER']='dsn-ga4_customer_reader'
        role=self.parsed['dsn-ga4_customer_reader']
        for k,value in [('user','ga4_observation_writer'),('password',self.parsed['dsn-profile_reader']['password']),('host','other.example.invalid'),('sslmode','require')]:
            saved=role[k];role[k]=value
            with self.assertRaises(LaunchConfigurationError):self.load()
            role[k]=saved
    def test_unconfigured_identity_never_forwards_observation(self):
        calls=[];app=UnconfiguredIdentityRuntime(lambda e,s:calls.append(e))
        response=[];body=app({'PATH_INFO':'/v1/observations/ga4/latest','QUERY_STRING':'','REQUEST_METHOD':'GET'},lambda status,headers:response.append((status,headers)))
        self.assertEqual(b''.join(body),b'{}');self.assertEqual(response[0][0],'503 Service Unavailable');self.assertFalse(calls)

if __name__=='__main__':unittest.main()
