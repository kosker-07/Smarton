"""Disposable review-only profile contract checks; never actual signed chain acceptance."""
import unittest
import secrets
from dataclasses import astuple
from internal.vault.customer_keys import VaultCipher
from pathlib import Path
from unittest.mock import patch
from psycopg.conninfo import make_conninfo
from internal.runtime import provider_openai_broker_positive_review as legacy
from internal.runtime import provider_openai_broker_signed_mtls_review as signed

def dsn(role,**changes):
    values=dict(host=signed.HOST,port=signed.PORT,dbname=signed.DB,user=role,
        password='fictional-not-a-db-password-'+('m' if role==signed.ROLE else 'c')*32,sslmode='verify-full',
        sslrootcert=str(signed.ROOT/signed.CA),sslcert=str(signed.ROOT/signed.CERTS[role]),
        sslkey=str(signed.ROOT/signed.KEYS[role]),connect_timeout='3')
    values.update(changes)
    return make_conninfo(**values).encode()

class SignedA01BrokerMTLSProfile(unittest.TestCase):
    def test_historical_catalog_guard_unchanged(self):
        self.assertTrue(legacy.CanonicalAdmissionReview._catalog_allowed('smarton_w07_service'))
        self.assertFalse(legacy.CanonicalAdmissionReview._catalog_allowed('smarton'))
        self.assertTrue(signed.SignedCatalogAdmission._catalog_allowed('smarton'))
        self.assertFalse(signed.SignedCatalogAdmission._catalog_allowed('smarton_w07_service'))
    def test_exact_two_roles_keep_native_tls_parameters(self):
        parsed=[signed.mtls_dsn(dsn(r),r) for r in signed.ROLES]
        self.assertEqual({x['user'] for x in parsed},set(signed.ROLES))
        for row in parsed:
            self.assertEqual((row['host'],row['port'],row['dbname'],row['sslmode']),('127.0.0.1','5432','smarton','verify-full'))
            self.assertEqual(row['sslcert'],str(signed.ROOT/signed.CERTS[row['user']]))
            self.assertEqual(row['sslkey'],str(signed.ROOT/signed.KEYS[row['user']]))
    def test_external_legacy_and_non_exact_endpoints_denied(self):
        for change in ({'host':'api.openai.com'},{'host':'localhost'},{'port':'55432'},{'dbname':'smarton_w07_service'},{'hostaddr':'127.0.0.1'}):
            with self.subTest(change=change),self.assertRaises(Exception):signed.mtls_dsn(dsn(signed.ROLE,**change),signed.ROLE)
    def test_missing_weakened_cross_role_and_ambient_paths_denied(self):
        for change in ({'sslmode':'require'},{'sslcert':''},{'sslkey':''},{'sslcert':str(signed.ROOT/signed.CERTS[signed.CANONICAL_ROLE])},
                       {'sslkey':str(signed.ROOT/signed.KEYS[signed.CANONICAL_ROLE])},{'sslrootcert':'/tmp/unknown-ca'},{'sslkey':'/tmp/borrowed-key'},
                       {'user':signed.CANONICAL_ROLE},{'password':'short'},{'options':'-c search_path=public'}):
            with self.subTest(change=change),self.assertRaises(Exception):signed.mtls_dsn(dsn(signed.ROLE,**change),signed.ROLE)
    def test_profile_default_off_no_ambient_authority(self):
        with patch.object(signed.os,'geteuid',return_value=42042),patch.object(signed.os,'getuid',return_value=42042),patch.object(signed.os,'getgroups',return_value=[]):
            with patch.dict(signed.os.environ,{},clear=True),self.assertRaises(legacy.Blocked):signed.startup(3,None,5,7)
            with patch.dict(signed.os.environ,{'SMARTON_PROVIDER_BROKER_ENABLE':signed.ENABLE,'OPENAI_API_KEY':'must-not-use'},clear=True),self.assertRaises(legacy.Blocked):signed.startup(3,None,5,7)
    def test_enrollment_material_is_exact_and_no_legacy_fixed_fallback(self):
        key=secrets.token_bytes(32)
        record=VaultCipher(lambda version:key,'fixture-v1').encrypt('synthetic-tenant',1,'sk-synthetic-never-sent-a01')
        adapter=object.__new__(signed.SignedCatalogAdmission)
        adapter._enrollment=key
        self.assertEqual(adapter._decrypt_fixture_credential('synthetic-tenant',astuple(record)),'sk-synthetic-never-sent-a01')
        adapter._enrollment=secrets.token_bytes(32)
        with self.assertRaises(Exception):adapter._decrypt_fixture_credential('synthetic-tenant',astuple(record))
        with self.assertRaises(Exception):legacy.CanonicalAdmissionReview._decrypt_fixture_credential(adapter,'synthetic-tenant',astuple(record))
    def test_mount_inventory_explicit_distinct(self):
        self.assertEqual(len(signed.INVENTORY),9)
        with self.assertRaises(legacy.Blocked):signed._read_inventory(Path('/tmp/another-mount'),42042)

if __name__=='__main__':unittest.main()
