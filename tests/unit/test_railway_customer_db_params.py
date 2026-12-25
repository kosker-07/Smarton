"""Customer database target and role PKI binding, no real service connections."""
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from internal.runtime import railway_customer_db_params as customer


def pair(cn):
    key=generate_private_key(SECP256R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=1))
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),True)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False)
          .sign(key,hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()),
            cert.serial_number)


class CustomerDBTarget(unittest.TestCase):
    def setUp(self):
        self.scope=tempfile.TemporaryDirectory();self.root=Path(self.scope.name)
        self.addCleanup(self.scope.cleanup)
        self.role="snapshot_reader";self.ca=self.root/"ca.pem"
        cert,key,self.serial=pair(self.role)
        self.write(self.root/(self.role+".crt"),cert);self.write(self.root/(self.role+".key"),key)
        self.write(self.ca,b"fixture server authority path only")
    def write(self,path,contents):
        path.write_bytes(contents);path.chmod(0o400)
    def config(self,host=customer.HOST,role="snapshot_reader",**kw):
        params={"host":host,"port":"5432","dbname":"smarton","user":role,"password":"fixture-only-distinct",
                "sslmode":"verify-full","sslrootcert":str(self.ca),"connect_timeout":"5"}
        params.update(kw)
        return SimpleNamespace(database="smarton",connections={role:params})
    def p(self,config,role="snapshot_reader"):
        with patch.object(customer,"ROLE_DIR",self.root),patch.object(customer,"CA",str(self.ca)):
            return customer.params_for(config,role)
    def test_dedicated_customer_exact_credentials(self):
        params,serial=self.p(self.config())
        self.assertEqual((params["host"],params["user"],serial),(customer.HOST,self.role,self.serial))
        self.assertEqual(params["sslmode"],"verify-full")
    def test_owner_endpoint_rejected_before_file_read(self):
        with patch.object(Path,"lstat",side_effect=AssertionError("file read")):
            with self.assertRaisesRegex(ValueError,"fixed customer database"):
                self.p(self.config("smarton-db.railway.internal"))
    def test_non_customer_roles_rejected_before_file_read(self):
        for role in ("snapshot_owner","owner_password_runtime","role_attempt_runtime","ga4_observation_writer","vault_writer","apple_customer_reader","play_country_status_reader"):
            with patch.object(Path,"lstat",side_effect=AssertionError("file read")):
                with self.assertRaisesRegex(ValueError,"unapproved customer database role"):
                    self.p(self.config(role=role),role)
    def test_no_plaintext_or_hostaddr_override(self):
        for patch_ in ({"sslmode":"require"},{"port":"5443"},{"hostaddr":"127.0.0.1"},{"dbname":"wrong"},{"user":"wrong"}):
            with self.assertRaises(ValueError):self.p(self.config(**patch_))
    def test_mismatched_distinct_role_key_denied(self):
        _,wrong,_=pair("other")
        key=self.root/(self.role+".key");key.chmod(0o600);self.write(key,wrong)
        with self.assertRaisesRegex(ValueError,"mismatch"):self.p(self.config())
    def test_cert_permissions_and_symlink_denied(self):
        crt=self.root/(self.role+".crt");crt.chmod(0o644)
        with self.assertRaises(ValueError):self.p(self.config())
        replacement=self.root/"other.crt";crt.rename(replacement);replacement.chmod(0o400);crt.symlink_to(replacement)
        with self.assertRaises(ValueError):self.p(self.config())
    def test_fixed_owner_helper_not_reused(self):
        old=Path(__file__).parents[2]/"internal/runtime/railway_mtls_closed_db.py"
        self.assertIn('base[\'host\']!=\'smarton-db.railway.internal\'',old.read_text())
        self.assertEqual(len(customer.CUSTOMER_ROLES),19)


if __name__=="__main__":unittest.main(verbosity=2)
