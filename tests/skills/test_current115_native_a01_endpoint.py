"""Pure native current115 endpoint profile tests, no socket or real credential."""
from datetime import datetime,timedelta,timezone
from hashlib import sha256
from pathlib import Path
import unittest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from psycopg.conninfo import make_conninfo
from internal.runtime.current115_native_a01_endpoint_profile import (
    SCOPE,PURPOSE,HOST,DB,BROKER,WORKER,REVIEWER,BROKER_ROOT,REVIEW_ROOT,parse_approval,native_dsn,validate_client_material,
)
class NativeEndpointTests(unittest.TestCase):
    def setUp(self):
        self.now=int(datetime.now(timezone.utc).timestamp());self.plan="b"*64;self.req="c"*64
        self.raw=("\n".join((SCOPE,"1234567890123456789","a"*64,self.plan,"172.24.0.0/16",self.req,str(self.now+600),PURPOSE))+"\n").encode()
        self.approval=self.parse(self.raw)
    def parse(self,raw,**kw):
        args=dict(expected_sha256=sha256(raw).hexdigest(),expected_archive_plan_sha256=self.plan,expected_request_sha256=self.req,now=self.now)
        args.update(kw);return parse_approval(raw,**args)
    def test_exact_root_record_and_claim_only_denied(self):
        self.assertEqual(self.approval.native_request_sha256,self.req)
        for bad in (self.raw.replace(PURPOSE.encode(),b"SMARTON_CURRENT115_NATIVE_PROSPECTIVE_CHAIN_DISPOSABLE_V1"),
            self.raw.replace(b"172.24.0.0/16",b"127.0.0.0/16"),self.raw.replace(b"172.24.0.0/16",b"8.8.0.0/16"),
            self.raw.replace(str(self.now+600).encode(),str(self.now-1).encode()),self.raw+b"extra\n",
            self.raw.replace(self.plan.encode(),b"d"*64),self.raw.replace(self.req.encode(),b"d"*64)):
            with self.subTest():
                with self.assertRaises(ValueError):self.parse(bad)
        with self.assertRaises(ValueError):self.parse(self.raw,expected_sha256="0"*64)
    def dsn(self,role,**changes):
        root=REVIEW_ROOT if role==REVIEWER else BROKER_ROOT
        d=dict(host=HOST,hostaddr="172.24.1.2",port="5432",dbname=DB,user=role,sslmode="verify-full",
          sslrootcert=str(root/"server-ca.pem"),sslcert=str(root/(role+".pem")),sslkey=str(root/(role+".key")),
          password="synthetic-fixture-password-only-"+("x"*32),connect_timeout="3")
        d.update(changes);return make_conninfo(**d).encode()
    def validate(self,role,raw,**kw):
        a=dict(role=role,approval=self.approval,expected_hostaddr="172.24.1.2",now=self.now,process_expires_at=self.now+60);a.update(kw)
        return native_dsn(raw,**a)
    def test_exact_private_mtls_target_and_no_fallback(self):
        for role in (BROKER,WORKER,REVIEWER):
            self.assertEqual(self.validate(role,self.dsn(role))["hostaddr"],"172.24.1.2")
        for c in (dict(host="127.0.0.1"),dict(hostaddr="172.24.1.3"),dict(hostaddr="8.8.8.8"),dict(sslmode="require"),
          dict(user=WORKER),dict(options="-c search_path=public"),dict(sslrootcert=str(REVIEW_ROOT/"client-ca.pem"))):
            with self.subTest():
                with self.assertRaises(ValueError):self.validate(REVIEWER,self.dsn(REVIEWER,**c))
        with self.assertRaises(ValueError):self.validate(REVIEWER,self.dsn(REVIEWER,hostaddr="172.24.0.0"),expected_hostaddr="172.24.0.0")
        with self.assertRaises(ValueError):self.validate(REVIEWER,self.dsn(REVIEWER),process_expires_at=self.now+121)
    def certificate(self,name,*,issuer=None,issuer_key=None,ca=False,client=False):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
        now=datetime.now(timezone.utc)
        b=x509.CertificateBuilder().subject_name(subject).issuer_name(issuer.subject if issuer else subject).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(seconds=30)).not_valid_after(now+timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True)
        if client:b=b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),critical=True)
        return b.sign(issuer_key or key,hashes.SHA256()),key
    def test_distinct_trust_and_actual_signature_key_checks(self):
        server,_=self.certificate("fixture-server-ca",ca=True);client,ck=self.certificate("fixture-client-ca",ca=True)
        leaf,key=self.certificate(REVIEWER,issuer=client,issuer_key=ck,client=True)
        kp=lambda k:k.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())
        digest=lambda c:sha256(c.public_bytes(Encoding.DER)).hexdigest()
        args=dict(role=REVIEWER,server_ca_pem=server.public_bytes(Encoding.PEM),client_ca_pem=client.public_bytes(Encoding.PEM),
          certificate_pem=leaf.public_bytes(Encoding.PEM),key_pem=kp(key),expected_server_ca_sha256=digest(server),
          expected_client_ca_sha256=digest(client),expected_certificate_sha256=digest(leaf),now=self.now)
        self.assertEqual(validate_client_material(**args),leaf)
        fake,fk=self.certificate("fixture-client-ca",ca=True)
        # Same subject/issuer spelling but wrong issuer key must fail cryptographically.
        for change in (dict(server_ca_pem=args["client_ca_pem"],expected_server_ca_sha256=digest(client)),
                      dict(client_ca_pem=fake.public_bytes(Encoding.PEM),expected_client_ca_sha256=digest(fake)),
                      dict(key_pem=kp(fk)),dict(role=WORKER),dict(expected_certificate_sha256="0"*64)):
            with self.subTest():
                with self.assertRaises(ValueError):validate_client_material(**{**args,**change})
if __name__=="__main__":unittest.main()
