"""Pure exact continued-phase rendering with actual generated CA/CRL crypto.
No database/container start, HBA write, certificate login, role or grant.
"""
from pathlib import Path
from datetime import datetime,timezone,timedelta
import json,time,unittest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from internal.runtime.current115_product_test_native_identity import canonical,digest
from internal.runtime.current115_product_test_canonical_binding import parse_binding,ROLES
from tests.deploy import current115_product_test_continued_runtime_profile as p
from test_current115_product_test_canonical_customer_source import fixture
ROOT=Path(__file__).resolve().parents[2]
def make_ca(cn,now,key=None,revoked=False):
    key=key or rsa.generate_private_key(public_exponent=65537,key_size=2048);name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)]);at=datetime.fromtimestamp(now,timezone.utc)
    cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(at-timedelta(seconds=5)).not_valid_after(at+timedelta(minutes=3)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).add_extension(x509.KeyUsage(False,False,False,False,False,True,True,None,None),critical=True).sign(key,hashes.SHA256())
    builder=x509.CertificateRevocationListBuilder().issuer_name(name).last_update(at-timedelta(seconds=5)).next_update(at+timedelta(minutes=3))
    if revoked:builder=builder.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(1).revocation_date(at-timedelta(seconds=3)).build())
    crl=builder.sign(key,hashes.SHA256())
    return cert.public_bytes(Encoding.PEM),crl.public_bytes(Encoding.PEM),key
class Cases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.now=int(time.time());v,_,binding,native,identity=fixture()
        scratch={"source_container_id":"source","source_volume":"old","source_image_id":"old-image","source_archive_sha":v["source_archive_sha"],"target_container_id":"target","target_volume":"new","target_image_id":"continued-image","network_id":"net","network_name":"net-name","private_cidr":v["business_cidr"],"db_ip":v["business_db_ip"],"customer_business_ip":v["customer_business_ip"],"reviewer_business_ip":"10.234.23.4","cluster_identifier":native.cluster,"journal_sha":native.journal_sha,"plan_sha":v["profile_plan_sha"],"approval_mount_sha":native.digest}
        sha=digest(canonical(scratch)[:-1]);v.update(scratch_identity_commitment_sha=sha,product_environment_sha=sha)
        raw=canonical(v);cls.b=parse_binding(raw,expected_sha=digest(raw),native=native,identity=identity,expected_native_policy_sha=v["native_key_policy_sha"],expected_reviewer_policy_sha=v["product_identity_policy_sha"],expected_scratch_sha=sha,now=cls.now)
        cls.scratch=scratch
        server,_,cls.serverkey=make_ca(p.SERVER_CN,cls.now);customer,cc,cls.ck=make_ca(p.CUSTOMER_CN,cls.now);start,sc,cls.sk=make_ca(p.START_CN,cls.now);a01,ac,cls.ak=make_ca(p.A01_CN,cls.now)
        cls.client_policy=dict(start_client_ip="10.234.23.5",a01_client_ip="10.234.23.6",server_ca_sha=digest(server),start_client_ca_sha=digest(start),a01_client_ca_sha=digest(a01))
        cls.kw=dict(binding=cls.b,scratch=scratch,client_policy=cls.client_policy,server_ca=server,customer_ca=customer,customer_crl=cc,customer_ca_sha=digest(customer),start_ca=start,start_crl=sc,a01_ca=a01,a01_crl=ac,now=cls.now)
    def get(self,phase,**changes):return p.pure_projection(phase=phase,**(self.kw|changes))
    def test_exact_customer_only_hba_and_initial_tls_unchanged(self):
        entry=(ROOT/"deploy/smarton/customer-current115-product-test-business-runtime/entry.sh").read_text()
        fixed=entry.split('cat > "$r/pg_hba.conf" <<EOF\n')[1].split("\nEOF",1)[0]+"\n"
        fixed=fixed.replace("$roles",",".join(p.CUSTOMER_ROLES)).replace("$app_ip",self.scratch["customer_business_ip"])
        actual=self.get(p.INITIAL);self.assertEqual(actual.hba,fixed.encode());self.assertEqual(actual.client_ca,self.kw["customer_ca"]);self.assertEqual(actual.client_crl,self.kw["customer_crl"]);self.assertEqual(actual.permitted_roles,ROLES)
    def test_exact_phase_roles_ip_and_distinct_CA(self):
        start=self.get(p.START);a01=self.get(p.A01)
        self.assertEqual(start.permitted_roles,ROLES|set(p.START_ROLES));self.assertEqual(a01.permitted_roles,ROLES|set(p.START_ROLES)|set(p.A01_ROLES))
        self.assertIn(("hostssl smarton "+",".join(sorted(p.START_ROLES))+" 10.234.23.5/32 scram-sha-256 clientcert=verify-full\n").encode(),start.hba)
        self.assertIn(("hostssl smarton "+",".join(sorted(p.A01_ROLES))+" 10.234.23.6/32 scram-sha-256 clientcert=verify-full\n").encode(),a01.hba)
        self.assertNotIn(b"role_attempt_runtime",start.hba);self.assertNotIn(b"browser_session_runtime",start.hba);self.assertIn(b"browser_session_runtime",a01.hba);self.assertNotIn(b"customer_strategy_transport_broker",a01.hba);self.assertNotIn(b"production_usage_reviewer",a01.hba);self.assertNotIn(b"customer_strategy_metadata_review_service",a01.hba)
        self.assertEqual(start.client_ca,self.kw["customer_ca"]+self.kw["start_ca"]);self.assertEqual(a01.client_ca,start.client_ca+self.kw["a01_ca"]);self.assertEqual(a01.client_crl,self.kw["customer_crl"]+self.kw["start_crl"]+self.kw["a01_crl"])
        self.assertEqual(digest(a01.hba),a01.hba_sha);self.assertEqual(digest(a01.client_ca),a01.ca_sha)
    def test_wrong_scope_ip_cert_crl_and_phase_fail(self):
        for change in (dict(scratch=self.scratch|{"target_container_id":"other"}),dict(client_policy=self.client_policy|{"start_client_ip":self.scratch["customer_business_ip"]}),dict(client_policy=self.client_policy|{"a01_client_ip":"10.234.23.5"}),dict(client_policy=self.client_policy|{"a01_client_ip":"8.8.8.8"}),dict(client_policy=self.client_policy|{"start_client_ca_sha":"a"*64}),dict(start_crl=self.kw["a01_crl"]),dict(start_ca=self.kw["a01_ca"]),dict(now=self.now+200)):
            with self.assertRaises(Exception):self.get(p.START,**change)
        with self.assertRaises(Exception):self.get("BROKER")
        start,crl,_=make_ca(p.START_CN,self.now,key=self.ck)
        with self.assertRaises(Exception):self.get(p.START,client_policy=self.client_policy|{"start_client_ca_sha":digest(start)},start_ca=start,start_crl=crl)
        start,crl,_=make_ca(p.START_CN,self.now,revoked=True)
        with self.assertRaises(Exception):self.get(p.START,client_policy=self.client_policy|{"start_client_ca_sha":digest(start)},start_ca=start,start_crl=crl)
    def test_default_phase_gate_and_inherited_customer_entry(self):
        self.assertEqual(p.REVIEWED_PHASE_PINS,())
        with self.assertRaises(Exception):p.gate()
        path=ROOT/"deploy/smarton/customer-current115-product-test-continued-runtime/Dockerfile";df=path.read_text()
        self.assertNotIn("ENTRYPOINT",df);self.assertNotIn("RUN ",df);self.assertNotIn("CMD ",df)
        m=json.loads((path.parent/"phase-profile.json").read_text());self.assertEqual(m["initial"],p.INITIAL);self.assertFalse(m["provider"]);self.assertFalse(m["production"])
if __name__=="__main__":unittest.main(verbosity=2)
