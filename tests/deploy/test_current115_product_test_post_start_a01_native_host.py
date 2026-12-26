"""Source-only isolated phase2 native host/child checks; no live identity."""
import ast,copy,json,unittest
from pathlib import Path
from dataclasses import FrozenInstanceError
from datetime import datetime,timedelta,timezone
from ipaddress import IPv4Address,IPv4Network
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from tests.deploy import current115_product_test_post_start_a01_native_reviewer_app as child
from tests.deploy import current115_product_test_post_start_a01_native_reviewer as host_meta
from tests.deploy import current115_product_test_post_start_a01_native_host as host
from tests.deploy import current115_product_test_post_start_a01_native_observer as observer
from tests.deploy import current115_product_test_phase2_verified_identity_only as slim
from tests.deploy import current115_product_test_post_start_a01_identity as p
from tests.deploy import test_current115_product_test_post_start_a01_native_reviewer as fixtures

ROOT=Path(__file__).resolve().parents[2]
IMAGE=ROOT/"deploy/smarton/customer-current115-product-test-phase2-reviewer-native"
def pem_pair(hostname,now,until,names=None):
    ca_key=generate_private_key(public_exponent=65537,key_size=2048);leaf_key=generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Synthetic CA")]);leaf_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,hostname)])
    start=datetime.fromtimestamp(now-30,timezone.utc);stop=datetime.fromtimestamp(until+30,timezone.utc)
    def b(subject,issuer,key):return x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(stop)
    ca=b(ca_name,ca_name,ca_key).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(ca_key,hashes.SHA256())
    leaf=b(leaf_name,ca_name,leaf_key).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.SubjectAlternativeName(names or [x509.DNSName(hostname)]),critical=False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False).sign(ca_key,hashes.SHA256())
    return ca.public_bytes(Encoding.PEM),leaf.public_bytes(Encoding.PEM),leaf_key.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())
class Cases(unittest.TestCase):
    def setUp(self):
        old=fixtures.Cases();old.setUp();f=old.f;self.f=f
        now=f.now
        # Host names in source are fixed; current issuer may use a realm path.
        # Use source-derived hostname for exact synthetic issuer material.
        from urllib.parse import urlsplit
        issuer_ca,issuer_cert,_=pem_pair(urlsplit(child.ISSUER).hostname,now,now+90)
        reviewer_ca,reviewer_cert,reviewer_key=pem_pair("product-review.smarton.invalid",now,now+90)
        fresh=json.loads(f.new_raw);slots=child.fixed_native_slots(fresh["db_cidr"],fresh["ui_cidr"])
        fresh.update({k:slots[k] for k in ("db_ip","issuer_db_ip","issuer_ui_ip","app_ui_ip")});fresh.update(issuer_ca_sha=p.h(issuer_ca),issuer_cert_sha=p.h(issuer_cert));new_raw=p.canonical(fresh);new_sha=p.h(new_raw)
        policy=p.fresh_policy(binding=f.binding,phase1=f.phase,old_identity=f.old,new_identity_raw=new_raw,
            expected_new_identity_sha=new_sha,keys=f.keys,old_public_spki=f.old_keys,now=now)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self.preliminary_key=Ed25519PrivateKey.generate();self.preliminary_public=self.preliminary_key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        identity=child.parse_approval(new_raw,expected_sha=new_sha,now=now)
        scope=dict(old.record,purpose=child.PURPOSE,public_sha=p.h(self.preliminary_public),
            independent_authorizer_actor="independent-synthetic-identity-only",fresh_identity_approval_sha=new_sha,
            fresh_native_key_policy_sha=child.native_key_policy(identity,f.keys),fresh_reviewer_policy_sha=policy.commitment,
            reviewer_ui_ca_sha=p.h(reviewer_ca),reviewer_ui_cert_sha=p.h(reviewer_cert),reviewer_ip=slots["reviewer_ip"],ui_cidr=fresh["ui_cidr"])
        del scope["root_instruction_sha"]
        ins={k:scope[k] for k in child.INSTRUCTION_FIELDS if k not in ("purpose","action","expires_at")}
        ins.update(purpose=child.INSTRUCTION_PURPOSE,action=child.INSTRUCTION_ACTION,expires_at=now+60)
        ins_raw=p.canonical(ins);scope["identity_instruction_sha"]=p.h(ins_raw)
        import base64
        keys=p.canonical({k:base64.b64encode(v.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)).decode("ascii") for k,v in f.keys.items()})
        self.instruction=ins;self.scope=scope;self.material={"scope.json":p.canonical(scope),"scope.sig":self.preliminary_key.sign(child.DOMAIN+p.canonical(scope)),
            "identity-instruction.json":ins_raw,"identity-instruction.sig":self.preliminary_key.sign(child.INSTRUCTION_DOMAIN+ins_raw),"identity-public.key":self.preliminary_public,
            "identity-approval.json":new_raw,"keys.json":keys,"issuer-ca.pem":issuer_ca,"issuer-cert.pem":issuer_cert,"reviewer-client-secret":b"x"*60,
            "ui-ca.pem":reviewer_ca,"ui-cert.pem":reviewer_cert,"ui-key.pem":reviewer_key}
        self.expected=dict(expected_identity_public_sha=p.h(self.preliminary_public),expected_identity_instruction_sha=p.h(ins_raw),now=now)
    def verify(self,material=None,**kw):
        return child.verify_child_metadata(self.material if material is None else material,**(self.expected|kw))
    def test_metadata_pairing_and_exact_child_pin(self):
        out=self.verify();self.assertFalse(out.execution_authorized)
        self.assertEqual(out.scope_sha,p.h(self.material["scope.json"]))
        self.assertEqual(child.FIELDS,(host_meta.FIELDS-{"root_instruction_sha"})|{"identity_instruction_sha","independent_authorizer_actor"})
        self.assertEqual(child.MOUNTS,(host_meta.MOUNTS-{"instruction.json","instruction.sig","root-public.key"})|{"identity-instruction.json","identity-instruction.sig","identity-public.key"})
        self.assertNotEqual(child.DOMAIN,host_meta.DOMAIN);self.assertNotEqual(child.INSTRUCTION_DOMAIN,p.DOMAIN)
        self.assertNotEqual(self.preliminary_public,self.f.public)
        self.assertFalse({"roles","owner_cap_micro","funding","claim","decision"}&child.INSTRUCTION_FIELDS)
        for bad in ({"expected_identity_public_sha":"0"*64},{"expected_identity_instruction_sha":"0"*64},{"now":self.f.now+90}):
            with self.assertRaises(Exception):self.verify(**bad)
        for extra in ("customer-client-secret","business-role","old-binding.json","pg-dsn"):
            with self.assertRaises(Exception):self.verify(self.material|{extra:b"not-allowed"})
        _,_,wrong_key=pem_pair("product-review.smarton.invalid",self.f.now,self.f.now+90)
        with self.assertRaises(Exception):self.verify(self.material|{"ui-key.pem":wrong_key})
        altered=self.scope|{"reviewer_consent":True};raw=p.canonical(altered)
        with self.assertRaises(Exception):self.verify(self.material|{"scope.json":raw,"scope.sig":self.preliminary_key.sign(child.DOMAIN+raw)})
    def test_final_general_A01_instruction_and_extra_capability_rejected_before_login(self):
        def signed(ins,domain,scope=None):
            raw=p.canonical(ins);v=(self.scope if scope is None else scope)|{"identity_instruction_sha":p.h(raw)};scope_raw=p.canonical(v)
            material=self.material|{"identity-instruction.json":raw,"identity-instruction.sig":self.preliminary_key.sign(domain+raw),
                "scope.json":scope_raw,"scope.sig":self.preliminary_key.sign(child.DOMAIN+scope_raw)}
            return self.verify(material,expected_identity_instruction_sha=p.h(raw))
        # Reject old post-MFA contract even if the preliminary key signed it
        # under the preliminary domain (schema/purpose and ordering).
        with self.assertRaises(Exception):signed(self.f.record,child.INSTRUCTION_DOMAIN)
        # Reject a signature from the final instruction signing domain.
        with self.assertRaises(Exception):signed(self.instruction,p.DOMAIN)
        for extra,value in (("roles",["role_attempt_runtime"]),("owner_cap_micro",50000),("funding",True),("claim",True),("decision",True)):
            with self.subTest(extra=extra):
                with self.assertRaises(Exception):signed(self.instruction|{extra:value},child.INSTRUCTION_DOMAIN)
        same_actor={"independent_authorizer_actor":self.scope["reviewer_actor"]}
        with self.assertRaises(Exception):signed(self.instruction|same_actor,child.INSTRUCTION_DOMAIN,self.scope|same_actor)
        with self.assertRaises(Exception):signed(self.instruction|{"identity_only":False},child.INSTRUCTION_DOMAIN)
        for extra,value in (("roles",["role_attempt_runtime"]),("owner_cap_micro",50000),("claim",True)):
            with self.assertRaises(Exception):signed(self.instruction,child.INSTRUCTION_DOMAIN,self.scope|{extra:value})
        with self.assertRaises(Exception):self.verify(self.material|{"final-a01-instruction.json":b"not-allowed"})
    def test_complete_san_and_validity_pure(self):
        now=self.f.now;host_name="product-review.smarton.invalid";ca,leaf,key=pem_pair(host_name,now,now+90)
        self.assertTrue(child.tls_material(ca,leaf,key,host_name,now,now+90))
        for extra in (x509.IPAddress(IPv4Address("192.0.2.1")),x509.UniformResourceIdentifier("https://other.invalid"),x509.DNSName("other.invalid")):
            bad_ca,bad_leaf,bad_key=pem_pair(host_name,now,now+90,[x509.DNSName(host_name),extra])
            with self.assertRaises(Exception):child.tls_material(bad_ca,bad_leaf,bad_key,host_name,now,now+90)
        with self.assertRaises(Exception):child.tls_material(ca,leaf,key,host_name,now,now+121)
    def test_exact_slim_projection_and_image_manifest(self):
        old=ast.parse((ROOT/"internal/auth/session.py").read_text());new=ast.parse((ROOT/"tests/deploy/current115_product_test_phase2_verified_identity_only.py").read_text())
        original=next(x for x in old.body if isinstance(x,ast.ClassDef) and x.name=="VerifiedIdentity")
        classes=[x for x in new.body if isinstance(x,ast.ClassDef)]
        self.assertEqual(len(classes),1);self.assertEqual(ast.dump(classes[0]),ast.dump(original))
        self.assertEqual([ast.dump(x) for x in new.body if isinstance(x,(ast.Import,ast.ImportFrom))],[ast.dump(ast.parse("from dataclasses import dataclass").body[0])])
        v=slim.VerifiedIdentity("tenant","actor",True);self.assertEqual((v.tenant,v.subject,v.mfa),("tenant","actor",True))
        with self.assertRaises(FrozenInstanceError):v.mfa=False
        with self.assertRaises(ValueError):slim.VerifiedIdentity("","actor",True)
        with self.assertRaises(ValueError):slim.VerifiedIdentity("tenant","actor",1)
        self.assertFalse(hasattr(slim,"PostgresSessionAuthority"))
        src=(IMAGE/"Dockerfile").read_text()
        copies=[l.split()[1:-1] for l in src.splitlines() if l.startswith("COPY ")]
        copied={x for line in copies for x in line}
        allowed={"deploy/smarton/customer-current115-product-test-phase2-reviewer-native/requirements.txt","internal/auth/oidc_identity.py",
            "tests/deploy/current115_product_test_phase2_verified_identity_only.py","internal/runtime/current115_product_test_profile.py",
            "internal/runtime/current115_product_test_native_identity.py","internal/runtime/current115_a01_metadata_review_intent.py",
            "internal/runtime/current115_product_test_canonical_binding.py","internal/runtime/current115_metadata_review_scope.py",
            "tests/deploy/current115_product_test_active_scope_contract.py","tests/deploy/current115_product_test_profile_compiler.py",
            "tests/deploy/current115_product_test_intent.py","tests/deploy/current115_product_test_phase2_reviewer_native_variant.py",
            "tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","deploy/smarton/customer-current115-product-test-phase2-reviewer-native/entry.py"}
        self.assertEqual(copied,allowed)
        self.assertIn("COPY tests/deploy/current115_product_test_phase2_verified_identity_only.py /app/internal/auth/session.py",src)
        self.assertIn("COPY tests/deploy/current115_product_test_phase2_reviewer_native_variant.py /app/tests/deploy/current115_product_test_reviewer_native.py",src)
        self.assertEqual((ROOT/"tests/deploy/current115_product_test_phase2_reviewer_native_variant.py").read_bytes(),(ROOT/"tests/deploy/current115_product_test_reviewer_native.py").read_bytes())
        self.assertIn("FROM python@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e",src)
        self.assertNotIn("SMARTON_PRODUCT_TEST_READER_BASE",src)
        req=(IMAGE/"requirements.txt").read_text().splitlines()
        old_req=(ROOT/"deploy/smarton/requirements.customer.txt").read_text().splitlines()
        self.assertEqual(req,[l for l in old_req if l.startswith(("pyjwt==","cryptography==","cffi==","pycparser=="))])
        child_ast=ast.parse((ROOT/"tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py").read_text())
        imports={x.module for x in ast.walk(child_ast) if isinstance(x,ast.ImportFrom)}
        self.assertFalse(any(m and any(y in m for y in ("business","phase1_handoff","owner_current","postgres")) for m in imports))
        self.assertNotIn("tests.deploy.current115_product_test_post_start_a01_native_host",imports)
    def test_fixed_reserved_customer_and_actual_reviewer_slots(self):
        approval=child.parse_approval(self.material["identity-approval.json"],expected_sha=self.scope["fresh_identity_approval_sha"],now=self.f.now)
        v=approval.record();slots=child.fixed_native_slots(v["db_cidr"],v["ui_cidr"]);self.assertEqual(slots["app_ui_ip"],str(IPv4Network(v["ui_cidr"]).network_address+11))
        self.assertEqual(slots["reviewer_ip"],str(IPv4Network(v["ui_cidr"]).network_address+12))
        self.assertEqual(child.reviewer_slot(approval,slots["reviewer_ip"]),slots["reviewer_ip"])
        for ip in (slots["app_ui_ip"],slots["issuer_ui_ip"],str(IPv4Network(v["ui_cidr"]).network_address+13)):
            with self.assertRaises(Exception):child.reviewer_slot(approval,ip)
            altered=self.scope|{"reviewer_ip":ip};raw=p.canonical(altered)
            with self.assertRaises(Exception):self.verify(self.material|{"scope.json":raw,"scope.sig":self.preliminary_key.sign(child.DOMAIN+raw)})
        wrong=p.canonical(v|{"app_ui_ip":slots["reviewer_ip"]});wrong_approval=child.parse_approval(wrong,expected_sha=p.h(wrong),now=self.f.now)
        with self.assertRaises(Exception):child.reviewer_slot(wrong_approval,slots["reviewer_ip"])
        with self.assertRaises(Exception):child.fixed_native_slots("10.222.7.0/29","10.222.8.0/29")
        with self.assertRaises(Exception):child.fixed_native_slots("10.222.7.0/24","10.222.7.0/28")
    def test_readonly_jwks_normalization_exact_approved_map(self):
        import base64
        def number(x):return base64.urlsafe_b64encode(x.to_bytes((x.bit_length()+7)//8,"big")).decode("ascii").rstrip("=")
        records=[]
        for kid,key in self.f.keys.items():
            numbers=key.public_numbers();records.append(dict(kty="RSA",alg="RS256",use="sig",kid=kid,n=number(numbers.n),e=number(numbers.e)))
        document={"keys":records}
        approval=child.parse_approval(self.material["identity-approval.json"],expected_sha=self.scope["fresh_identity_approval_sha"],now=self.f.now)
        pub,spki=observer.exact_approved_jwks(approval,self.material["keys.json"],document,self.scope["fresh_native_key_policy_sha"])
        self.assertEqual(p.canonical(dict(pub)),self.material["keys.json"])
        self.assertEqual(dict(spki),{k:p.h(base64.b64decode(v,validate=True)) for k,v in pub})
        for bad in ({"keys":[]},{"keys":records+records},{"keys":[records[0]|{"kid":"foreign"}]}):
            with self.assertRaises(Exception):observer.exact_approved_jwks(approval,self.material["keys.json"],bad,self.scope["fresh_native_key_policy_sha"])
        with self.assertRaises(Exception):observer.exact_approved_jwks(approval,self.material["keys.json"],document,"0"*64)
        with self.assertRaises(Exception):observer.exact_approved_jwks(approval,b"{}\n",document,self.scope["fresh_native_key_policy_sha"])
        parsed=ast.parse((ROOT/"tests/deploy/current115_product_test_post_start_a01_native_observer.py").read_text())
        calls={n.func.id for n in ast.walk(parsed) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name)}
        self.assertFalse({"key_policy","independent_operator","cmd","write","start","reserve"}&calls)
        self.assertTrue({"issuer_doc","db_observation","exact_network","exact_approved_jwks"}<=calls)
        for fn,args in ((observer.gate,()),(observer.observe_preliminary_issuer,(None,)),
                        (observer.observe_stopped_reviewer,(None,None,None,None,None)),
                        (observer.observe_live_reviewer_transport,(None,None,None,None,None,None))):
            with self.assertRaises(Exception):fn(*args)
    def test_operational_gates_stay_closed(self):
        for callback in (child.gate,child._read_material,host.gate,host.prepare_images):
            with self.assertRaises(Exception):callback()
        with self.assertRaises(Exception):child.load_reviewer(expected_identity_public_sha="0"*64,expected_identity_instruction_sha="0"*64)
        with self.assertRaises(Exception):host.fresh_native_after_retirement(prepared=None,s=None,binding=None,scratch=None,runtime=None,retired=None)
        with self.assertRaises(Exception):host.reserve_reviewer(native=None,expected_identity_public_sha="0"*64,expected_identity_instruction_sha="0"*64)
        with self.assertRaises(Exception):host.observe_live_reviewer(native=None,retired=None,scope=None)
        self.assertFalse(child.REVIEWED_PHASE2_NATIVE_CHILD_PINS);self.assertFalse(host.REVIEWED_PHASE2_NATIVE_HOST_PINS)
if __name__=="__main__":unittest.main(verbosity=2)
