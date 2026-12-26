"""Source-only synthetic scope metadata tests; no JWT, login, host or authority."""
import copy,json,unittest
from ipaddress import IPv4Network
from tests.deploy import current115_product_test_post_start_a01_native_reviewer as n
from tests.deploy import current115_product_test_post_start_a01_identity as p
from tests.deploy import test_current115_product_test_post_start_a01_identity as fixtures
from tests.deploy.current115_product_test_phase1_handoff import PhaseOneRetiredObservation

class Cases(unittest.TestCase):
    def setUp(self):
        f=fixtures.Cases();f.setUp();self.f=f
        self.retired=PhaseOneRetiredObservation(f.phase,"1"*64,"3"*64)
        raw=p.canonical(f.record)
        self.inputs=dict(raw=raw,signature=f.root.sign(p.DOMAIN+raw),public=f.public,expected_public_sha=p.h(f.public),
            retired_root_public_sha="2"*64,expected_instruction_sha=p.h(raw),binding=f.binding,phase1=f.phase,current_rows=f.rows,
            old_identity=f.old,new_identity_raw=f.new_raw,expected_new_identity_sha=f.new_sha,keys=f.keys,old_public_spki=f.old_keys,
            retired_phase1_permit_sha="1"*64,expected_authorizer="independent-synthetic",now=f.now)
        old=f.binding.record()
        new=json.loads(f.new_raw.decode("ascii"))
        approval=n.parse_approval(f.new_raw,expected_sha=f.new_sha,now=f.now)
        net=IPv4Network(new["ui_cidr"]);reviewer_ip=next(str(ip) for ip in net.hosts() if ip!=net.network_address+1 and str(ip) not in (new["issuer_ui_ip"],new["app_ui_ip"]))
        self.record=dict(purpose=n.PURPOSE,root_instruction_sha=p.h(raw),public_sha=p.h(f.public),binding_sha=f.binding.digest,
            scratch_sha=old["scratch_identity_commitment_sha"],phase1_commitment=f.phase.commitment,retirement_sha=self.retired.retirement_sha,
            phase1_permit_sha=self.retired.phase1_permit_sha,original_deadline_us=f.phase.deadline_us,a01_job=f.phase.a01_job,generation=0,
            tenant=old["tenant"],actor_map=old["actors"],reviewer_actor=f.policy.reviewer_actor,external_sub=f.policy.external_sub,
            fresh_identity_approval_sha=f.new_sha,fresh_native_key_policy_sha=n._native_key_policy(approval,f.keys),
            fresh_reviewer_policy_sha=f.policy.commitment,issuer=p.ISSUER,audience=p.AUDIENCE,ui_network_id="4"*64,
            ui_cidr=new["ui_cidr"],reviewer_ip=reviewer_ip,reviewer_app_id="5"*64,reviewer_image_id="sha256:"+"6"*64,
            reviewer_ui_ca_sha="7"*64,reviewer_ui_cert_sha="8"*64,expires_at=f.now+59,fixture_only=True,identity_only=True,
            reviewer_consent=False,product_owner_authenticated=False,request_resubmission=False,start_authorized=False,provider_authorized=False,
            receipt_authorized=False,enrollment_authorized=False,transport_authorized=False,execution_authorized=False)
    def scope(self,record=None,**kw):
        raw=p.canonical(self.record if record is None else record)
        return n.verify_scope_metadata(**(dict(raw=raw,signature=self.f.root.sign(n.DOMAIN+raw),retired=self.retired,
            instruction_inputs=self.inputs,now=self.f.now)|kw))
    def test_signed_scope_metadata_only(self):
        s=self.scope()
        self.assertEqual(s.record(),self.record);self.assertEqual(s.commitment,n.h(s.raw))
        self.assertFalse(s.execution_authorized)
        for fn,args in ((n.operational_gate,()),(n._read_protected_material,()),(n._compose_native_reviewer,(None,None)),
                        (n.load_protected_native_reviewer,()),(n.observe_protected_native_reviewer,())):
            with self.assertRaises(ValueError):fn(*args)
    def test_wrong_binding_generation_identity_and_expiry_refused(self):
        v=self.record;f=self.f
        for field,value in (("purpose","old-start"),("root_instruction_sha","0"*64),("retirement_sha","0"*64),
            ("phase1_permit_sha","0"*64),("binding_sha","0"*64),("phase1_commitment","0"*64),("scratch_sha","0"*64),
            ("generation",1),("a01_job","wrong"),("original_deadline_us",f.phase.deadline_us+1),("tenant","other"),
            ("actor_map",{}),("reviewer_actor","other"),("external_sub","other"),("fresh_identity_approval_sha",f.old.digest),
            ("fresh_native_key_policy_sha","0"*64),("fresh_reviewer_policy_sha","0"*64),("audience","other"),("issuer","other"),
            ("reviewer_image_id","wrong"),("reviewer_app_id",v["ui_network_id"]),("reviewer_ip",json.loads(f.new_raw)["issuer_ui_ip"]),
            ("reviewer_ui_ca_sha",v["reviewer_ui_cert_sha"]),("expires_at",f.now),("expires_at",f.now+61),
            ("identity_only",False),("fixture_only",False),("reviewer_consent",True),("product_owner_authenticated",True),
            ("execution_authorized",True),("request_resubmission",True),("start_authorized",True),("provider_authorized",True),("receipt_authorized",True),("enrollment_authorized",True),("transport_authorized",True)):
            with self.subTest(field=field):
                with self.assertRaises(Exception):self.scope(v|{field:value})
        with self.assertRaises(Exception):self.scope(signature=b"x"*64)
        with self.assertRaises(Exception):self.scope(signature=f.root.sign(p.DOMAIN+p.canonical(v)))
    def test_reviewer_certificate_rejects_every_extra_san_type(self):
        # Ephemeral synthetic certificates exercise the pure helper only;
        # no actual issuer, key mount, TLS listener, or identity is involved.
        from datetime import datetime,timedelta,timezone
        from ipaddress import IPv4Address
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.x509.oid import NameOID
        ca_key=generate_private_key(public_exponent=65537,key_size=2048)
        leaf_key=generate_private_key(public_exponent=65537,key_size=2048)
        ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Synthetic CA")])
        leaf_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"product-review.smarton.invalid")])
        now=datetime.now(timezone.utc)
        def builder(subject,issuer,key):
            return x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(minutes=1))
        ca=builder(ca_name,ca_name,ca_key).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(ca_key,hashes.SHA256()).public_bytes(Encoding.PEM)
        dns=x509.DNSName("product-review.smarton.invalid")
        def leaf(names):
            return builder(leaf_name,ca_name,leaf_key).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(x509.SubjectAlternativeName(names),critical=False).sign(ca_key,hashes.SHA256()).public_bytes(Encoding.PEM)
        def check(names):
            cert=leaf(names);scope=self.scope(self.record|{"reviewer_ui_ca_sha":n.h(ca),"reviewer_ui_cert_sha":n.h(cert)})
            n._reviewer_ui(scope,ca,cert)
        check([dns])
        for extra in (x509.DNSName("other.invalid"),x509.IPAddress(IPv4Address("192.0.2.10")),x509.UniformResourceIdentifier("https://other.invalid"),x509.RFC822Name("synthetic@example.invalid")):
            with self.subTest(extra=type(extra).__name__):
                with self.assertRaises(ValueError):check([dns,extra])
        with self.assertRaises(ValueError):check([x509.IPAddress(IPv4Address("192.0.2.10"))])
    def test_current_phase_and_retired_metadata_mandatory(self):
        rows=copy.deepcopy(self.f.rows);rows["request_until"]+=1
        with self.assertRaises(Exception):self.scope(instruction_inputs=self.inputs|{"current_rows":rows})
        with self.assertRaises(Exception):self.scope(retired=PhaseOneRetiredObservation(self.f.phase,"9"*64,"3"*64))
        with self.assertRaises(Exception):self.scope(retired=PhaseOneRetiredObservation(self.f.phase,"1"*64,"9"*64))
        with self.assertRaises(Exception):self.scope(instruction_inputs=self.inputs|{"new_identity_raw":self.f.old.raw})
        with self.assertRaises(Exception):self.scope(instruction_inputs=self.inputs|{"old_public_spki":{"old":"0"*64}})
        with self.assertRaises(Exception):self.scope(now=self.f.now+90,instruction_inputs=self.inputs|{"now":self.f.now+90})

if __name__=="__main__":unittest.main(verbosity=2)
