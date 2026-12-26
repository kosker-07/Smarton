"""Synthetic metadata match only; no actual token, auth or phase activation."""
import copy,json,time,unittest,uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy import current115_product_test_post_start_a01_identity as p
from tests.deploy.test_current115_product_test_post_start_a01 import Cases as PhaseFixture
from test_current115_product_test_canonical_customer_source import fixture
class Cases(unittest.TestCase):
    def setUp(self):
        f=PhaseFixture();f.setUp()
        self.binding=f.binding;self.phase=f.phase;self.rows=f.rows;self.now=f.now;self.old=None
        # Extract actual synthetic fixture's native approval by constructing
        # the same parse fixture once, then use its exact binding throughout.
        v,_,self.binding,native,self.old=fixture()
        self.old_keys={"old":"d"*64}
        old=self.old.record()
        old_dual=dict(purpose="SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1",approval_sha=self.old.digest,
                      issuer=p.ISSUER,audiences=[p.CUSTOMER_AUDIENCE,p.AUDIENCE],subjects=[old["customer_external_sub"],old["reviewer_external_sub"]],public=self.old_keys)
        v["native_key_policy_sha"]=p.h(p.canonical(old_dual))
        from internal.runtime.current115_product_test_canonical_binding import parse_binding
        raw=p.canonical(v)
        self.binding=parse_binding(raw,expected_sha=p.h(raw),native=native,identity=self.old,expected_native_policy_sha=v["native_key_policy_sha"],
                     expected_reviewer_policy_sha=v["product_identity_policy_sha"],expected_scratch_sha=v["scratch_identity_commitment_sha"],now=self.now)
        a=v["actors"];k=v["request_key"];self.rows["run"][0]=a["operator_actor"]
        self.rows["policy"][2]=self.rows["limit"][3]=a["owner_actor"]
        self.rows["principals"]=[["POLICY",a["owner_actor"],True],["START",a["operator_actor"],True]]
        from tests.deploy.current115_product_test_post_start_a01 import actor_rows,verify_phase1
        self.rows["actors"]=actor_rows(self.binding)
        self.phase=verify_phase1(self.rows,binding=self.binding,now=self.now,expected_deadline_us=f.deadline)
        new=self.old.record()
        new.update(identity_db_cluster="9876543210987654321",issuer_ca_sha="a"*64,issuer_cert_sha="b"*64,realm_sha="c"*64,
                   customer_external_sub=str(uuid.uuid4()),reviewer_external_sub=str(uuid.uuid4()),expires_at=self.now+90)
        self.new_raw=p.canonical(new);self.new_sha=p.h(self.new_raw);self.keys={"fresh":generate_private_key(public_exponent=65537,key_size=2048).public_key()}
        self.policy=p.fresh_policy(binding=self.binding,phase1=self.phase,old_identity=self.old,new_identity_raw=self.new_raw,expected_new_identity_sha=self.new_sha,keys=self.keys,old_public_spki=self.old_keys,now=self.now)
        self.root=Ed25519PrivateKey.generate();self.public=self.root.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.record=dict(purpose=p.PURPOSE,action=p.ACTION,binding_sha=self.binding.digest,scratch_sha=v["scratch_identity_commitment_sha"],
            phase1_commitment=self.phase.commitment,a01_job=self.phase.a01_job,generation=0,original_deadline_us=self.phase.deadline_us,
            actor_map=a,fresh_identity_approval_sha=self.new_sha,fresh_reviewer_policy_sha=self.policy.commitment,retired_phase1_permit_sha="1"*64,
            independent_authorizer_actor="independent-synthetic",public_sha=p.h(self.public),expires_at=self.now+60,owner_cap_micro=50000,roles=sorted(p.PHASE2_ROLES),
            fixture_only=True,product_owner_authenticated=False,reviewer_consent=False,start_authorized=False,request_resubmission=False,
            provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False)
    def verify(self,data=None,**kw):
        raw=p.canonical(data or self.record)
        return p.verify_instruction(**(dict(raw=raw,signature=self.root.sign(p.DOMAIN+raw),public=self.public,expected_public_sha=p.h(self.public),
             retired_root_public_sha="2"*64,expected_instruction_sha=p.h(raw),binding=self.binding,phase1=self.phase,current_rows=self.rows,
             old_identity=self.old,new_identity_raw=self.new_raw,expected_new_identity_sha=self.new_sha,keys=self.keys,old_public_spki=self.old_keys,
             retired_phase1_permit_sha="1"*64,expected_authorizer="independent-synthetic",now=self.now)|kw))
    def test_fresh_policy_metadata_only_mandatory_phase1(self):
        r=self.verify();self.assertEqual(r.policy,self.policy);self.assertFalse(r.execution_authorized);self.assertFalse(r.policy.execution_authorized)
        self.assertEqual(self.verify(now=self.now+1),r)
        with self.assertRaises(ValueError):p.operational_gate()
        changed=copy.deepcopy(self.rows);changed["request_until"]+=1
        with self.assertRaises(Exception):self.verify(current_rows=changed)
    def test_nonfresh_policy_and_wrong_instruction_refused(self):
        with self.assertRaises(Exception):self.verify(new_identity_raw=self.old.raw,expected_new_identity_sha=self.old.digest)
        for kw in (dict(retired_root_public_sha=p.h(self.public)),dict(expected_instruction_sha="1"*64),dict(signature=b"x"*64),dict(now=self.now+90),dict(old_public_spki={"old":"0"*64})):
            with self.assertRaises(Exception):self.verify(**kw)
        for field,value in (("purpose","old-start"),("action","approve"),("reviewer_consent",True),("product_owner_authenticated",True),
                            ("generation",1),("phase1_commitment","0"*64),("fresh_reviewer_policy_sha","0"*64),("owner_cap_micro",50001),
                            ("roles",sorted(p.PHASE2_ROLES|{"customer_strategy_starter"})),("provider_authorized",True),("request_resubmission",True)):
            with self.subTest(field=field):
                with self.assertRaises(Exception):self.verify(self.record|{field:value})
if __name__=="__main__":unittest.main(verbosity=2)
