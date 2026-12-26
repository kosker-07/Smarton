"""Exact old dual policy commitment vs public-map hash; local public keys only."""
import base64,copy,json,tempfile,time,unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_product_test_canonical_binding import parse_binding,reviewer_policy_inputs,ProductTestCanonicalBinding
from internal.runtime.current115_product_test_native_identity import canonical,digest,CUSTOMER_AUDIENCE
from internal.runtime.current115_product_test_profile import ISSUER,AUDIENCE
from tests.deploy.current115_product_test_reviewer_native import ReviewerPolicy,product_test_reviewer_policy_commitment
from tests.deploy import current115_product_test_phase1_retired_revalidation as m
from test_current115_product_test_canonical_customer_source import fixture
class Cases(unittest.TestCase):
    def setUp(self):
        self.v,_,_,self.native_record,self.identity=fixture()
        self.now=int(time.time())
        self.keys={"only-key":rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key()}
        self.der=self.keys["only-key"].public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
        self.public={"only-key":digest(self.der)}
        self.raw=canonical({"only-key":base64.b64encode(self.der).decode("ascii")})
        a=self.identity.record()
        self.dual={"purpose":"SMARTON_CURRENT115_PRODUCT_NATIVE_IDENTITY_KEY_POLICY_V1","approval_sha":self.identity.digest,"issuer":ISSUER,"audiences":[CUSTOMER_AUDIENCE,AUDIENCE],"subjects":[a["customer_external_sub"],a["reviewer_external_sub"]],"public":self.public}
        self.policy=digest(canonical(self.dual));self.v["native_key_policy_sha"]=self.policy
        def parse(v):
            raw=canonical(v)
            return parse_binding(raw,expected_sha=digest(raw),native=self.native_record,identity=self.identity,expected_native_policy_sha=self.policy,expected_reviewer_policy_sha=v["product_identity_policy_sha"],expected_scratch_sha=v["scratch_identity_commitment_sha"],now=self.now)
        provisional=parse(self.v)
        self.v["product_identity_policy_sha"]=product_test_reviewer_policy_commitment(**reviewer_policy_inputs(provisional,public_spki=self.public))
        self.binding=parse(self.v)
        ReviewerPolicy.from_binding(self.binding,self.identity,self.keys,now=self.now)
    def capture(self,raw=None,keys=None,approval=None,key_sha=None,binding=None):
        # Only actual local protected public map; gate patched in this source
        # test, no identity issuance, network, roles, SQL or authority.
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"keys.json";p.write_bytes(self.raw if raw is None else raw);p.chmod(0o400)
            native={"keys_path":p,"approval":self.identity if approval is None else approval,"key_sha":self.policy if key_sha is None else key_sha}
            with patch.object(m,"gate",return_value=None):
                return m.capture_old_key_fingerprints(native,self.keys if keys is None else keys,self.binding if binding is None else binding)
    def test_actual_local_public_map_and_original_dual_policy(self):
        self.assertNotEqual(digest(self.raw),self.policy)
        self.assertEqual(self.capture(),tuple(self.public.items()))
        with self.assertRaises(ValueError):self.capture(key_sha=digest(self.raw))
        for field,value in (("issuer","https://different.invalid"),("audiences",[AUDIENCE,CUSTOMER_AUDIENCE]),("subjects",list(reversed(self.dual["subjects"]))),("public",{"only-key":"0"*64})):
            with self.assertRaises(ValueError):self.capture(key_sha=digest(canonical(self.dual|{field:value})))
    def test_wrong_keys_map_identity_and_binding_refused(self):
        other=rsa.generate_private_key(public_exponent=65537,key_size=2048).public_key()
        with self.assertRaises(ValueError):self.capture(keys={"only-key":other})
        for raw in (self.raw+b" ",b"{}",b'{"only-key":"bad"}\n',b'{"only-key":"bad","only-key":"bad"}\n'):
            with self.assertRaises((ValueError,TypeError)):self.capture(raw=raw)
        for field,value in (("tenant","other-tenant"),("customer_external_sub",self.identity.record()["reviewer_external_sub"]),("reviewer_audience","different"),("actors",self.identity.record()["actors"]|{"owner_actor":"other-owner"})):
            a=self.identity.record()|{field:value}
            # Deliberately invalid historical typed shape must not be accepted.
            raw=canonical(a);bad=replace(self.identity,raw=raw,digest=digest(raw))
            raw=canonical(self.v|{"identity_approval_sha":bad.digest});badbinding=replace(self.binding,raw=raw,digest=digest(raw))
            with self.assertRaises(ValueError):self.capture(approval=bad,binding=badbinding)
        raw=canonical(self.v|{"native_key_policy_sha":"0"*64})
        with self.assertRaises(ValueError):self.capture(binding=replace(self.binding,raw=raw,digest=digest(raw)))
        raw=canonical(self.identity.record()|{"reviewer_audience":"different"});bad=replace(self.identity,raw=raw,digest=digest(raw))
        raw=canonical(self.v|{"identity_approval_sha":bad.digest,"reviewer_audience":"different"})
        with self.assertRaises(ValueError):self.capture(approval=bad,binding=replace(self.binding,raw=raw,digest=digest(raw)))
