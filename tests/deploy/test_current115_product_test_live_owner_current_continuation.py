"""Pure signed permission/delegation denials. No actual identity or runtime."""
import json,os,time,unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy import current115_product_test_live_owner_current_continuation as c
from internal.runtime import current115_product_test_canonical_binding as b
from test_current115_product_test_canonical_customer_source import fixture

class Cases(unittest.TestCase):
    def setUp(self):
        value,_,_,native,identity=fixture()
        self.now=int(time.time());self.session=bytes.fromhex("a"*64)
        self.scratch={"approval_mount_sha":native.digest,"synthetic_parser_case":"only","db_ip":value["business_db_ip"],"customer_business_ip":value["customer_business_ip"],"reviewer_business_ip":"10.234.23.4"}
        self.clients={"start_client_ip":"10.234.23.5","a01_client_ip":"10.234.23.6","server_ca_sha":"1"*64,"start_client_ca_sha":"2"*64,"a01_client_ca_sha":"3"*64}
        scratch_sha=c.digest(c.canonical(self.scratch)[:-1])
        value["scratch_identity_commitment_sha"]=value["product_environment_sha"]=scratch_sha
        raw=c.canonical(value)
        self.binding=b.parse_binding(raw,expected_sha=c.digest(raw),native=native,identity=identity,
            expected_native_policy_sha=value["native_key_policy_sha"],expected_reviewer_policy_sha=value["product_identity_policy_sha"],
            expected_scratch_sha=scratch_sha,now=self.now)
        self.key=Ed25519PrivateKey.generate()
        self.public=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.authorizer="synthetic-independent-owner-current-authorizer"
        self.value=dict(purpose=c.PURPOSE,binding_sha=self.binding.digest,scratch_sha=scratch_sha,
            native_approval_sha=native.digest,identity_policy_sha=value["product_identity_policy_sha"],request_key=value["request_key"],
            session_commitment_sha=c.digest(self.session),owner_actor=value["actors"]["owner_actor"],operator_actor=value["actors"]["operator_actor"],
            independent_authorizer_actor=self.authorizer,public_sha=c.digest(self.public),expires_at=self.now+30,owner_cap_micro=50000,client_policy=self.clients,
            start_roles=sorted(c.START_ROLES),a01_roles=sorted(c.A01_ROLES),owner_current_only=True,provider_authorized=False,
            receipt_authorized=False,enrollment_authorized=False,transport_authorized=False)
    def verify(self,value=None,**kwargs):
        raw=c.canonical(self.value if value is None else value);args=dict(raw=raw,expected_sha=c.digest(raw),
            signature=self.key.sign(c.DOMAIN+raw),public=self.public,expected_public_sha=c.digest(self.public),binding=self.binding,
            scratch=self.scratch,session_digest=self.session,expected_authorizer=self.authorizer,expected_client_policy=self.clients,now=self.now)
        return c.verify_owner_current_permission(**(args|kwargs))
    def test_exact_permission_no_execution_authority(self):
        p=self.verify();self.assertFalse(p.execution_authorized);self.assertEqual(p.binding_sha,self.binding.digest)
        self.assertEqual(p.request_key,self.value["request_key"]);self.assertEqual(p.owner_cap_micro,50000)
    def test_wrong_scope_replay_context_and_role_denied(self):
        changes={"binding_sha":"b"*64,"request_key":"b"*48,"session_commitment_sha":"b"*64,"scratch_sha":"b"*64,
            "native_approval_sha":"b"*64,"identity_policy_sha":"b"*64,"expires_at":self.now,"owner_cap_micro":50001,
            "start_roles":self.value["start_roles"]+["customer_strategy_transport_broker"],"a01_roles":[],
            "independent_authorizer_actor":self.value["owner_actor"],"purpose":"SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_V1",
            "client_policy":self.clients|{"start_client_ip":self.scratch["customer_business_ip"]},
            "provider_authorized":True,"receipt_authorized":True,"enrollment_authorized":True,"transport_authorized":True}
        for k,v in changes.items():
            with self.subTest(k=k),self.assertRaises(ValueError):self.verify(self.value|{k:v})
        for args in ({"signature":b"x"*64},{"expected_public_sha":"b"*64},{"session_digest":b"x"*32},
                     {"scratch":dict(self.scratch,synthetic_parser_case="changed")},{"expected_authorizer":"another"},
                     {"expected_client_policy":self.clients|{"a01_client_ip":self.clients["start_client_ip"]}}):
            with self.assertRaises(ValueError):self.verify(**args)
    def test_default_off_no_panel_or_role_authority(self):
        self.assertEqual(c.REVIEWED_CONTINUATION_PINS,())
        class Trap:
            def __getattribute__(self,name):raise AssertionError("must not access panel")
        with patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton",
                                    "SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"}):
            with self.assertRaises(ValueError):
                c.continue_new_product_test_queued(panel=Trap(),binding=self.binding,scratch=self.scratch,
                    actual_session_digest=self.session,permission=self.verify(),check=None)
if __name__=="__main__":unittest.main(verbosity=2)
