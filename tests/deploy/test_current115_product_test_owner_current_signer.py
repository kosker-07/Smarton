"""Pure independent authorization signature and signer closure only."""
import inspect,os,time,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from tests.deploy import current115_product_test_owner_current_signer as s
from tests.deploy.current115_product_test_live_owner_current_continuation import verify_owner_current_permission,DOMAIN
from internal.runtime import current115_product_test_canonical_binding as b
from test_current115_product_test_canonical_customer_source import fixture
class Tests(unittest.TestCase):
    def setUp(self):
        v,_,_,native,identity=fixture();self.now=int(time.time());self.session=b"x"*32
        self.scratch={k:"synthetic-"+k for k in s.SCRATCH_FIELDS}
        self.scratch.update(approval_mount_sha=native.digest,private_cidr=v["business_cidr"],db_ip=v["business_db_ip"],customer_business_ip=v["customer_business_ip"],reviewer_business_ip="10.234.23.4")
        sha=s.sha_scratch(self.scratch);v["scratch_identity_commitment_sha"]=v["product_environment_sha"]=sha
        raw=s.canonical(v);self.binding=b.parse_binding(raw,expected_sha=s.digest(raw),native=native,identity=identity,
            expected_native_policy_sha=v["native_key_policy_sha"],expected_reviewer_policy_sha=v["product_identity_policy_sha"],expected_scratch_sha=sha,now=self.now)
        self.approver=Ed25519PrivateKey.generate();self.signer=Ed25519PrivateKey.generate()
        pub=lambda k:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.public=pub(self.approver);self.signer_pub=pub(self.signer)
        self.client_policy=dict(start_client_ip="10.234.23.5",a01_client_ip="10.234.23.6",server_ca_sha="1"*64,start_client_ca_sha="2"*64,a01_client_ca_sha="3"*64)
        self.value=dict(purpose=s.AUTH_PURPOSE,binding_sha=self.binding.digest,scratch_sha=sha,native_approval_sha=native.digest,
          identity_policy_sha=v["product_identity_policy_sha"],request_key=v["request_key"],actor_map=v["actors"],independent_authorizer_actor="synthetic-independent-operator",
          approval_public_sha=s.digest(self.public),signer_public_sha=s.digest(self.signer_pub),customer_only_packet_sha="a"*64,customer_only_public_sha="b"*64,business_entitlement_sha="c"*64,business_entitlement_until=self.now+600,
          customer_container_id="1"*64,customer_image_id="sha256:"+"1"*64,customer_material_sha="c"*64,reviewer_container_id="2"*64,reviewer_image_id="sha256:"+"2"*64,
          reviewer_state_dev=1,reviewer_state_ino=2,relay_image_id="sha256:"+"3"*64,native_identity_token="4"*12,native_ui_network_id="5"*64,
          native_issuer_container_id="6"*64,native_issuer_image_id="sha256:"+"4"*64,reviewer_browser_witness_sha="7"*64,reviewer_session_sha="8"*64,reviewer_nonce_sha="9"*64,
          session_commitment_sha=s.digest(self.session),expires_at=self.now+20,owner_cap_micro=50000,client_policy=self.client_policy,start_roles=sorted(s.START_ROLES),a01_roles=sorted(s.A01_ROLES),
          owner_current_only=True,provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False)
    def verify(self,value=None,**kw):
        raw=s.canonical(self.value if value is None else value)
        args=dict(raw=raw,expected_sha=s.digest(raw),signature=self.approver.sign(s.AUTH_DOMAIN+raw),public=self.public,
            expected_public_sha=s.digest(self.public),expected_signer_public_sha=s.digest(self.signer_pub),binding=self.binding,scratch=self.scratch,session_digest=self.session,now=self.now)
        return s.verify_actor_authorization(**(args|kw))
    def test_separate_signature_and_owner_packet_exact_existing_verifier(self):
        a=self.verify();raw=s._permission_bytes(a);sig=self.signer.sign(DOMAIN+raw)
        p=verify_owner_current_permission(raw=raw,expected_sha=s.digest(raw),signature=sig,public=self.signer_pub,
           expected_public_sha=s.digest(self.signer_pub),binding=self.binding,scratch=self.scratch,session_digest=self.session,
           expected_authorizer=self.value["independent_authorizer_actor"],expected_client_policy=self.client_policy,now=self.now)
        self.assertFalse(p.execution_authorized);self.assertEqual(p.owner_cap_micro,50000)
    def test_wrong_actor_policy_session_peer_and_key_denials(self):
        changes=dict(purpose=s.OWNER_PURPOSE,session_commitment_sha="e"*64,independent_authorizer_actor=self.value["actor_map"]["owner_actor"],
          signer_public_sha=s.digest(self.public),customer_only_public_sha=s.digest(self.public),business_entitlement_sha="wrong",business_entitlement_until=self.now+240,expires_at=self.now,owner_cap_micro=50001,
          start_roles=[],a01_roles=self.value["a01_roles"]+["customer_strategy_transport_broker"],actor_map={},provider_authorized=True,receipt_authorized=True,
          enrollment_authorized=True,transport_authorized=True,client_policy=self.client_policy|{"start_client_ip":self.scratch["customer_business_ip"]})
        for k,v in changes.items():
            with self.subTest(k=k),self.assertRaises(ValueError):self.verify(self.value|{k:v})
        with self.assertRaises(ValueError):self.verify(self.value|{"business_entitlement_until":self.now+300})
        for args in ({"signature":b"x"*64},{"expected_public_sha":"e"*64},{"session_digest":b"z"*32}):
            with self.assertRaises(ValueError):self.verify(**args)
    def test_closed_both_signers_before_actual_fd_or_host(self):
        self.assertEqual(s.REVIEWED_INDEPENDENT_SIGNER_PINS,())
        with patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"}),patch.object(s,"_read_fd",side_effect=AssertionError("must not read fd")):
            args={k:None for k in ("work","decision_fd","decision_signature_fd","approval_public_fd","expected_decision_sha","expected_approval_public_sha","signer_private_fd","expected_signer_public_sha","customer_public_fd","customer_session_fd")}
            with self.assertRaises(ValueError):s.sign_actual_owner_current(**args)
            with self.assertRaises(ValueError):s.sign_actual_reserved_host(**args,phase_fds={})
    def test_real_procfs_uid_gid_rows_and_wrong_credentials(self):
        actual=Path("/proc/self/status").read_text()
        self.assertTrue(s._status_credentials(actual,os.getuid(),os.getgid()))
        for uid,gid in ((os.getuid()+1,os.getgid()),(os.getuid(),os.getgid()+1)):
            with self.assertRaises(ValueError):s._status_credentials(actual,uid,gid)
        synthetic="Uid:\t42171\t42171\t42171\t42171\nGid:\t42171\t42171\t42171\t42171\n"
        self.assertTrue(s._status_credentials(synthetic,42171,42171))
        for bad in (synthetic.replace("Gid:",r"Gid:\\s+"),synthetic+"Gid: 42171 42171 42171 42171\n",synthetic.replace("Gid:\t42171","Gid:\t42172",1)):
            with self.assertRaises(ValueError):s._status_credentials(bad,42171,42171)
    def test_exact_joined_host_mandatory_signed_catalogue_schema(self):
        from tests.deploy import current115_product_test_continued_phase_host as h
        from tests.deploy import current115_product_test_continued_host as actual
        from test_current115_product_test_continued_phase_host import Cases as HostCases
        self.assertTrue(s._require_host_fields(h.FIELDS))
        s._require_actual_host_contract()
        with self.assertRaises(ValueError):s._require_host_fields(h.FIELDS-{"catalogue_sha"})
        with self.assertRaises(ValueError):s._require_host_fields(h.FIELDS|{"unreviewed_field"})
        # Existing exact protected verifier from joined host source, no mock
        # shape acceptance: this is an ephemeral synthetic signature test only.
        HostCases.setUpClass()
        case=HostCases("test_signed_host_scope_and_separate_peer_identity")
        self.assertEqual(set(case.record),s.HOST_FIELDS)
        accepted=case.verify(case.record);self.assertEqual(accepted.record()["catalogue_sha"],"f"*64)
        for bad in ({k:v for k,v in case.record.items() if k!="catalogue_sha"},case.record|{"catalogue_sha":"invalid"}):
            with self.assertRaises(ValueError):case.verify(bad)
        signed=s.canonical(case.record);original_sig=case.key.sign(h.DOMAIN+signed)
        with self.assertRaises(ValueError):case.verify(case.record|{"catalogue_sha":"d"*64},signature=original_sig)
        self.assertIn("read_only(runtime,catalogue_query())",inspect.getsource(actual.catalogue_fingerprint))
        query=actual.catalogue_query()
        for required in ("pg_namespace","pg_proc","p.prosrc","p.proacl","pg_attribute","pg_policy","pg_trigger","pg_auth_members","pg_database","sha256("):
            self.assertIn(required,query)
        self.assertNotIn("rolpassword",query)
    def test_actual_source_requires_fresh_context_and_reserved_stopped_host(self):
        actual=inspect.getsource(s._actual_queued)+inspect.getsource(s.canonical_policy_queries);host=inspect.getsource(s._actual_host_descriptor);peer=inspect.getsource(s._reserved_peer)
        for witness in ("read_request(runtime,binding,1)","POLICY","valid_until>clock_timestamp()","parse_witness","Context(b[","observe_initial_identity","_browser_witness","verify_operator_packet"):
            self.assertIn(witness,actual)
        self.assertIn("catalogue_fingerprint(runtime)",host);self.assertIn("temporary_role_state(runtime)",host);self.assertIn("INITIAL_IDENT",host)
        self.assertIn('peer["State"]["Status"]=="created"',peer)
        for source in (actual,host,peer):
            self.assertNotIn("ALTER ROLE",source);self.assertNotIn("GRANT CONNECT",source);self.assertNotIn("INSERT INTO",source)
if __name__=="__main__":unittest.main(verbosity=2)
