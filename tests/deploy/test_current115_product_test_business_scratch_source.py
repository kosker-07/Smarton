"""Independently protected customer-only scratch recipe, source/local tests only."""
from pathlib import Path
import hashlib,json,tempfile,time,unittest
from unittest.mock import patch
from types import SimpleNamespace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.contracts.service import Context
from internal.runtime.current115_product_test_native_identity import canonical,digest
from internal.runtime.current115_product_test_canonical_customer import OneShotRequest
from current115_product_test_business_scratch import sha_scratch,verify_operator_packet,SIGN_DOMAIN,OPERATOR_PURPOSE,customer_policy_sql,REVIEWED_BUSINESS_SCRATCH_PINS,read_request,SHARED_POLICY_BLOB
from current115_product_test_canonical_session_witness import read_current_request_session
from test_current115_product_test_canonical_customer_source import fixture
ROOT=Path(__file__).resolve().parents[2]
class Cases(unittest.TestCase):
    def test_exact_scratch_map_and_signed_customer_only_packet(self):
        v,parse,_,native,identity=fixture()
        scratch=dict(source_container_id="old",source_volume="old-v",source_image_id="old-i",source_archive_sha=v["source_archive_sha"],target_container_id="new",target_volume="new-v",target_image_id="new-i",network_id="net-id",network_name="net",private_cidr=v["business_cidr"],db_ip=v["business_db_ip"],customer_business_ip=v["customer_business_ip"],reviewer_business_ip="10.234.23.4",cluster_identifier=v["business_cluster"],journal_sha=v["profile_journal_sha"],plan_sha=v["profile_plan_sha"],approval_mount_sha=native.digest)
        h=sha_scratch(scratch);self.assertEqual(h,digest(canonical(scratch).rstrip(b"\n")))
        with self.assertRaises(Exception):sha_scratch({**scratch,"transient_policy_container":"not-bound"})
        # Rebuild fixture binding only with actual exact scratch commitment.
        from internal.runtime.current115_product_test_canonical_binding import parse_binding
        v.update(scratch_identity_commitment_sha=h,product_environment_sha=h);raw=canonical(v);now=int(time.time())
        binding=parse_binding(raw,expected_sha=digest(raw),native=native,identity=identity,expected_native_policy_sha=v["native_key_policy_sha"],expected_reviewer_policy_sha=v["product_identity_policy_sha"],expected_scratch_sha=h,now=now)
        key=Ed25519PrivateKey.generate();public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        packet=dict(purpose=OPERATOR_PURPOSE,binding_sha=binding.digest,scratch_sha=h,native_approval_sha=native.digest,approved_until=v["expires_at"],customer_request_only=True,owner_start=False,claim=False,product_receipt=False,provider=False)
        def verify(p,signature=None,scr=scratch):
            r=canonical(p);return verify_operator_packet(raw=r,signature=key.sign(SIGN_DOMAIN+r) if signature is None else signature,public=public,expected_public_sha=digest(public),binding=binding,scratch=scr,now=now)
        self.assertEqual(verify(packet).binding,binding)
        for k,x in (("owner_start",True),("claim",True),("product_receipt",True),("provider",True),("binding_sha","f"*64),("approved_until",now)):
            with self.assertRaises(Exception):verify({**packet,k:x})
        with self.assertRaises(Exception):verify(packet,signature=b"x"*64)
        with self.assertRaises(Exception):verify(packet,scr={**scratch,"target_container_id":"other"})
        self.assertEqual(REVIEWED_BUSINESS_SCRATCH_PINS,())
    def test_exact_customer_policy_recipe_no_start_request_history_or_claim(self):
        v,_,binding,_,_=fixture();tenant,queue,policy,limit=customer_policy_sql(binding,v["expires_at"])
        self.assertIn("INSERT INTO snapshot_v1.tenant",tenant);self.assertIn("'viewer'",tenant);self.assertIn("'customer_strategy_owner'",tenant)
        self.assertIn("INSERT INTO snapshot_v1.queue_grant",queue);self.assertIn("INSERT INTO snapshot_v1.customer_strategy_principal",policy);self.assertIn("'POLICY'",policy)
        self.assertEqual(limit,"SELECT snapshot_v1.set_customer_strategy_limit(1,1,to_timestamp("+str(v["expires_at"])+"))")
        for s in (tenant,queue,policy,limit):
            self.assertNotIn("customer_strategy_request",s);self.assertNotIn("'START'",s);self.assertNotIn("role_attempt",s);self.assertNotIn("manifest",s)
        with self.assertRaises(Exception):customer_policy_sql(binding,v["expires_at"]+1)
    def test_local_queued_marker_digest_requires_actual_context(self):
        v,_,binding,_,_=fixture()
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"r.sqlite";marker=OneShotRequest(path);session="s"*43;state,csrf=marker.open(session,v["request_key"],v["expires_at"]);calls=[]
            ctx=Context(v["tenant"],v["actors"]["customer_subject"],True,False)
            authority=SimpleNamespace(verify_digest=lambda x:calls.append(x) or ctx)
            first=read_current_request_session(path,binding,"OPEN",authority);self.assertEqual(first,hashlib.sha256(session.encode()).digest())
            marker.claim(session,v["request_key"],state,csrf);marker.queued(session,v["request_key"])
            self.assertEqual(read_current_request_session(path,binding,"QUEUED",authority),first)
            self.assertEqual(calls,[first,first])
            with self.assertRaises(Exception):read_current_request_session(path,binding,"OPEN",authority)
            with self.assertRaises(Exception):read_current_request_session(path,binding,"QUEUED",SimpleNamespace(verify_digest=lambda _:Context("other",ctx.subject,True,False)))
    def test_fixed_closed_runtime_and_source_request_witness(self):
        s=(ROOT/"deploy/smarton/customer-current115-product-test-business-runtime/entry.sh").read_text()
        self.assertIn('reviewed_source_pin=""',s);self.assertIn("roles='customer_strategy_requester,oidc_challenge_runtime,session_issuer,session_resolver,session_revoker'",s)
        self.assertIn("hostssl smarton $roles $app_ip/32 scram-sha-256 clientcert=verify-full",s);self.assertIn("local smarton smarton_admin peer map=product_test_business_local",s);self.assertIn("host all all 0.0.0.0/0 reject",s)
        self.assertIn("business.product-test.smarton.invalid",s);self.assertIn("SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_V1",s)
        self.assertIn("customer_strategy_request",s);self.assertIn("duty='START'",s);self.assertNotIn("ALTER ROLE smarton_admin NOLOGIN",s)
        self.assertEqual(SHARED_POLICY_BLOB,"bac1b09d292102a1b005691da79e749400975698")
        _,_,binding,_,_=fixture()
        with patch("current115_product_test_business_scratch.read_only",side_effect=["1","0|0|0|0|0|0","1"]) as q:
            self.assertTrue(read_request("unused",binding,1))
            self.assertTrue(all("INSERT" not in c.args[1] for c in q.call_args_list))
if __name__=="__main__":unittest.main(verbosity=2)
