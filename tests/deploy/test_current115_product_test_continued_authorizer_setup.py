"""Isolated pure permit/authorizer/lock/source checks; no actual approval or DB role."""
import inspect,os,time,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from internal.runtime.current115_metadata_review_scope import _read_fd
from tests.deploy import current115_product_test_continued_permit_issuer as p
from tests.deploy import current115_product_test_continued_authorizer as a
from tests.deploy import current115_product_test_continued_signer_setup as setup
from tests.deploy import current115_product_test_owner_current_signer as s
from tests.deploy.current115_product_test_owner_current_lock import lock_sql,locked_original_request
from tests.deploy.test_current115_product_test_owner_current_signer import Tests as SignerCases
class Cases(unittest.TestCase):
    def setUp(self):
        c=SignerCases();c.setUp();self.c=c;self.now=int(time.time())
        self.recipe=p.recipe_manifest_sha((("synthetic-reviewed-launcher","a"*40),))
        self.instruction=dict(purpose=p.INSTRUCTION_PURPOSE,action=p.ACTION,operator_actor=c.value["independent_authorizer_actor"],tenant="product-test-tenant",
            reviewed_recipe_manifest_sha=self.recipe,expires_at=self.now+90,start_roles=sorted(p.START_ROLES),a01_roles=sorted(p.A01_ROLES),owner_cap_micro=50000,
            fixture_only=True,owner_current_only=True,provider_authorized=False,receipt_authorized=False,enrollment_authorized=False,transport_authorized=False)
    def parse_instruction(self,value):
        raw=s.canonical(value);return p.validate_instruction(raw,s.digest(raw),self.recipe,self.now)
    def test_explicit_separate_test_instruction_and_signature(self):
        i=self.parse_instruction(self.instruction);c=self.c
        candidate=c.verify();key=Ed25519PrivateKey.generate();pub=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        kp=dict(policy_public_sha=s.digest(pub),authorizer_public_sha=s.digest(c.public),signer_public_sha=s.digest(c.signer_pub))
        policy=p.policy_from_actual_candidate(candidate,c.binding,i,kp)
        result=a.verify_external_policy(raw=policy,expected_sha=s.digest(policy),signature=key.sign(a.POLICY_DOMAIN+policy),public=pub,expected_public_sha=s.digest(pub),candidate=candidate,binding=c.binding,now=self.now)
        self.assertEqual(result["action"],p.ACTION);self.assertFalse(result["transport_authorized"])
        with self.assertRaises(ValueError):a.verify_external_policy(raw=policy,expected_sha=s.digest(policy),signature=key.sign(a.POLICY_DOMAIN+policy),public=pub,expected_public_sha=s.digest(c.public),candidate=candidate,binding=c.binding,now=self.now)
        for k,v in (("action","LOGIN"),("fixture_only",False),("owner_cap_micro",50001),("provider_authorized",True),("expires_at",self.now),("tenant","wrong"),("start_roles",[]),("reviewed_recipe_manifest_sha","f"*64)):
            with self.assertRaises(ValueError):self.parse_instruction(self.instruction|{k:v})
    def test_lock_exact_original_request_read_and_nowait_only(self):
        q=lock_sql(self.c.binding)
        self.assertIn("pg_try_advisory_xact_lock_shared",q);self.assertIn("FOR SHARE OF r,p,m,q,l NOWAIT",q)
        self.assertIn("valid_until>clock_timestamp()",q);self.assertIn("snapshot_v1.customer_strategy_run",q)
        self.assertIn("idle_in_transaction_session_timeout",q)
        for denied in ("INSERT INTO","UPDATE snapshot_v1","DELETE FROM","ALTER ROLE","GRANT CONNECT"):self.assertNotIn(denied,q)
        actual=inspect.getsource(locked_original_request);self.assertIn("ROLLBACK;",actual);self.assertIn("business_catalog(runtime)",actual)
        for actual in (inspect.getsource(p.issue_explicit_fresh_policy),inspect.getsource(a.authorize_actual),inspect.getsource(s.sign_actual_owner_current),inspect.getsource(s.sign_actual_reserved_host)):
            self.assertIn("locked_original_request",actual);self.assertIn("still_locked()",actual)
    def test_real_root0400_one_shot_fd_no_replay_mechanical_only(self):
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"synthetic-test-key";raw=Ed25519PrivateKey.generate().private_bytes_raw()
            s._write_once(path,raw)
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
            try:self.assertEqual(_read_fd(fd,32),raw)
            finally:os.close(fd)
            self.assertEqual(path.stat().st_mode&0o777,0o400)
            with self.assertRaises(FileExistsError):s._write_once(path,raw)
            path.unlink();self.assertFalse(path.exists())
    def test_closed_setup_cannot_prepare_or_mint_policy(self):
        self.assertEqual(p.REVIEWED_PERMIT_ISSUER_PINS,());self.assertEqual(a.REVIEWED_AUTHORIZER_PINS,());self.assertEqual(setup.REVIEWED_SETUP_PINS,())
        body=inspect.getsource(setup.independently_authorize_fresh_continuation)
        self.assertNotIn("Ed25519PrivateKey",body);self.assertIn('operation="issue"',body);self.assertIn("verify_external_policy",body)
        self.assertIn("prepare_projection",body);self.assertLess(body.index("verify_host_approval"),body.index('cmd("docker","start"'))
        self.assertIn('"policy-private.key","authorizer-private.key","signer-private.key"',body)
        self.assertIn('args[:2]==["--operation","issue"]',inspect.getsource(setup._process))
        with patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"}):
            for gate in (p.gate,a.gate,setup.gate):
                with self.assertRaises(ValueError):gate()
if __name__=="__main__":unittest.main(verbosity=2)
