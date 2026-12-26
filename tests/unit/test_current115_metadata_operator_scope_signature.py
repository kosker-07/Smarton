"""Synthetic independent Ed25519 scope signing tests, not actual approval."""
from hashlib import sha256
import json,os,tempfile,unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,PublicFormat,NoEncryption
from internal.runtime.current115_metadata_operator_scope_signature import (
    POLICY_PURPOSE,parse_policy,build_scope,sign_scope,signed_scope_from_fds,
)
import test_current115_metadata_review_scope as scope_test
NOW=scope_test.NOW
def sha(v):return sha256(v).hexdigest()
def raw(v):return (json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")

class OperatorSignatureTests(unittest.TestCase):
    def setUp(self):
        self.scope=scope_test.ScopeTests();self.scope.setUp()
        self.key=Ed25519PrivateKey.generate()
        self.pub=self.key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
        self.secret=self.key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())
        v=json.loads(self.scope.intent.canonical_record)["intent"]
        self.policy=dict(purpose=POLICY_PURPOSE,native_approval_sha=self.scope.native.digest,native_request_sha=v["native_request_sha"],
            scratch_sha=self.scope.doc["scratch_sha"],tenant_id=v["tenant_id"],subject=v["subject"],request_key=v["request_key"],job_id=v["job_id"],
            worker_actor=v["worker_actor"],owner_actor=v["owner_actor"],operator_actor=v["operator_actor"],launch_reviewer_actor=v["launch_reviewer_actor"],
            configuration_reviewer_actor=v["configuration_reviewer_actor"],proposed_metadata_reviewer_actor=v["proposed_metadata_reviewer_actor"],
            proposed_broker_actor=v["proposed_broker_actor"],identity_policy_sha="1"*64,nonce_sha="2"*64,
            root_operator_actor="root-approval-actor",operator_max_until=NOW+40,review_window_seconds=30,signing_public_sha=sha(self.pub),
            reviewer_decision_only=True,enrollment_authorized=False,transport_authorized=False)
        self.approved=parse_policy(raw(self.policy),expected_sha=sha(raw(self.policy)),expected_public_sha=sha(self.pub),native=self.scope.native,now=NOW)
    def build(self,context=None,now=NOW):
        return build_scope(policy=self.approved,native=self.scope.native,actual_context=self.scope.context if context is None else context,
            actual_scratch=self.scope.scratch,now=now)
    def test_policy_scope_fresh_context_and_expiry(self):
        scope=self.build();doc=json.loads(scope)
        self.assertTrue(doc["reviewer_decision_only"]);self.assertFalse(doc["enrollment_authorized"]);self.assertFalse(doc["transport_authorized"])
        self.assertEqual(doc["operator_approval_until"],NOW+30)
        with self.assertRaises(ValueError):self.build(context=dict(self.scope.context,worker_actor="other"))
        with self.assertRaises(ValueError):self.build(now=NOW+39)
        for k,v in (("root_operator_actor","owner-a"),("enrollment_authorized",True),("signing_public_sha","a"*64),("review_window_seconds",61)):
            bad=dict(self.policy,**{k:v})
            with self.subTest(k=k),self.assertRaises(ValueError):parse_policy(raw(bad),expected_sha=sha(raw(bad)),expected_public_sha=sha(self.pub),native=self.scope.native,now=NOW)
    def test_detached_signature_and_wrong_key_or_tamper(self):
        if os.geteuid()!=0:self.skipTest("synthetic protected root FD requires root")
        with tempfile.TemporaryDirectory() as tmp:
            def fd(name,content):
                path=os.path.join(tmp,name)
                w=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o400)
                try:os.write(w,content)
                finally:os.close(w)
                return os.open(path,os.O_RDONLY)
            scope=self.build()
            keyfd=fd("key",self.secret)
            try:
                signature=sign_scope(scope,private_fd=keyfd,expected_public_sha=sha(self.pub))
                with self.assertRaises(ValueError):sign_scope(scope,private_fd=keyfd,expected_public_sha="a"*64)
            finally:os.close(keyfd)
            fds=[fd("scope",scope),fd("sig",signature),fd("pub",self.pub)]
            try:
                kw=self.scope.kwargs()
                out=signed_scope_from_fds(*fds,expected_public_sha=sha(self.pub),expected_sha=sha(scope),**kw)
                self.assertEqual(out.state,"INDEPENDENT_SCOPE_REVIEW_REQUIRED");self.assertFalse(out.enrollment_authorized)
                with self.assertRaises(ValueError):signed_scope_from_fds(*fds,expected_public_sha="a"*64,expected_sha=sha(scope),**kw)
                badsig=fd("bad-sig",bytes([signature[0]^1])+signature[1:])
                try:
                    with self.assertRaises(ValueError):signed_scope_from_fds(fds[0],badsig,fds[2],expected_public_sha=sha(self.pub),expected_sha=sha(scope),**kw)
                finally:os.close(badsig)
                tampered=scope.replace(b'"reviewer_decision_only":true',b'"reviewer_decision_only":false')
                badscope=fd("bad-scope",tampered)
                try:
                    with self.assertRaises(ValueError):signed_scope_from_fds(badscope,fds[1],fds[2],expected_public_sha=sha(self.pub),expected_sha=sha(tampered),**kw)
                finally:os.close(badscope)
            finally:
                for x in fds:os.close(x)
    def test_host_and_operator_default_hold_no_legacy_or_enroll_grant(self):
        import sys
        from pathlib import Path
        path=Path(__file__).resolve().parents[1]/"deploy"
        sys.path.insert(0,str(path))
        try:
            import current115_metadata_review_scope_host as host
            import current115_metadata_independent_operator_process as operator
            with self.assertRaises(host.Hold):host.require_reviewed_scope_adapter()
            with self.assertRaises(ValueError):operator.require_reviewed_operator()
            grants=host.REVIEW_ONLY_GRANTS
            self.assertEqual(set(grants),{"customer_strategy_limit_admin","customer_strategy_starter","role_attempt_runtime","customer_strategy_metadata_review_service"})
            self.assertEqual(grants["role_attempt_runtime"][-1],("current115_metadata_admission_v1.collect_current_context(text,text,text,text,text,bigint,text)",))
            for spec in grants.values():
                self.assertTrue(all(x.startswith("current115_metadata_") and ".enroll(" not in x for x in spec[-1]))
        finally:sys.path.remove(str(path))
if __name__=="__main__":unittest.main()
