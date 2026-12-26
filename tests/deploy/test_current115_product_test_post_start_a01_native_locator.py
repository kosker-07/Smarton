"""Pure public locator and common read-only observer source checks."""
import ast,inspect,unittest
from tests.deploy import current115_product_test_post_start_a01_native_locator as loc
from tests.deploy import current115_product_test_post_start_a01_native_observer as obs
from tests.deploy import current115_product_test_post_start_a01_native_host as host
from tests.deploy import current115_product_test_phase2_native_identity_only_run as run

class Cases(unittest.TestCase):
    def setUp(self):
        self.now=1234;self.expected=dict(binding_sha="1"*64,scratch_sha="2"*64,phase1_commitment="3"*64,retirement_sha="4"*64,
            original_deadline_us=(self.now+120)*1000000,now=self.now)
        self.record=dict(purpose=loc.PURPOSE,**{k:v for k,v in self.expected.items() if k!="now"},native_token="a"*12,
            native_work_dev=1,native_work_ino=2,operator_policy_sha="5"*64,approval_sha="6"*64,native_key_policy_sha="7"*64,
            reviewer_ui_ca_sha="8"*64,reviewer_ui_cert_sha="9"*64,execution_authorized=False)
    def parse(self,v=None,**kw):
        return loc.parse_metadata(loc.canonical(self.record if v is None else v),**(self.expected|kw))
    def test_public_locator_exact_scope_and_no_secrets(self):
        result=self.parse();self.assertFalse(result.execution_authorized);self.assertEqual(result.record(),self.record)
        self.assertEqual(result.commitment,loc.digest(result.raw))
        for k,v in (("binding_sha","0"*64),("scratch_sha","0"*64),("phase1_commitment","0"*64),("retirement_sha","0"*64),
            ("original_deadline_us",self.now*1000000),("native_token","../old"),("native_work_ino",0),("execution_authorized",True),
            ("reviewer_ui_ca_sha","9"*64),("operator_policy_sha","bad")):
            with self.subTest(field=k):
                with self.assertRaises(Exception):self.parse(self.record|{k:v})
        for field in ("password","client_secret","private_key","session_digest","native_dict","supervisor","prepared_images","old_credential","caller_digest"):
            with self.assertRaises(Exception):self.parse(self.record|{field:"not-allowed"})
        with self.assertRaises(Exception):self.parse(now=self.now+120)
    def test_actual_reader_and_gate_hold_no_reconstruction(self):
        for fn,args in ((loc.gate,()),(loc.observe_independent_issuer,(None,None)),(loc.observe_independent_stopped_reviewer,(None,None)),
                        (loc.observe_independent_live_reviewer_transport,(None,None)),(obs.gate,())):
            with self.assertRaises(Exception):fn(*args)
        common=inspect.getsource(obs._observe_issuer_public);self.assertNotIn('native[',common);self.assertNotIn("PreparedImages",common)
        self.assertIn("db_observation",common);self.assertIn("exact_approved_jwks",common);self.assertIn("issuer_doc",common)
        root=inspect.getsource(loc._actual_issuer);self.assertNotIn("Supervisor(",root);self.assertNotIn("PreparedImages(",root)
        self.assertIn("_observe_issuer_public", root)
        reviewer=inspect.getsource(loc._observe_reviewer);self.assertIn("_owned_reviewer_public",reviewer)
        self.assertIn("_child_current",reviewer);self.assertIn("_public_custody",reviewer);self.assertIn("_material_equality",reviewer)
        self.assertNotIn("native[",reviewer);self.assertIn("del material",reviewer)
        read=inspect.getsource(loc._read_relative);self.assertIn("os.O_NOFOLLOW",read);self.assertIn("0o400",read)
        public=inspect.getsource(loc._public_custody);self.assertNotIn("protected_read(p/ops.PRIVATE",public);self.assertIn("not os.path.lexists(p/ops.PRIVATE)",public)
    def test_in_process_uses_common_proof_and_locator_publication_after_actual_observation(self):
        self.assertIn("_observe_issuer_public",inspect.getsource(obs._observe_issuer))
        self.assertIn("_owned_reviewer_public",inspect.getsource(host._owned_reviewer))
        code=inspect.getsource(run.run_identity_only);self.assertLess(code.index("first=observe_dual_issuer_only"),code.index("publish_native_public_locator(s="))
        self.assertLess(code.index("publish_native_public_locator(s="),code.index("_independent_instruction("))
        self.assertIn('write(s.work/LOCATOR_NAME,raw)',inspect.getsource(loc.publish_native_public_locator))
if __name__=="__main__":unittest.main(verbosity=2)
