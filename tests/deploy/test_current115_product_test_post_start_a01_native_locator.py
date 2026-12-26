"""Pure public locator and common read-only observer source checks."""
import ast,inspect,stat,unittest
from types import SimpleNamespace as NS
from unittest.mock import MagicMock,patch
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
    def test_public_custody_mock_readback_rejects_replacement_and_wrong_issuer_audience(self):
        # Pure mocked metadata/signature-reader test, no key creation or I/O.
        public=b"p"*32;sig=b"s"*64;actor="synthetic-reviewer";sub="synthetic-sub"
        approval_record=dict(tenant="product-test-tenant",actors={"metadata_reviewer_actor":actor},reviewer_external_sub=sub)
        approval=NS(record=lambda:approval_record,digest=self.record["approval_sha"])
        issuer=NS(approval=approval,native_key_policy_sha=self.record["native_key_policy_sha"],public_spki=(("kid","spki"),),expires_at=self.now+100)
        phase=NS(commitment=self.record["phase1_commitment"],deadline_us=self.record["original_deadline_us"],a01_job="a01-job")
        current=NS(binding_sha=self.record["binding_sha"],scratch_sha=self.record["scratch_sha"],retirement_sha=self.record["retirement_sha"],phase1=phase,work=NS(path=None))
        policy=dict(purpose=loc.child.IDENTITY_PURPOSE,binding_sha=current.binding_sha,phase1_commitment=phase.commitment,original_deadline_us=phase.deadline_us,
            a01_job=phase.a01_job,generation=0,approval_sha=approval.digest,issuer=loc.ISSUER,audience=loc.AUDIENCE,tenant=approval_record["tenant"],reviewer_actor=actor,
            external_sub=sub,public=dict(issuer.public_spki),expires_at=issuer.expires_at,identity_only=True,consent=False)
        instruction={k:False for k in loc.child.INSTRUCTION_FIELDS}
        instruction.update(purpose=loc.child.INSTRUCTION_PURPOSE,action=loc.child.INSTRUCTION_ACTION,public_sha=loc.digest(public),binding_sha=current.binding_sha,
            scratch_sha=current.scratch_sha,phase1_commitment=phase.commitment,retirement_sha=current.retirement_sha,phase1_permit_sha="a"*64,
            original_deadline_us=phase.deadline_us,a01_job=phase.a01_job,generation=0,tenant=approval_record["tenant"],actor_map=approval_record["actors"],
            reviewer_actor=actor,external_sub=sub,fresh_identity_approval_sha=approval.digest,fresh_native_key_policy_sha=issuer.native_key_policy_sha,
            fresh_reviewer_policy_sha=loc.digest(loc.canonical(policy)),issuer=loc.ISSUER,audience=loc.AUDIENCE,independent_authorizer_actor=loc.custody.OPERATOR,
            expires_at=self.now+90,fixture_only=True,identity_only=True)
        def directory(**kw):
            return NS(**(dict(st_uid=0,st_gid=0,st_mode=stat.S_IFDIR|0o700,st_dev=12,st_ino=34)|kw))
        def attempt(changed,final):
            owner=dict(purpose=loc.ops.OWNER_PURPOSE,binding_sha=current.binding_sha,scratch_sha=current.scratch_sha,intent_sha="b"*64,
                recipe_sha="c"*64,scope_commitment_sha=loc.custody.scope_reference_sha(changed),work_dev=1,work_ino=2,custody_dev=12,custody_ino=34)
            raw=loc.canonical(changed);files={"identity-public.key":public,"identity-instruction.json":raw,"identity-instruction.sig":sig}
            path=MagicMock();path.resolve.return_value=path;path.lstat.side_effect=[directory(),final];path.__truediv__.side_effect=lambda name:name
            with patch.object(loc,"gate"),patch.object(loc,"_read_relative",return_value=loc.canonical(owner)) as read,\
                patch.object(loc.os,"fstat",return_value=NS(st_dev=1,st_ino=2)),patch.object(loc.os,"listdir",return_value=loc.custody.INSTRUCTION_ISSUED),\
                patch.object(loc.custody,"CUSTODY",path),patch.object(loc,"protected_read",side_effect=lambda name,limit:files[name]),\
                patch.object(loc,"Ed25519PublicKey"),patch.object(loc.time,"time",return_value=self.now):
                out=loc._public_custody(0,current,self.parse(),issuer,sealed=False)
                self.assertEqual(path.lstat.call_count,2);self.assertEqual(read.call_count,2)
                return out
        self.assertEqual(attempt(instruction,directory())["identity-public.key"],public)
        for change in (dict(st_dev=99),dict(st_ino=99),dict(st_mode=stat.S_IFDIR|0o755),dict(st_uid=1),dict(st_gid=1)):
            with self.subTest(replacement=change):
                with self.assertRaises(Exception):attempt(instruction,directory(**change))
        for field in ("issuer","audience"):
            with self.subTest(wrong=field):
                with self.assertRaises(Exception):attempt(instruction|{field:"wrong"},directory())
    def test_in_process_uses_common_proof_and_locator_publication_after_actual_observation(self):
        self.assertIn("_observe_issuer_public",inspect.getsource(obs._observe_issuer))
        self.assertIn("_owned_reviewer_public",inspect.getsource(host._owned_reviewer))
        code=inspect.getsource(run.run_identity_only);self.assertLess(code.index("first=observe_dual_issuer_only"),code.index("publish_native_public_locator(s="))
        self.assertLess(code.index("publish_native_public_locator(s="),code.index("_independent_instruction("))
        self.assertIn('write(s.work/LOCATOR_NAME,raw)',inspect.getsource(loc.publish_native_public_locator))
if __name__=="__main__":unittest.main(verbosity=2)
