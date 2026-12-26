"""Finite redaction source regression; no actual authority."""
import ast,contextlib,io,os,subprocess,sys,unittest
from pathlib import Path
from unittest.mock import patch
from tests.deploy import current115_product_test_continued_diagnostic as d
from tests.deploy import current115_product_test_continued_signer_setup as setup
ROOT=Path(__file__).resolve().parents[2]
class Cases(unittest.TestCase):
    def test_exact_child_marker_and_no_raw_exception(self):
        d.begin();d.mark("witness_customer_exec");output=io.StringIO()
        with contextlib.redirect_stderr(output):d.child_failure("issuer_issue",ValueError("private raw data"))
        raw=output.getvalue().encode();self.assertNotIn(b"private raw data",raw)
        self.assertEqual(d.parse_child(raw,"issuer_issue"),dict(operation="issuer_issue",stage="witness_customer_exec",category="value_error"))
        fallback=dict(operation="issuer_issue",stage="entry",category="unreported")
        self.assertEqual(d.parse_child(raw+raw,"issuer_issue"),fallback)
        self.assertEqual(d.parse_child(d.PREFIX+b'{"category":"value_error","operation":"issuer_issue","stage":"witness_customer_exec","raw":"secret"}\n',"issuer_issue"),fallback)
        self.assertEqual(d.parse_child(d.PREFIX+b'{"category":"value_error","operation":"issuer_issue","stage":"secret"}\n',"issuer_issue"),fallback)
        self.assertEqual(d.parse_child(raw,"authorizer")["category"],"unreported")
    def test_setup_one_shot_failure_no_scratch_access(self):
        class Trap:
            def __getattribute__(self,name):raise AssertionError("must never touch actual scratch")
        args={k:None for k in ("binding","scratch","runtime","customer_app","customer_pins","session_digest","native","reviewer_app","reviewer_state","reviewer_inode","reviewer_policy","reviewer_session_sha","reviewer_browser_witness","phase_pki","socket_dir","existing_browser_password","customer_operator_public_sha","expires_at","relay_image","relay_image_id")}
        with patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"}):
            with self.assertRaises(ValueError):setup.independently_authorize_fresh_continuation(s=Trap(),**args)
        q=setup.consume_setup_diagnostic()
        self.assertTrue(d.validate_setup_diagnostic(q));self.assertEqual(q,dict(stage="setup_gate",category="value_error",child=None))
        self.assertIsNone(setup.consume_setup_diagnostic())
    def test_real_closed_child_gate_process_only(self):
        env={"PATH":os.environ["PATH"],"HOME":"/tmp","PYTHONPATH":str(ROOT)+":"+str(ROOT/"tests/deploy")+":"+str(ROOT/"tests/postgres"),
            "GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"}
        for file,args,op in (("current115_product_test_continued_permit_issuer.py",["--operation","issue"],"issuer_issue"),("current115_product_test_continued_authorizer.py",[],"authorizer"),("current115_product_test_owner_current_signer.py",["--operation","host"],"host_signer")):
            p=subprocess.run([sys.executable,"-B",str(ROOT/"tests/deploy"/file),*args],env=env,capture_output=True,timeout=10)
            self.assertEqual(p.returncode,78);self.assertEqual(p.stdout,b"")
            self.assertEqual(d.parse_child(p.stderr,op),dict(operation=op,stage="gate",category="value_error"))
    def test_source_literal_substages_are_finite(self):
        for file in ("current115_product_test_continued_signer_setup.py","current115_product_test_continued_authorizer.py","current115_product_test_continued_permit_issuer.py","current115_product_test_owner_current_signer.py","current115_product_test_owner_current_lock.py"):
            tree=ast.parse((ROOT/"tests/deploy"/file).read_text())
            for x in ast.walk(tree):
                if isinstance(x,ast.Call) and isinstance(x.func,ast.Name) and x.func.id=="mark" and x.args and isinstance(x.args[0],ast.Constant):self.assertIn(x.args[0].value,d.STAGES)
        self.assertIn("customer_witness_context_can_submit_false",d.STAGES)
if __name__=="__main__":unittest.main(verbosity=2)
