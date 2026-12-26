"""Focused default-closed source and harmless root-only public FD tests."""
import ast,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,Mock
from tests.deploy import current115_product_test_continued_supervisor as supervisor
from tests.deploy import current115_product_test_continued_fixture_launcher as launcher
from tests.deploy import current115_product_test_phase2_fresh_issuer_evidence as evidence
from tests.deploy import current115_product_test_phase2_fresh_evidence_entry as entry
from tests.deploy import current115_product_test_phase2_fresh_evidence_installer as installer

class Cases(unittest.TestCase):
    def test_modes_default_closed(self):
        with patch.dict(os.environ,{},clear=True):
            evidence.require_evidence_mode(False)
            with self.assertRaises(ValueError):evidence.require_evidence_mode(True)
            with patch.dict(os.environ,{evidence.EVIDENCE_ENV:"yes"}):
                with self.assertRaises(ValueError):evidence.require_evidence_mode(False)
        self.assertEqual(entry.exact_fd_args(["entry","--intent-fd","3","--intent-pin-fd","4"]),(3,4))
        for bad in (["entry"],["entry","--intent-fd","3","--intent-pin-fd","3"],["entry","--intent-fd","2","--intent-pin-fd","4"]):
            with self.assertRaises(ValueError):entry.exact_fd_args(bad)
        self.assertFalse(launcher.REVIEWED_FRESH_EVIDENCE_LAUNCHER_PINS)
        self.assertIsNone(launcher.REVIEWED_FRESH_EVIDENCE_RECIPE_SHA)

    def test_source_compile_only_distinct_fresh_mode(self):
        old_i,old=supervisor.compile_continued_sources()
        i,new=supervisor.compile_continued_sources(evidence_only=True)
        self.assertEqual(old_i,i)
        ast.parse(i);ast.parse(new)
        self.assertNotIn("fresh_evidence_controller",old)
        self.assertIn("fresh_evidence_controller",new)
        self.assertIn("self.work=mkdir(root/self.prefix);register_fresh_evidence_work(self.work);",new)
        self.assertNotIn("register_fresh_evidence_work",old)
        self.assertLess(new.index("verify_fresh_evidence_child_absent(self.work)"),new.index("order=[x for k in"))
        self.assertIn("check(\"actual_phase2_evidence_images_prestaged_before_old_clock\",True)",new)
        self.assertLess(new.index("s.prepared_evidence_images=prepare_evidence_images_before_clock()"),new.index('s.stage="fresh_identity"'))
        self.assertLess(new.index("retire_fresh_evidence_child(self.fresh_evidence_controller)"),new.index("order=[x for k in"))
        self.assertNotIn("preliminary_intent_fd",new)

    def test_outer_supervisor_unknown_preserves_both_custodies(self):
        self.assertTrue(launcher._evidence_supervisor_cleanup_known(False,None,None))
        self.assertFalse(launcher._evidence_supervisor_cleanup_known(True,None,None))
        child=Mock();child.poll.return_value=None
        self.assertFalse(launcher._evidence_supervisor_cleanup_known(True,child,0))
        child.poll.return_value=78
        self.assertFalse(launcher._evidence_supervisor_cleanup_known(True,child,78))
        child.poll.return_value=0
        self.assertFalse(launcher._evidence_supervisor_cleanup_known(True,child,None))
        self.assertTrue(launcher._evidence_supervisor_cleanup_known(True,child,0))

    def test_installer_exact_three_site_guarded_variant(self):
        raw=(installer.ROOT/installer.INSTALLER_SOURCE).read_text()
        compiled=installer.compile_evidence_installer();ast.parse(compiled)
        self.assertIn("with tempfile.TemporaryDirectory",raw)
        self.assertNotIn("with tempfile.TemporaryDirectory",compiled)
        self.assertIn("with _owned_evidence_installer_directory(project) as lifetime",compiled)
        self.assertLess(compiled.index("lifetime.begin()"),compiled.index('cfg=json.loads(dc('))
        self.assertLess(compiled.index('dc("--profile","prospective115-peer-review","--profile","prospective115-operator-review","down"'),compiled.index("lifetime.confirm_down()"))
        self.assertIn('finally:\n            need(verify_fresh_evidence_installer_absent(root) is True)\n            dc("--profile","prospective115-peer-review","--profile","prospective115-operator-review","down"',compiled)

    @unittest.skipUnless(os.geteuid()==0,"root harmless local directory only")
    def test_installer_context_preserves_unknown_and_removes_reaped(self):
        from tests.deploy import current115_product_test_phase2_fresh_evidence_observer as observer
        project="smarton-prospective115-0123456789ab"
        held=None
        try:
            with patch.object(evidence,"gate"),patch.object(observer,"register_fresh_evidence_installer_root") as register,patch.object(observer,"verify_fresh_evidence_installer_absent",return_value=False):
                with self.assertRaises(ValueError):
                    with installer._owned_evidence_installer_directory(project) as lifetime:
                        held=lifetime.root;self.assertEqual(register.call_args.args,(held,))
                self.assertTrue(held.is_dir())
        finally:
            if held is not None:held.rmdir()
        with patch.object(evidence,"gate"),patch.object(observer,"register_fresh_evidence_installer_root") as register,patch.object(observer,"verify_fresh_evidence_installer_absent",return_value=True) as checked:
            with installer._owned_evidence_installer_directory(project) as lifetime:
                clean=lifetime.root;self.assertEqual(register.call_args.args,(clean,))
            checked.assert_called_once_with(clean);self.assertFalse(clean.exists())

    def test_exact_compose_inventory_mock_negative(self):
        project="smarton-prospective115-0123456789ab"
        with patch.object(installer.subprocess,"run",return_value=Mock(returncode=0,stdout=b"")) as run:
            self.assertTrue(installer._compose_project_absent(project))
            self.assertEqual(run.call_count,5)
            for call in run.call_args_list[:3]:
                self.assertIn("label=com.docker.compose.project="+project,call.args[0])
            for call in run.call_args_list[3:]:
                self.assertTrue(call.args[0][-1].startswith("name="+project+"_"))
        with patch.object(installer.subprocess,"run",return_value=Mock(returncode=0,stdout=b"owned-resource\n")):
            with self.assertRaises(ValueError):installer._compose_project_absent(project)
        with patch.object(installer.subprocess,"run",return_value=Mock(returncode=1,stdout=b"")):
            with self.assertRaises(ValueError):installer._compose_project_absent(project)

    @unittest.skipUnless(os.geteuid()==0,"root harmless local directory only")
    def test_installer_down_failure_preserves_and_success_or_never_remove(self):
        from tests.deploy import current115_product_test_phase2_fresh_evidence_observer as observer
        project="smarton-prospective115-0123456789ab"
        failed=None
        with patch.object(evidence,"gate"),patch.object(observer,"register_fresh_evidence_installer_root"),patch.object(observer,"verify_fresh_evidence_installer_absent",return_value=True),patch.object(installer,"_compose_project_absent",return_value=True) as absent:
            try:
                with self.assertRaises(ValueError):
                    with installer._owned_evidence_installer_directory(project) as lifetime:
                        failed=lifetime.root;lifetime.begin()
                        # Exact down raised before confirm_down. No owned
                        # resource or real Docker command is used here.
                        raise RuntimeError("simulated down failure")
                self.assertTrue(failed.is_dir());self.assertEqual(absent.call_count,1)
            finally:
                if failed is not None:failed.rmdir()
            absent.reset_mock()
            with installer._owned_evidence_installer_directory(project) as lifetime:
                clean=lifetime.root;lifetime.begin();lifetime.confirm_down()
            self.assertFalse(clean.exists());self.assertEqual(absent.call_count,3)
            absent.reset_mock()
            with installer._owned_evidence_installer_directory(project) as lifetime:
                never=lifetime.root
            self.assertFalse(never.exists());absent.assert_not_called()

    @unittest.skipUnless(os.geteuid()==0,"root public file fixture only")
    def test_exact_public_fd_cleanup(self):
        d=Path(tempfile.mkdtemp(prefix="smarton-fresh-issuer-evidence-intent-",dir="/tmp"))
        d.chmod(0o700);a=d.lstat();inode=(a.st_dev,a.st_ino)
        dirfd=os.open(d,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);created={}
        try:
            fd,ino=launcher._evidence_intent_file(d,dirfd,inode,"evidence-intent.json",b"synthetic-public-test\n",created)
            os.close(fd);self.assertEqual(created["evidence-intent.json"],ino)
            f=d/"foreign";f.write_bytes(b"public")
            with self.assertRaises(ValueError):launcher._retire_evidence_intent_directory(d,dirfd,inode,created)
            self.assertTrue(f.exists());f.unlink()
            launcher._retire_evidence_intent_directory(d,dirfd,inode,created)
            self.assertFalse(d.exists())
        finally:
            os.close(dirfd)
            if d.exists():
                for f in d.iterdir():f.unlink()
                d.rmdir()
