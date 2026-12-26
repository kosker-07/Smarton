"""Focused dormant source + actual local public intent FD tests only."""
import inspect,json,os,shutil,tempfile,time,unittest
from unittest.mock import patch
from pathlib import Path
from tests.deploy import current115_product_test_continued_fixture_launcher as launcher
from tests.deploy import current115_product_test_phase2_identity_preliminary_entry as entry
from tests.deploy import current115_product_test_phase2_identity_preliminary_handoff as handoff
from tests.deploy import current115_product_test_post_start_a01_identity_custody as custody
from tests.deploy import current115_product_test_continued_supervisor as supervisor

class Cases(unittest.TestCase):
    def test_fixed_identity_only_intent_and_default_closed(self):
        self.assertEqual(launcher.REVIEWED_PRELIMINARY_LAUNCHER_PINS,())
        self.assertIsNone(launcher.REVIEWED_PRELIMINARY_RECIPE_SHA)
        with self.assertRaises(ValueError):launcher.launch_identity_preliminary_once()
        now=int(time.time());recipe="1"*64;raw=launcher.identity_preliminary_intent(recipe,now);v=json.loads(raw)
        self.assertEqual(set(v),custody.INTENT_FIELDS)
        self.assertEqual(v["expires_at"],now+900)
        self.assertTrue(v["fixture_only"] and v["identity_only"])
        self.assertTrue(all(v[k] is False for k in custody.FALSE_FLAGS))
        self.assertFalse(custody.validate_intent(raw,expected_intent_sha=launcher.digest(raw),expected_recipe_sha=recipe,now=now).execution_authorized)
        bad=launcher.canonical(v|{"execution_authorized":True})
        with self.assertRaises(ValueError):custody.validate_intent(bad,expected_intent_sha=launcher.digest(bad),expected_recipe_sha=recipe,now=now)
    def test_actual_local_readonly_distinct_intent_fds_and_exact_cleanup(self):
        # Local synthetic public JSON only. No actual launcher/issuer/role.
        with patch.object(launcher,"preliminary_gate",return_value=None),patch.object(launcher,"REVIEWED_PRELIMINARY_RECIPE_SHA","1"*64):
            pair=launcher._prepare_identity_intent_pair()
        try:
            self.assertNotEqual(pair.intent_fd,pair.pin_fd)
            self.assertEqual(os.pread(pair.pin_fd,65,0),(launcher.digest(os.pread(pair.intent_fd,8192,0))+"\n").encode("ascii"))
            self.assertEqual(entry.exact_fd_args(["entry","--intent-fd",str(pair.intent_fd),"--intent-pin-fd",str(pair.pin_fd)]),(pair.intent_fd,pair.pin_fd))
            with self.assertRaises(OSError):os.write(pair.intent_fd,b"bad")
            class Alive:
                def poll(self):return None
            with self.assertRaises(ValueError):launcher._retire_identity_intent_pair(pair,Alive())
            self.assertTrue(pair.directory.exists())
        finally:launcher._retire_identity_intent_pair(pair,None)
        self.assertFalse(pair.directory.exists())
        for args in (["entry","--intent-fd","3","--intent-pin-fd","3"],["entry","--intent-fd","2","--intent-pin-fd","4"],["entry","--intent-fd","abc","--intent-pin-fd","4"],["entry","--intent-sha","3","--intent-pin-fd","4"]):
            with self.assertRaises(ValueError):entry.exact_fd_args(args)
    def test_partial_created_inode_and_unknown_name_refusal(self):
        original=launcher._intent_file;seen=[]
        def fail_after_first(directory,dirfd,inode,name,raw,created):
            seen.append(directory)
            if name=="identity-intent.pin":raise OSError("synthetic failure before create")
            return original(directory,dirfd,inode,name,raw,created)
        with patch.object(launcher,"preliminary_gate",return_value=None),patch.object(launcher,"REVIEWED_PRELIMINARY_RECIPE_SHA","1"*64),patch.object(launcher,"_intent_file",side_effect=fail_after_first):
            with self.assertRaises(OSError):launcher._prepare_identity_intent_pair()
        self.assertTrue(seen);self.assertFalse(seen[0].exists())
        seen=[]
        def unobserved_create(directory,dirfd,inode,name,raw,created):
            seen.append(directory)
            if name=="identity-intent.pin":
                fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400,dir_fd=dirfd);os.close(fd)
                raise OSError("synthetic failure before inode observation")
            return original(directory,dirfd,inode,name,raw,created)
        try:
            with patch.object(launcher,"preliminary_gate",return_value=None),patch.object(launcher,"REVIEWED_PRELIMINARY_RECIPE_SHA","1"*64),patch.object(launcher,"_intent_file",side_effect=unobserved_create):
                with self.assertRaises(ValueError):launcher._prepare_identity_intent_pair()
            self.assertTrue((seen[0]/"identity-intent.json").exists())
            self.assertTrue((seen[0]/"identity-intent.pin").exists())
        finally:
            if seen and seen[0].exists():shutil.rmtree(seen[0])
    def test_inode_swap_refused_without_unlinking_foreign_file(self):
        with patch.object(launcher,"preliminary_gate",return_value=None),patch.object(launcher,"REVIEWED_PRELIMINARY_RECIPE_SHA","1"*64):
            pair=launcher._prepare_identity_intent_pair()
        try:
            # Replace name while the exact original fd still pins the inode.
            os.unlink("identity-intent.pin",dir_fd=pair.directory_fd)
            fd=os.open("identity-intent.pin",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400,dir_fd=pair.directory_fd);os.close(fd)
            with self.assertRaises(ValueError):launcher._retire_identity_intent_pair(pair,None)
            self.assertTrue((pair.directory/"identity-intent.pin").exists())
            self.assertTrue((pair.directory/"identity-intent.json").exists())
        finally:
            if pair.directory.exists():shutil.rmtree(pair.directory)
    def test_fixed_entry_and_old_route_deny_no_actual_invocation(self):
        src=inspect.getsource(launcher._launch_once)
        self.assertLess(src.index("require_preliminary_mode(False)"),src.index('"prepare"'))
        self.assertIn("pass_fds=(pair.intent_fd,pair.pin_fd)",src)
        self.assertLess(src.index("_wait_supervisor(process)"),src.index("_retire_identity_intent_pair(pair,process)"))
        self.assertIn("_retire_owned_custody(raw)",src)
        self.assertIn("read_reviewed_intent_fds(intent_fd,intent_pin_fd)",inspect.getsource(supervisor._main))
        self.assertIn("read_reviewed_intent_fds(intent_fd,intent_pin_fd)",inspect.getsource(handoff.run_preliminary_identity_only))
        self.assertTrue(inspect.getsource(handoff.run_preliminary_identity_only).rstrip().endswith("need(False)"))
