"""Bounded root read-only outer continuation failure observation only."""
import hashlib,os,sqlite3,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from tests.deploy import current115_product_test_continued_supervisor as s
class Cases(unittest.TestCase):
    def test_actual_local_marker_shapes_and_reviewer_counts_readonly(self):
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/"smarton-product-business-aabbccddeeff";root.mkdir(mode=0o700)
            valid=root/"independent-owner-current-candidate.json";valid.write_bytes(b"raw-secret-never-output");valid.chmod(0o400)
            wrong=root/"owner-current-approval.json";wrong.write_bytes(b"raw-secret");wrong.chmod(0o644)
            (root/"owner-current-approval.sig").symlink_to(valid)
            rd=root/"reviewer-state";rd.mkdir(mode=0o700);os.chown(rd,65534,65534);path=rd/"initial.sqlite"
            with sqlite3.connect(path) as db:db.execute("CREATE TABLE initial(phase TEXT)");db.execute("INSERT INTO initial VALUES ('VERIFIED')")
            os.chown(path,65534,65534);path.chmod(0o600);before=hashlib.sha256(path.read_bytes()).digest()
            obj=SimpleNamespace(work=root,prefix=root.name,token="aabbccddeeff")
            with patch.object(s,"inspect_resource",return_value=None):v=s.setup_failure_observation(obj)
            self.assertIs(v["work_markers"]["candidate"],True);self.assertIs(v["work_markers"]["actor_decision"],False)
            self.assertIsNone(v["work_markers"]["owner_approval"]);self.assertIsNone(v["work_markers"]["owner_signature"])
            self.assertEqual(v["reviewer_initial_rows"],{"OPEN":0,"CLAIMED":0,"VERIFYING":0,"VERIFIED":1})
            self.assertEqual(v["phase_peers"],{"start":"absent","a01":"absent"});self.assertEqual(before,hashlib.sha256(path.read_bytes()).digest());self.assertNotIn("raw-secret",str(v))
            path.chmod(0o644);self.assertIsNone(s._reviewer_phase_counts(path));path.unlink();self.assertIsNone(s._reviewer_phase_counts(path));self.assertFalse(path.exists())
    def test_no_shared_diagnostic_means_unavailable_not_success(self):
        with patch.dict("sys.modules",{"tests.deploy.current115_product_test_continued_diagnostic":None}):self.assertIsNone(s.consume_exact_setup_diagnostic())
if __name__=="__main__":unittest.main(verbosity=2)
