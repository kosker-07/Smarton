"""Actual disposable stopped Docker identity and archive file regression.
No PG process starts, no canonical database, role, customer or provider.
"""
import json,os,secrets,subprocess,tempfile,unittest
from pathlib import Path
from hashlib import sha256
from tests.deploy.current115_product_test_original_source import verify_original_source_by_id,ORIGINAL_PG
from tests.deploy.current115_product_test_native_scratch import inspect_resource
from tests.deploy.current115_product_test_business_scratch import SCRATCH_FIELDS
from tests.deploy.current115_product_test_continued_phase_host import _hash_file
LABEL="smarton.scratch.original-source-exact-id"
def cmd(*args):
    p=subprocess.run(args,capture_output=True,timeout=20)
    if p.returncode!=0:raise AssertionError("isolated stopped source command refused")
    return p.stdout
class Cases(unittest.TestCase):
    def test_actual_stopped_source_name_inventory_mismatch_and_exact_id(self):
        token=secrets.token_hex(6);prefix="smarton-original-id-review-"+token
        volume=prefix+"-source";other=prefix+"-target";good=prefix+"-original";bad=prefix+"-wrong-provenance"
        made=[];containers=[]
        try:
            for name in (volume,other):
                self.assertIsNone(inspect_resource("volume",name))
                cmd("docker","volume","create","--label",LABEL+"="+token,name);made.append(name)
            for name,service in ((good,"prospective-business-db"),(bad,"not-prospective")):
                self.assertIsNone(inspect_resource("container",name))
                cid=cmd("docker","create","--pull=never","--name",name,"--network","none","--label",LABEL+"="+token,
                    "--label","com.docker.compose.service="+service,"--label","com.docker.compose.project=smarton-prospective115-"+token,
                    "--mount","type=volume,source="+volume+",target=/var/lib/postgresql/data",ORIGINAL_PG).decode("ascii").strip()
                containers.append((name,cid))
            row=inspect_resource("container",good)
            self.assertEqual(row["Id"],containers[0][1]);self.assertFalse(row["State"]["Running"]);self.assertEqual(row["State"]["Status"],"created")
            # This is the deterministic real call mismatch, not a mock.
            self.assertIsNone(inspect_resource("container",row["Id"]))
            scratch={k:"synthetic-only" for k in SCRATCH_FIELDS};scratch.update(source_container_id=row["Id"],source_image_id=row["Image"],source_volume=volume,target_volume=other)
            self.assertTrue(verify_original_source_by_id(scratch))
            badrow=inspect_resource("container",bad);self.assertFalse(badrow["State"]["Running"])
            for v in (scratch|{"source_container_id":good},scratch|{"source_container_id":row["Id"][:12]},scratch|{"source_image_id":"sha256:"+"0"*64},scratch|{"source_volume":other,"target_volume":volume},scratch|{"target_volume":volume},scratch|{"source_container_id":badrow["Id"]}):
                with self.assertRaises(ValueError):verify_original_source_by_id(v)
            self.assertEqual(inspect_resource("container",good)["State"]["Status"],"created")
            self.assertEqual(inspect_resource("container",bad)["State"]["Status"],"created")
            print("ACTUAL_STOPPED_DOCKER_NAME_ID_CAUSE_EXACT_PROVENANCE_NEGATIVES_NO_DB_START",flush=True)
        finally:
            for name,cid in reversed(containers):
                item=inspect_resource("container",name)
                if item is not None:
                    self.assertEqual(item["Id"],cid);self.assertEqual(item["Config"]["Labels"][LABEL],token);self.assertFalse(item["State"]["Running"])
                    cmd("docker","rm","-v",cid);self.assertIsNone(inspect_resource("container",name))
            for name in reversed(made):
                item=inspect_resource("volume",name)
                if item is not None:
                    self.assertEqual(item["Labels"][LABEL],token);cmd("docker","volume","rm",name);self.assertIsNone(inspect_resource("volume",name))
            print("ACTUAL_STOPPED_SOURCE_OWNED_CLEANUP",flush=True)
    def test_actual_root0400_archive_digest_mode_and_symlink(self):
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"source.tar";raw=b"synthetic-archive-only";p.write_bytes(raw);p.chmod(0o400)
            expected=sha256(raw).hexdigest();self.assertEqual(_hash_file(p),expected)
            p.chmod(0o600)
            with self.assertRaises(ValueError):_hash_file(p)
            p.write_bytes(raw+b"x");p.chmod(0o400);self.assertNotEqual(_hash_file(p),expected)
            link=Path(td)/"link.tar";link.symlink_to(p)
            with self.assertRaises(ValueError):_hash_file(link)
            self.assertEqual(p.stat().st_mode&0o777,0o400)
            print("ACTUAL_ROOT0400_ARCHIVE_DIGEST_MODE_SYMLINK_UNCHANGED_GUARD",flush=True)
if __name__=="__main__":unittest.main(verbosity=2)
