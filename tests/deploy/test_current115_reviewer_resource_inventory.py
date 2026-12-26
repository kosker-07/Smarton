"""Actual local Docker-only fixture resource inventory/ownership regression.
No customer stack, identity, authority, provider, production, or enrollment.
"""
import json,os,secrets,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import current115_native_reviewer_e2e_host as host

def call(*args):
    return subprocess.run(args,check=True,capture_output=True,timeout=60).stdout
def result(rc=0,out=b"",err=b""):
    return subprocess.CompletedProcess([],rc,out,err)
def row(**kw):
    return (json.dumps(kw)+"\n").encode()

class Inventory(unittest.TestCase):
    def test_diagnostic_no_such_is_not_absence(self):
        for rc,err in [(1,b"No such network"),(1,b"permission denied"),(125,b"daemon unavailable"),(0,b"warning")]:
            with self.subTest(rc=rc,err=err),patch.object(host.subprocess,"run",return_value=result(rc,err=err)):
                with self.assertRaises(host.Hold):host.inspect_resource("network","fixture")
    def test_malformed_or_ambiguous_inventory_is_not_absence(self):
        for bad in [b"not json",row(Other="fixture"),row(Name="fixture")+row(Name="fixture")]:
            with self.subTest(bad=bad),patch.object(host.subprocess,"run",return_value=result(out=bad)):
                with self.assertRaises((host.Hold,ValueError)):host.inspect_resource("network","fixture")
    def test_list_inspect_race_and_mismatch_refused(self):
        for second in [result(1,err=b"No such network"),result(out=b'[{"Name":"other"}]'),result(out=b'[]')]:
            with self.subTest(second=second),patch.object(host.subprocess,"run",side_effect=[result(out=row(Name="fixture")),second]):
                with self.assertRaises(host.Hold):host.inspect_resource("network","fixture")
    def test_exact_absence_does_not_inspect_prefix_match(self):
        with patch.object(host.subprocess,"run",return_value=result(out=row(Name="fixture-other"))) as cmd:
            self.assertIsNone(host.inspect_resource("network","fixture"))
            self.assertEqual(cmd.call_count,1)
    def test_actual_isolated_four_resource_types_and_retirement(self):
        self.assertEqual(os.environ.get("GITHUB_ACTIONS"),"true")
        self.assertEqual(os.environ.get("GITHUB_REPOSITORY"),"kosker-07/Smarton")
        self.assertEqual(os.environ.get("SMARTON_REVIEWER_INVENTORY_TEST_ONLY"),"yes")
        self.assertEqual(host.REVIEWED_E2E_PINS,())
        token=secrets.token_hex(10);base="smarton-reviewer-inventory-"+token
        names={"container":base+"-container","network":base+"-network","volume":base+"-volume","image":base+"-image:review"}
        key="smarton.scratch.inventory-owner"
        for kind,name in names.items():self.assertIsNone(host.inspect_resource(kind,name))
        reserved=[]
        try:
            with tempfile.TemporaryDirectory(prefix="smarton-inventory-") as work:
                Path(work,"Dockerfile").write_text('FROM scratch\nLABEL '+key+'="'+token+'"\nCMD ["/fixture-not-run"]\n')
                reserved.append("image")
                call("docker","build","--network","none","--pull=false","-q","-t",names["image"],work)
            reserved.append("volume");call("docker","volume","create","--label",key+"="+token,names["volume"])
            reserved.append("network");call("docker","network","create","--internal","--label",key+"="+token,names["network"])
            reserved.append("container");call("docker","create","--network","none","--label",key+"="+token,"--name",names["container"],names["image"])
            for kind,name in names.items():
                item=host.inspect_resource(kind,name);self.assertIsNotNone(item)
                labels=item["Config"]["Labels"] if kind in ("container","image") else item["Labels"]
                self.assertEqual(labels.get(key),token)
                self.assertIsNone(host.inspect_resource(kind,name+"-absent"))
                with self.assertRaises(host.Hold):
                    host.remove_labeled(call,kind,name,key,"wrong-"+token)
                self.assertIsNotNone(host.inspect_resource(kind,name))
            self.assertFalse(host.inspect_resource("container",names["container"])["State"]["Running"])
            self.assertTrue(host.inspect_resource("network",names["network"])["Internal"])
        finally:
            host.cleanup_steps([(k,lambda k=k:host.remove_labeled(call,k,names[k],key,token)) for k in reversed(reserved)])
        for kind,name in names.items():
            self.assertIsNone(host.inspect_resource(kind,name))
            host.remove_labeled(call,kind,name,key,token)
        print("ACTUAL_DOCKER_4_TYPES_MISSING_PRESENT_WRONG_OWNER_RETIRED_NO_AUTHORITY",flush=True)

if __name__=="__main__":unittest.main(verbosity=2)
