"""Pure precleanup finite observation tests; no relay or host activation."""
import json,os,unittest
from types import SimpleNamespace
from unittest.mock import patch
from tests.deploy import current115_product_test_continued_live_setup_diagnostic as d
from tests.deploy import current115_product_test_continued_phase_host as phase
from tests.deploy import current115_product_test_private_phase_relay as relay
from tests.deploy import current115_product_test_continued_signer_setup as setup
class Cases(unittest.TestCase):
    def test_exact_deadline_classes_and_redaction(self):
        for end,expected in ((100,"expired"),(104.9,"under5"),(105,"5to15"),(115,"5to15"),(116,"over15"),(None,"unknown")):
            self.assertEqual(d.expiry_class(end,100),expected)
        q=dict(expiry_class="under5",host=None,peers={k:dict(state="running",exit=0,oom=False,relay=None) for k in ("start","a01")})
        self.assertTrue(d.validate_setup_live_host_observation(q))
        for v in (q|{"raw":"secret"},q|{"expiry_class":"raw-secret"},q|{"peers":{"start":q["peers"]["start"]}},q|{"peers":q["peers"]|{"start":q["peers"]["start"]|{"state":"raw-secret"}}}):
            self.assertFalse(d.validate_setup_live_host_observation(v))
    def test_exact_owned_relay_only_categorical_one_shot(self):
        token="synthetic";prefix="smarton-product-business-"+token
        def source(k):
            return {"name":prefix+"-"+k+"-client","container_id":("a" if k=="start" else "b")*64,"image_id":"sha256:"+"c"*64}
        signed={k:source(k) for k in ("start","a01")};seen=[]
        def owned(kind,name):
            seen.append((kind,name));k="start" if name.endswith("-start-client") else "a01";p=signed[k]
            return {"Id":p["container_id"],"Image":p["image_id"],"State":{"Status":"running" if k=="start" else "exited","ExitCode":0 if k=="start" else 78,"OOMKilled":False},"private_extra":"must-not-output"}
        s=SimpleNamespace(prefix=prefix,owned=owned)
        host_diag={"stage":"host_ipam","category":"value_error","peer":None}
        relay_diag={"stage":"gate","category":"value_error"}
        marker=b"PRODUCT_TEST_PRIVATE_RELAY_HOLD gate value_error\n"
        parser=lambda raw:relay_diag if raw==marker or raw==marker+b"\nprivate raw log\n" else None
        with patch.object(phase,"consume_live_host_diagnostic",return_value=host_diag,create=True),patch.object(phase,"validate_live_host_diagnostic",side_effect=lambda v:v==host_diag,create=True),patch.object(relay,"parse_relay_hold",side_effect=parser,create=True),patch.object(d.subprocess,"run",return_value=SimpleNamespace(returncode=0,stdout=marker,stderr=b"private raw log\n")) as call:
            d.reset_setup_live_host_observation();d.capture_setup_live_host_observation(s,signed,10**12);v=d.consume_setup_live_host_observation()
            self.assertEqual(v["host"],host_diag);self.assertEqual(v["peers"]["start"]["state"],"running");self.assertEqual(v["peers"]["a01"]["exit"],78)
            self.assertEqual(v["peers"]["start"]["relay"],relay_diag);self.assertTrue(d.validate_setup_live_host_observation(v));self.assertIsNone(d.consume_setup_live_host_observation())
            self.assertNotIn("private",json.dumps(v));self.assertEqual(seen,[("container",signed["start"]["name"]),("container",signed["a01"]["name"])])
            self.assertEqual([x.args[0] for x in call.call_args_list],[["docker","logs","--tail","20",signed[k]["container_id"]] for k in ("start","a01")])
            bad=signed|{"start":signed["start"]|{"container_id":"d"*64}}
            d.capture_setup_live_host_observation(s,bad,10**12);v=d.consume_setup_live_host_observation()
            self.assertEqual(v["peers"]["start"]["state"],"unknown")
    def test_default_closed_setup_no_precleanup_observation(self):
        class Trap:
            def __getattribute__(self,k):raise AssertionError("must not access actual scratch")
        args={k:None for k in ("binding","scratch","runtime","customer_app","customer_pins","session_digest","native","reviewer_app","reviewer_state","reviewer_inode","reviewer_policy","reviewer_session_sha","reviewer_browser_witness","phase_pki","socket_dir","existing_browser_password","customer_operator_public_sha","expires_at","relay_image","relay_image_id")}
        with patch.dict(os.environ,{"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton","SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes"}):
            with self.assertRaises(ValueError):setup.independently_authorize_fresh_continuation(s=Trap(),**args)
        self.assertIsNone(setup.consume_setup_live_host_observation())
if __name__=="__main__":unittest.main(verbosity=2)
