"""Pure explicit fixture instruction/closed launcher, no actual preparation."""
import json,os,signal,subprocess,sys,tempfile,threading,time,unittest
from pathlib import Path
from tests.deploy import current115_product_test_continued_fixture_launcher as q
from tests.deploy.current115_product_test_continued_permit_issuer import INSTRUCTION_FIELDS,INSTRUCTION_PURPOSE,ACTION,validate_instruction
class Cases(unittest.TestCase):
    def test_exact_root_reviewed_synthetic_instruction_and_bounds(self):
        now=int(time.time());sha="a"*64;raw=q.instruction(sha,now);v=validate_instruction(raw,q.digest(raw),sha,now)
        self.assertEqual(set(v),INSTRUCTION_FIELDS);self.assertEqual(v["purpose"],INSTRUCTION_PURPOSE);self.assertEqual(v["action"],ACTION)
        self.assertEqual(v["operator_actor"],q.FIXTURE_OPERATOR);self.assertEqual(v["expires_at"],now+900);self.assertEqual(v["owner_cap_micro"],50000)
        for k,x in (("action","DENY"),("provider_authorized",True),("expires_at",now+1801),("reviewed_recipe_manifest_sha","b"*64)):
            b=q.canonical(v|{k:x})
            with self.assertRaises(Exception):validate_instruction(b,q.digest(b),sha,now)
    def test_actual_graceful_child_interrupt_waits_for_its_finally(self):
        # Real isolated local process only, no business or Docker ownership.
        # Launcher sends one SIGINT to exact child and waits for its finally;
        # this is not evidence of actual business scratch retirement.
        with tempfile.TemporaryDirectory() as td:
            ready=Path(td)/"ready";cleanup=Path(td)/"cleanup"
            code="from pathlib import Path\nimport sys,time\ntry:\n Path(sys.argv[1]).write_text('ready')\n while True:time.sleep(.1)\nfinally:Path(sys.argv[2]).write_text('child-finally')\n"
            child=subprocess.Popen([sys.executable,"-c",code,str(ready),str(cleanup)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            timer=None
            try:
                end=time.monotonic()+3
                while not ready.exists() and time.monotonic()<end:time.sleep(.01)
                self.assertTrue(ready.exists())
                timer=threading.Timer(.1,lambda:os.kill(os.getpid(),signal.SIGINT));timer.start()
                with self.assertRaises(KeyboardInterrupt):q._wait_supervisor(child)
                self.assertIsNotNone(child.poll());self.assertEqual(cleanup.read_text(),"child-finally")
            finally:
                if timer is not None:timer.cancel();timer.join()
                if child.poll() is None:child.terminate();child.wait(timeout=3)
    def test_default_closed_and_only_separate_issuer_process(self):
        self.assertEqual(q.REVIEWED_FIXTURE_LAUNCHER_PINS,());self.assertIsNone(q.REVIEWED_FIXTURE_RECIPE_SHA)
        with self.assertRaises(Exception):q.gate()
        code=Path(q.__file__).read_text()
        for x in ('"--operation","prepare"','"--operation","retire"','pass_fds=(fd,)'):
            self.assertIn(x,code)
        self.assertNotIn("SIGKILL",code);self.assertNotIn("killpg",code);self.assertNotIn("wait(timeout=1200)",code)
        self.assertNotIn("Ed25519PrivateKey",code);self.assertNotIn(".sign(",code);self.assertNotIn("prepare_explicit_root_instruction(",code)
if __name__=="__main__":unittest.main(verbosity=2)
