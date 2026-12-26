"""Root-owned synthetic FD comparison tests. No SQL, actual role or provider."""
from dataclasses import replace
import os,tempfile,unittest
from hashlib import sha256
from tests.deploy import current115_product_test_post_presend_protected_intake as intake
from tests.deploy import current115_product_test_post_presend_broker_enrollment as meta
from tests.deploy.test_current115_product_test_post_presend_broker_enrollment import Tests as MetadataFixture

class Tests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0)
        self.fixture=MetadataFixture()
        self.fixture.setUp()
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.fds=[]
        self.addCleanup(lambda:[os.close(fd) for fd in self.fds])
        self.ob=self.fixture.ob
        self.history=meta.HistoricalActorObservation("owner","operator","worker","launch")
        self.decision=meta.canonical(self.fixture.v)
        self.signature=self.fixture.key.sign(meta.DOMAIN+self.decision)
        self.pin={k:getattr(self.ob,k) for k in ("binding_sha","scratch_sha","phase1_sha","final_decision_sha","presend_sha")}
        self.pin.update(purpose=intake.PURPOSE,decision_sha=sha256(self.decision).hexdigest(),
                        public_sha=sha256(self.fixture.public).hexdigest(),retired_public_shas=["a"*64,"b"*64],
                        authorizer="authorizer",broker_actor="broker",expires_at=160)
    def fd(self,raw,mode=0o400):
        p=os.path.join(self.tmp.name,str(len(self.fds)))
        with open(p,"xb") as f:f.write(raw)
        os.chmod(p,mode)
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW);self.fds.append(fd);return fd
    def call(self,*,pin=None,signature=None,public=None,current=None,expected=None,**kw):
        raw=meta.canonical(self.pin if pin is None else pin)
        args=dict(pin_fd=self.fd(raw),decision_fd=self.fd(self.decision),signature_fd=self.fd(self.signature if signature is None else signature),
                  public_fd=self.fd(self.fixture.public if public is None else public),expected_pin_sha=sha256(raw).hexdigest() if expected is None else expected,
                  current=self.ob if current is None else current,expected_history=self.history,now=100)
        args.update(kw);return intake.compare_protected_intake(**args)
    def test_root_fd_exact_signed_comparison_only(self):
        self.assertFalse(self.call().execution_authorized)
        with self.assertRaises(Exception):intake.accept_current_enrollment(work_fd=None,intent_fd=None,intent_pin_fd=None)
    def test_independent_pin_and_signature_mismatch(self):
        with self.assertRaises(Exception):self.call(expected="f"*64)
        with self.assertRaises(Exception):self.call(signature=b"0"*64)
        with self.assertRaises(Exception):self.call(pin=dict(self.pin,public_sha="f"*64))
    def test_wrong_current_or_preflight_replay(self):
        with self.assertRaises(Exception):self.call(current=replace(self.ob,scratch_sha="f"*64))
        with self.assertRaises(Exception):self.call(current=replace(self.ob,prior_send_rows=1))
        with self.assertRaises(Exception):self.call(pin=dict(self.pin,expires_at=150))
    def test_pin_expiry_caps_all_current_authority(self):
        with self.assertRaises(Exception):self.call(pin=dict(self.pin,expires_at=166))
        with self.assertRaises(Exception):self.call(pin=dict(self.pin,expires_at=162),current=replace(self.ob,budget_until=161))
        current=replace(self.ob,original_deadline_us=161000000)
        self.fixture.v["original_deadline_us"]=current.original_deadline_us
        self.decision=meta.canonical(self.fixture.v)
        self.signature=self.fixture.key.sign(meta.DOMAIN+self.decision)
        self.pin["decision_sha"]=sha256(self.decision).hexdigest()
        self.assertFalse(self.call(current=current).execution_authorized)
        with self.assertRaises(Exception):self.call(pin=dict(self.pin,expires_at=162),current=current)
    def test_descriptor_alias_and_permissions(self):
        fd=self.fd(self.decision)
        dup=os.dup(fd);self.fds.append(dup)
        with self.assertRaises(Exception):self.call(decision_fd=fd,signature_fd=dup)
        with self.assertRaises(Exception):self.call(signature_fd=self.fd(self.signature,mode=0o600))
    def test_retired_key_and_actor_preflight(self):
        with self.assertRaises(Exception):self.call(pin=dict(self.pin,retired_public_shas=["a"*64,"a"*64]))
        with self.assertRaises(Exception):self.call(pin=dict(self.pin,authorizer="owner"))

if __name__=="__main__":unittest.main()
