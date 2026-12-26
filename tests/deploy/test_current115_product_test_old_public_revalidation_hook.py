"""Source-only separate historical public-capture setup hook checks."""
import inspect,os,unittest
from dataclasses import replace
from hashlib import sha1
from types import SimpleNamespace
from unittest.mock import patch
from test_current115_product_test_canonical_customer_source import fixture
from tests.deploy import current115_product_test_continued_signer_setup as setup
from tests.deploy import current115_product_test_old_public_custody as m
from tests.deploy import current115_product_test_phase1_retired_revalidation as retired

def pin(root,path):
    raw=(root/path).read_bytes()
    return (path,sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())

class Cases(unittest.TestCase):
    def test_exact_setup_mode_default_and_pinned_new_path(self):
        with patch.dict(os.environ,{},clear=True):
            self.assertFalse(setup._require_old_public_mode(False))
            for bad in (True,0,1,None):
                with self.assertRaises(ValueError):setup._require_old_public_mode(bad)
        with patch.dict(os.environ,{setup.OLD_PUBLIC_REVALIDATION_ENV:"yes"},clear=True):
            with self.assertRaises(ValueError):setup._require_old_public_mode(False)
            with self.assertRaises(ValueError):setup._require_old_public_mode(True)
            exact=(pin(setup.ROOT,setup.OLD_PUBLIC_SOURCE),)
            with patch.object(setup,"REVIEWED_OLD_PUBLIC_SETUP_PINS",exact),patch.object(m,"revalidation_gate") as gate:
                self.assertTrue(setup._require_old_public_mode(True));gate.assert_called_once()
                with self.assertRaises(ValueError):setup._require_old_public_mode(False)
            with patch.object(setup,"REVIEWED_OLD_PUBLIC_SETUP_PINS",((setup.OLD_PUBLIC_SOURCE,"0"*40),)),patch.object(m,"revalidation_gate") as gate:
                with self.assertRaises(ValueError):setup._require_old_public_mode(True)
                gate.assert_not_called()
        with patch.dict(os.environ,{},clear=True),patch.object(setup,"REVIEWED_OLD_PUBLIC_SETUP_PINS",((setup.OLD_PUBLIC_SOURCE,"0"*40),)):
            with self.assertRaises(ValueError):setup._require_old_public_mode(False)

    def test_exact_revalidation_gate_pins_and_no_general_activation(self):
        env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":"kosker-07/Smarton",
             "SMARTON_PRODUCT_TEST_OWNER_CURRENT_DISPOSABLE_ONLY":"yes",
             "SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_ONLY":"yes",
             "SMARTON_PRODUCT_TEST_PHASE1_ONLY_DISPOSABLE_ONLY":"yes",m.REVALIDATION_ENV:"yes"}
        exact=tuple(pin(m.ROOT,p) for p in sorted(m._REQUIRED_REVALIDATION_SOURCES))
        with patch.dict(os.environ,env,clear=True),patch.object(m.os,"geteuid",return_value=0),patch.object(retired,"gate") as rg:
            with self.assertRaises(ValueError):m.revalidation_gate()
            rg.assert_not_called()
            with patch.object(m,"REVIEWED_OLD_PUBLIC_REVALIDATION_PINS",exact):
                m.revalidation_gate();rg.assert_called_once()
                with self.assertRaises(ValueError):m.operational_gate()
            with patch.object(m,"REVIEWED_OLD_PUBLIC_REVALIDATION_PINS",exact[:-1]):
                with self.assertRaises(ValueError):m.revalidation_gate()
            with patch.object(m,"REVIEWED_OLD_PUBLIC_REVALIDATION_PINS",exact[:-1]+((exact[-1][0],"0"*40),)):
                with self.assertRaises(ValueError):m.revalidation_gate()
            rg.assert_called_once()
        with patch.dict(os.environ,{},clear=True),patch.object(m,"_scope_work",side_effect=AssertionError("actual capture")),patch.object(m,"_revalidate",side_effect=AssertionError("actual revalidation")):
            for entry in (m.capture_before_retirement,m.capture_old_public_revalidation):
                with self.assertRaises(ValueError):entry(None)
            for entry in (m.confirm_retired_current,m.confirm_old_public_retired_revalidation):
                with self.assertRaises(ValueError):entry(s=None,binding=None,scratch=None,runtime=None,old=None,facts=None)

    def test_strict29_return_unchanged_new_return_typed_and_scope_checked(self):
        _,_,binding,_,_=fixture()
        live=object.__new__(setup.LiveContext)
        object.__setattr__(live,"binding",binding)
        object.__setattr__(live,"owner",SimpleNamespace(approval_sha="4"*64))
        object.__setattr__(live,"host",SimpleNamespace(approval_sha="5"*64))
        old=m.OldPublicCustodyObservation(binding.digest,binding.record()["scratch_identity_commitment_sha"],"1"*64,"2"*64,"3"*64,"4"*64,"5"*64,())
        with patch.object(m,"capture_old_public_revalidation",return_value=old) as capture:
            self.assertIs(setup._finish_setup_result(live,False),live);capture.assert_not_called()
            answer=setup._finish_setup_result(live,True)
            self.assertIs(type(answer),m.OldPublicSetupResult);self.assertIs(answer.live,live);self.assertIs(answer.old_public,old)
            capture.assert_called_once_with(live)
        for bad in (None,replace(old,binding_sha="0"*64),replace(old,owner_permission_sha="0"*64),
                    replace(old,host_approval_sha="0"*64),replace(old,execution_authorized=True)):
            with patch.object(m,"capture_old_public_revalidation",return_value=bad):
                with self.assertRaises(ValueError):setup._finish_setup_result(live,True)

    def test_exact_hook_before_finally_and_separate_wrappers(self):
        api=inspect.signature(setup.independently_authorize_fresh_continuation)
        self.assertIs(api.parameters["capture_old_public"].default,False)
        self.assertIs(api.parameters["capture_old_public"].kind,inspect.Parameter.KEYWORD_ONLY)
        source=inspect.getsource(setup.independently_authorize_fresh_continuation)
        self.assertLess(source.index("_require_old_public_mode(capture_old_public)"),source.index("custody=_custody()"))
        self.assertLess(source.index("need(verify_live_host("),source.index("_finish_setup_result(live,capture_old_public)"))
        self.assertLess(source.index("_finish_setup_result(live,capture_old_public)"),source.index("complete=True;return result"))
        self.assertLess(source.index("complete=True;return result"),source.index('for name in ("policy-private.key","authorizer-private.key","signer-private.key")'))
        self.assertIn("revalidation_only=False",inspect.getsource(m.capture_before_retirement))
        self.assertIn("revalidation_only=True",inspect.getsource(m.capture_old_public_revalidation))
        self.assertIn("revalidation_only=False",inspect.getsource(m.confirm_retired_current))
        self.assertIn("revalidation_only=True",inspect.getsource(m.confirm_old_public_retired_revalidation))
if __name__=="__main__":unittest.main(verbosity=2)
