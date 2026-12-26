"""Focused mocked label inventory/closed source contracts; no Docker/DB."""
import inspect,unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_phase2_dual_topology_observer as m
class Cases(unittest.TestCase):
    def test_exact_stage_resource_sets_and_readonly_inventory(self):
        token="1"*12;prefix="smarton-product-native-"+token
        base=m._expected_resources(token,m.ISSUER_ONLY)
        self.assertEqual(len(base),7)
        self.assertEqual(m._expected_resources(token,m.STOPPED),base|{("container",prefix+"-reviewer")})
        self.assertEqual(m._expected_resources(token,m.LIVE),m._expected_resources(token,m.STOPPED))
        with self.assertRaises(ValueError):m._expected_resources(token,"arbitrary")
        with self.assertRaises(ValueError):m._expected_resources("foreign",m.LIVE)
        calls=[]
        def fake(*args):
            calls.append(args);kind=args[1]
            return ("\n".join(sorted(p for k,p in base if k==kind))+"\n").encode("ascii")
        with patch.object(m,"cmd",side_effect=fake):
            self.assertEqual(m._label_inventory(token),base)
        self.assertEqual(len(calls),4)
        self.assertTrue(all(x[0]=="docker" and x[2]=="ls" and ("label="+m.LABEL+"="+token) in x for x in calls))
        def duplicate(*args):return b"same\nsame\n"
        with patch.object(m,"cmd",side_effect=duplicate):
            with self.assertRaises(ValueError):m._label_inventory(token)
        def extra(*args):
            kind=args[1];values=sorted(p for k,p in base if k==kind)
            if kind=="container":values.append(prefix+"-extra")
            return ("\n".join(values)+"\n").encode("ascii")
        with patch.object(m,"cmd",side_effect=extra):
            self.assertNotEqual(m._label_inventory(token),base)
    def test_fixed_stage_current_before_after_and_cleanup_hold(self):
        self.assertEqual(m.REVIEWED_DUAL_TOPOLOGY_OBSERVER_PINS,())
        with self.assertRaises(Exception):m.gate()
        for fn,actual in ((m.observe_dual_issuer_only,"observe_preliminary_issuer(native)"),(m.observe_dual_stopped_reviewer,"observe_stopped_reviewer(native,dir,state"),(m.observe_dual_live_transport,"observe_live_reviewer_transport(native,dir,state")):
            src=inspect.getsource(fn)
            self.assertLess(src.index("verify_retired_identity_only_current("),src.index(actual))
            self.assertLess(src.index(actual),src.index("return _finish("))
        finish=inspect.getsource(m._finish)
        self.assertLess(finish.index("_exact_native_topology("),finish.index("verify_retired_identity_only_current("))
        self.assertIn("after==first",finish)
        native=inspect.getsource(m._exact_native_topology)
        for text in ("db_network_id","identity_volume","not business.overlaps(dnet)","not business.overlaps(unet)","issuer.reviewer_ip","expected_ui","EndpointID","not nets[uinet]"):
            self.assertIn(text,native)
        clean=inspect.getsource(m.observe_after_identity_cleanup)
        self.assertLess(clean.index("not os.path.lexists(CUSTODY)"),clean.index("verify_retired_identity_only_current("))
        self.assertTrue(clean.rstrip().endswith("need(False)"))
