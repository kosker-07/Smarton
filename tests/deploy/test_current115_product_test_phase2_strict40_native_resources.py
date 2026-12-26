"""Pure source/mock strict40 native preparation and cleanup tests."""
import inspect,unittest
from unittest.mock import patch,Mock
from types import SimpleNamespace as NS
from tests.deploy import current115_product_test_phase2_strict40_native_resources as resources

class Cases(unittest.TestCase):
    def test_closed_profile_and_scope_before_actual_removal(self):
        for fn,args in ((resources.gate,()),(resources.prepare_images_before_clock,(None,))):
            with self.assertRaises(Exception):fn(*args)
        s=inspect.getsource(resources.prepare_images_before_clock)
        self.assertLess(s.index("_preclock(work)"),s.index("n.build("))
        self.assertLess(s.index("_resource_scope(n,native_inode)"),s.index("_OWNED_PREPARATIONS[id(prepared)]"))
        self.assertNotIn("network_pairs(",s);self.assertNotIn("cert_pair(",s);self.assertNotIn("native_host.prepare_images(",s)
        clean=inspect.getsource(resources._retire_exact)
        self.assertLess(clean.index("verify_preliminary_child_absent(work)"),clean.index("_remove_exact_tree("))
        self.assertLess(clean.index("verify_preliminary_child_absent(work)"),clean.index("cleanup_reserved(order,n.token)"))
        self.assertIn("inspect_resource(k,p) is None",clean)
        self.assertNotIn("expires_at",clean)
    def test_unknown_or_live_child_prevents_even_resource_read_or_delete(self):
        from tests.deploy import current115_product_test_phase2_preliminary_observer as controller
        for failure in (False,ValueError("registry HOLD")):
            with self.subTest(failure=type(failure).__name__):
                with patch.object(resources,"gate"),patch.object(controller,"verify_preliminary_child_absent",
                    side_effect=failure if isinstance(failure,Exception) else None,return_value=False) as barrier,\
                    patch.object(resources,"_resource_scope") as scope,patch.object(resources,"cleanup_reserved") as remove,\
                    patch.object(resources,"_remove_exact_tree") as files:
                    with self.assertRaises(Exception):resources._retire_exact(None,"fixed-work",None,None)
                    barrier.assert_called_once_with("fixed-work");scope.assert_not_called();remove.assert_not_called();files.assert_not_called()
    def test_replaced_native_or_browser_inode_prevents_removal(self):
        from tests.deploy import current115_product_test_phase2_preliminary_observer as controller
        n=NS(token="fixed",reserved=[],work_created=True,work="fixed-native",browser=None,browser_created=False,browser_dir="fixed-browser")
        with patch.object(resources,"gate"),patch.object(resources,"_expected",return_value=frozenset()),patch.object(resources,"_label_inventory",return_value=frozenset()),\
            patch.object(resources,"_directory_inode",return_value=(9,9)),patch.object(controller,"verify_preliminary_child_absent",return_value=True),\
            patch.object(resources,"cleanup_reserved") as remove,patch.object(resources,"_remove_exact_tree") as files:
            with self.assertRaises(Exception):resources._retire_exact(n,"fixed-work",(1,2),None)
            files.assert_not_called();remove.assert_not_called()
        b=resources._BrowserReservation((3,4),1000)
        with patch.object(resources,"gate"),patch.object(resources,"_resource_scope",return_value=frozenset()),\
            patch.object(resources,"_directory_inode",return_value=(9,9)),patch.object(controller,"verify_preliminary_child_absent",return_value=True),\
            patch.object(resources,"cleanup_reserved") as remove,patch.object(resources,"_remove_exact_tree") as files:
            with self.assertRaises(Exception):resources._retire_exact(n,"fixed-work",(1,2),b)
            files.assert_not_called();remove.assert_not_called()
            b.state="ATTEMPTED"
            with self.assertRaises(Exception):resources._retire_exact(n,"fixed-work",(1,2),b)
            files.assert_not_called();remove.assert_not_called()
        fd=inspect.getsource(resources._remove_exact_tree)
        self.assertIn("os.listdir(fd)",fd);self.assertIn("shutil.rmtree(name,dir_fd=fd)",fd)
        self.assertIn("os.rmdir(path.name,dir_fd=parent)",fd)
    def test_exact_separate_package_sources_and_prep_selection(self):
        pins=resources.REVIEWED_STRICT40_PACKAGE_SOURCE_PINS
        self.assertEqual(resources.validate_package_source_pins(pins),pins)
        docker=resources.ROOT/resources.STRICT40_DOCKERFILE
        sources={p for line in docker.read_text().splitlines() if line.startswith("COPY ") for p in line.split()[1:-1]}|{resources.STRICT40_DOCKERFILE}
        self.assertEqual(sources,resources.REQUIRED_STRICT40_PACKAGE_SOURCE_PATHS)
        profile="tests/deploy/current115_product_test_phase2_strict40_container_profile.py"
        self.assertIn(profile,dict(pins))
        self.assertNotIn("deploy/smarton/customer-current115-product-test-phase2-reviewer-native/Dockerfile",dict(pins))
        for bad in (pins[:-1],tuple(reversed(pins)),pins+(("internal/auth/session.py","a"*40),)):
            with self.assertRaises(Exception):resources.validate_package_source_pins(bad)
        with patch.object(resources,"gate"):
            self.assertEqual(resources._verify_package_sources(),pins)
            changed=tuple((p,"0"*40 if p==profile else sha) for p,sha in pins)
            with patch.object(resources,"REVIEWED_STRICT40_PACKAGE_SOURCE_PINS",changed):
                with self.assertRaises(Exception):resources._verify_package_sources()
        code=inspect.getsource(resources.prepare_images_before_clock)
        self.assertLess(code.index("package=_verify_package_sources()"),code.index("n.build("))
        self.assertIn("n.build(reviewer,STRICT40_DOCKERFILE,ROOT)",code)
        self.assertLess(code.index("n.build(reviewer,STRICT40_DOCKERFILE,ROOT)"),code.index("_verify_package_sources()==package"))
    def test_preparation_identity_and_registry_contract(self):
        s=inspect.getsource(resources.retire_prepared_images)
        held=inspect.getsource(resources._held)
        self.assertIn("held.prepared is prepared",held);self.assertIn("held.work==work",held);self.assertIn("held.work_inode==_entry(work).inode",held)
        self.assertLess(s.index("verify_preliminary_child_absent(work)"),s.index("_retire_exact(n,work,held.native_inode,held.browser)"))
        self.assertIn('entry.state=="NOT_ATTEMPTED"',inspect.getsource(resources._preclock))
        self.assertFalse(resources.REVIEWED_STRICT40_NATIVE_RESOURCE_PINS)
if __name__=="__main__":unittest.main(verbosity=2)
