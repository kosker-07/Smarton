"""Dormant strict40 exact launcher pin closure, no actual launch or custody."""
import inspect,unittest
from tests.deploy import current115_product_test_continued_fixture_launcher as m
from tests.deploy import current115_product_test_post_start_a01_identity_provenance as p

class Strict40LauncherManifestTest(unittest.TestCase):
    def test_exact_outer_and_recipe_pin_agreement(self):
        paths=m.preliminary_launcher_pin_paths()
        pins=tuple((path,"a"*40) for path in sorted(paths))
        recipe=tuple((path,"a"*40) for path in sorted(p.RECIPE_SOURCES))
        self.assertEqual(m.validate_preliminary_launcher_pin_manifest(pins,recipe),p.recipe_pin_sha(recipe))
        self.assertIn("tests/deploy/current115_product_test_phase2_preliminary_observer.py",paths)
        self.assertIn("tests/deploy/current115_product_test_phase2_strict40_native_resources.py",paths)
        self.assertNotIn("tests/deploy/current115_product_test_continued_fixture_launcher.py",paths)
        for bad in (pins[:-1],pins[:-1]+(pins[0],),pins+(("unknown.py","a"*40),),((pins[0][0],"notsha"),)+pins[1:]):
            with self.assertRaises(ValueError):m.validate_preliminary_launcher_pin_manifest(bad,recipe)
        with self.assertRaises(ValueError):m.validate_preliminary_launcher_pin_manifest(pins,recipe[:-1])
        bad=((recipe[0][0],"b"*40),)+recipe[1:]
        with self.assertRaises(ValueError):m.validate_preliminary_launcher_pin_manifest(pins,bad)
    def test_dormant_empty_manifest_and_recipe(self):
        self.assertEqual(m.REVIEWED_PRELIMINARY_LAUNCHER_PINS,())
        self.assertIsNone(m.REVIEWED_PRELIMINARY_RECIPE_SHA)
        with self.assertRaises(ValueError):m.validate_preliminary_launcher_pin_manifest((),())
    def test_fixed_preliminary_cleanup_guard_source(self):
        source=inspect.getsource(m._launch_once)
        self.assertIn("need(_evidence_supervisor_cleanup_known(supervisor_attempted,process,result))",source)
        self.assertIn("need(not os.path.lexists(PRELIMINARY_IDENTITY_CUSTODY))",source)
        self.assertIn("_retire_identity_intent_pair(pair,process)",source)
        self.assertIn("str(ROOT/PRELIMINARY_ENTRY)",source)

    def test_container_package_external_profile_pin_without_self_cycle(self):
        package=frozenset((
            "deploy/smarton/customer-current115-product-test-phase2-reviewer-native/Strict40.Dockerfile",
            "tests/deploy/current115_product_test_phase2_strict40_container_profile.py",
            "tests/deploy/current115_product_test_phase2_strict40_reviewer_app_variant.py",
            "tests/deploy/current115_product_test_phase2_strict40_reviewer_native_variant.py"))
        self.assertEqual(p.STRICT40_CONTAINER_PACKAGE_SOURCES,package)
        self.assertTrue(package<=p.RECIPE_SOURCES and package<=m.preliminary_launcher_pin_paths())
        self.assertNotIn("tests/deploy/test_current115_product_test_phase2_strict40_container_profile.py",p.RECIPE_SOURCES)
        from tests.deploy import current115_product_test_phase2_strict40_container_profile as profile
        self.assertNotIn(str(profile.PROFILE),profile.REQUIRED_SOURCE_PATHS)
        self.assertEqual(profile.REVIEWED_STRICT40_CONTAINER_PINS,())
        pins=tuple((path,"a"*40) for path in sorted(m.preliminary_launcher_pin_paths()))
        recipe=tuple((path,"a"*40) for path in sorted(p.RECIPE_SOURCES))
        for path in package:
            with self.assertRaises(ValueError):m.validate_preliminary_launcher_pin_manifest(tuple(x for x in pins if x[0]!=path),recipe)
            with self.assertRaises(ValueError):m.validate_preliminary_launcher_pin_manifest(pins,tuple(x for x in recipe if x[0]!=path))

if __name__=="__main__":unittest.main()
