"""Pure strict40 container source manifest and projection tests."""
import ast,inspect,unittest
from pathlib import Path
from tests.deploy import current115_product_test_phase2_strict40_container_profile as profile

ROOT=Path(__file__).resolve().parents[2]

class Cases(unittest.TestCase):
    def pins(self):
        return tuple(sorted((p,profile.SLIM_SESSION_SHA if p=="/app/internal/auth/session.py" else "a"*40) for p in profile.REQUIRED_SOURCE_PATHS))
    def test_exact_installed_destination_manifest_closed(self):
        valid=self.pins();self.assertEqual(profile.validate_pin_metadata(valid),valid)
        for bad in (valid[:-1],valid+(("/app/internal/auth/business.py","b"*40),),
            tuple(sorted((p,"b"*40 if p=="/app/internal/auth/session.py" else sha) for p,sha in valid)),
            tuple(reversed(valid)),tuple(sorted((p if p!="/app/internal/auth/session.py" else "/app/internal/auth/full_session.py",sha) for p,sha in valid))):
            with self.assertRaises(Exception):profile.validate_pin_metadata(bad)
        self.assertNotIn(str(profile.PROFILE),profile.REQUIRED_SOURCE_PATHS)
        with self.assertRaises(Exception):profile.require_container_profile()
        self.assertFalse(profile.REVIEWED_STRICT40_CONTAINER_PINS)
    def test_four_exact_distributions_no_business_driver(self):
        valid=tuple(profile.EXPECTED_DISTRIBUTIONS.items());profile.validate_distribution_metadata(valid)
        for bad in (valid[:-1],valid+(("psycopg","3.0"),),valid[:-1]+(("cffi","2.1.1"),),tuple((k,"0") for k,v in valid)):
            with self.assertRaises(Exception):profile.validate_distribution_metadata(bad)
    def test_exact_gate_only_variants_and_separate_image(self):
        def normalize(path):
            m=ast.parse((ROOT/path).read_text());m.body=[x for x in m.body if not isinstance(x,ast.FunctionDef) or x.name!="gate"]
            return ast.dump(m)
        pairs=(("tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py","tests/deploy/current115_product_test_phase2_strict40_reviewer_app_variant.py"),
            ("tests/deploy/current115_product_test_phase2_reviewer_native_variant.py","tests/deploy/current115_product_test_phase2_strict40_reviewer_native_variant.py"))
        for old,new in pairs:
            self.assertEqual(normalize(old),normalize(new))
            self.assertIn("require_container_profile()", (ROOT/new).read_text())
        folder=ROOT/"deploy/smarton/customer-current115-product-test-phase2-reviewer-native"
        original=(folder/"Dockerfile").read_text();strict=(folder/"Strict40.Dockerfile").read_text()
        self.assertNotIn("strict40_container_profile.py",original)
        self.assertIn("current115_product_test_phase2_verified_identity_only.py /app/internal/auth/session.py",strict)
        self.assertIn("strict40_reviewer_app_variant.py /app/tests/deploy/current115_product_test_post_start_a01_native_reviewer_app.py",strict)
        self.assertIn("strict40_reviewer_native_variant.py /app/tests/deploy/current115_product_test_reviewer_native.py",strict)
        paths=set()
        for line in strict.splitlines():
            if not line.startswith("COPY "):continue
            parts=line.split()[1:];dest=parts[-1]
            if not dest.startswith(("/app/","/deployment/")):continue
            for source in parts[:-1]:paths.add(dest+Path(source).name if dest.endswith("/") else dest)
        self.assertEqual(paths,profile.REQUIRED_SOURCE_PATHS|{str(profile.PROFILE)})
        self.assertNotIn("psycopg",strict)
if __name__=="__main__":unittest.main(verbosity=2)
