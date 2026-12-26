"""Offline exact product-test compiler regression, no DB install."""
import unittest
from tests.deploy.current115_product_test_profile_compiler import (
    OWNER,ADMISSION,UI,STEPUP,SCOPE,TEST_PROFILE,TEST_NATIVE_PURPOSE,TEST_INTENT_PURPOSE,
    TEST_SCOPE_PURPOSE,TEST_SCOPE_SCHEMA,compile_product_test_sources,activation_ready,exact,
    REVIEWED_TEST_COMPILER_ACTIVATION_PINS,
)
from tests.unit.test_current115_product_stepup_sql_structure import validate_source
class ProductTestCompilerTests(unittest.TestCase):
    def test_exact_sources_unchanged_and_fixed_order(self):
        result=compile_product_test_sources()
        self.assertEqual(tuple(result),(OWNER,ADMISSION,UI,STEPUP,SCOPE))
        self.assertEqual(result[OWNER],exact(OWNER))
        self.assertEqual(result[UI],exact(UI))
        self.assertFalse(activation_ready())
        self.assertEqual(REVIEWED_TEST_COMPILER_ACTIVATION_PINS,())
    def test_product_test_profile_and_canonical_versions(self):
        a=compile_product_test_sources()[ADMISSION]
        self.assertIn(TEST_PROFILE,a);self.assertIn(TEST_NATIVE_PURPOSE,a);self.assertIn(TEST_INTENT_PURPOSE,a)
        self.assertNotIn("SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1",a)
        self.assertIn("'run_policy_version',m.run_policy_version,'limit_version',m.limit_version",a)
        self.assertIn("v->>'product_identity_policy_sha' IS DISTINCT FROM policy_sha",a)
        self.assertIn("count(*) FROM json_each(root->'intent'))<>55",a)
    def test_no_old_receipt_and_stepup_is_closed(self):
        result=compile_product_test_sources();a=result[ADMISSION]
        old=a.split("CREATE FUNCTION current115_metadata_admission_v1.approve_verified_review",1)[1].split("-- Shared actual current-runtime context",1)[0]
        self.assertIn("SELECT false",old);self.assertNotIn("INSERT INTO",old)
        stepup=result[STEPUP];validate_source(stepup)
        self.assertIn("c.intent->>'review_profile'='"+TEST_PROFILE+"'",stepup)
        self.assertEqual(stepup.count("AS $f$ SELECT false $f$"),2)
        self.assertNotIn("c.intent->>'review_profile'='current115-product-a01-metadata-v1'",stepup)
        scope=result[SCOPE]
        self.assertIn(TEST_SCOPE_SCHEMA,scope);self.assertIn(TEST_SCOPE_PURPOSE,scope)
        self.assertIn("v->>'product_environment_sha' IS DISTINCT FROM d->>'scratch_sha'",scope)
        self.assertIn("v->>'product_identity_policy_sha' IS DISTINCT FROM d->>'identity_policy_sha'",scope)
        self.assertIn("SELECT NULL::bigint",scope)
