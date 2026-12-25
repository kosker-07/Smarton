"""Closed synthetic key policy in specialist review; no DB, key resolution or wire."""
import unittest
from types import SimpleNamespace
from internal.runtime.openai_specialist_canonical_gateway import SpecialistCanonicalReviewGateway
from internal.runtime.openai_specialist_shared_review import _synthetic_key_allowed

class ExactMixedSyntheticKeyTest(unittest.TestCase):
    def gateway(self,profile,db):
        g=object.__new__(SpecialistCanonicalReviewGateway)
        g._review_profile=profile;g._database=db
        return g
    def test_prior_fixture_namespace_unchanged(self):
        g=self.gateway("legacy-review","smarton_strategy_fixture")
        self.assertTrue(_synthetic_key_allowed(g,"sk-smarton_fixture_only_not_a_provider_key"))
        self.assertFalse(_synthetic_key_allowed(g,"sk-synthetic-never-sent-a01"))
    def test_mixed_exact_single_existing_sentinel(self):
        g=self.gateway("guarded-mixed-review","smarton_w07_service")
        self.assertTrue(_synthetic_key_allowed(g,"sk-synthetic-never-sent-a01"))
        for other in ("sk-synthetic-never-sent-a02","sk-synthetic-never-sent-a01x","sk-other-test-value",None):
            self.assertFalse(_synthetic_key_allowed(g,other))
    def test_wrong_profile_database_or_uncanonical_type_denied(self):
        for g in (self.gateway("guarded-mixed-review","smarton"),self.gateway("corrected-115-review","smarton_w07_service"),
                  SimpleNamespace(_review_profile="guarded-mixed-review",_database="smarton_w07_service")):
            self.assertFalse(_synthetic_key_allowed(g,"sk-synthetic-never-sent-a01"))
