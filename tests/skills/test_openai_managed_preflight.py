"""Isolated review-only metadata checks; synthetic material, no actual provider."""
from dataclasses import replace
from datetime import datetime, timezone
import unittest
from unittest.mock import patch

from internal.runtime.openai_managed_preflight import (
    OpenAIReviewedConfiguration, OpenAIVaultMetadata, OpenAIManagedStageApproval,
    OpenAIManagedBudgetMetadata, OpenAIManagedCountEvidence,
    verify_managed_openai_review,
)
from internal.runtime.provider_transport_broker_proposal import (
    BrokerLaunch, exact_request_shape_sha256, _exact_launch,
)
from internal.skills.openai_transport import DispatchPermit, _payload
from internal.skills.role_execution import (
    ExecutionKey, ApprovedEvidence, TransportRequest, _json, _sha,
)

NOW = 1798200000
HEX = lambda c: c * 64

def fixture(stage="A13"):
    key = ExecutionKey("synthetic-tenant", "synthetic-viewer", "review-job", "synthetic-worker", 1)
    evidence = tuple(ApprovedEvidence(
        key.tenant, f"fixture-evidence-{i}", _sha(f"source-{i}".encode()),
        f"source-{i}".encode(), True, "openai", "fixture-scope") for i in range(3))
    req = TransportRequest("gpt-primary", "gpt-review-model", HEX("1"), "idem-fixture", HEX("2"),
        HEX("3"), stage, ("Reviewed synthetic instructions",), evidence,
        _json({"type":"object", "additionalProperties":False, "properties":{}}),
        100, 20, 10000, NOW+60, "openai")
    config = OpenAIReviewedConfiguration(key.tenant, "openai", req.model,
        HEX("4"), HEX("5"), 120, 20, 1000000, 2000000, NOW+60)
    cfgsha = config.commitment()
    payloadsha = _sha(_payload(req))
    launch = BrokerLaunch(key, HEX("6"), 1, HEX("7"), "fixture-scope", req.request_sha256,
        payloadsha, exact_request_shape_sha256(req), "openai", req.model, "ref-synthetic", 3,
        cfgsha, NOW+40)
    permit = DispatchPermit(req.request_sha256, payloadsha, req.model, launch.credential_ref,
        cfgsha, NOW+30, 100, 1000000, 2000000, 10000)
    vault = OpenAIVaultMetadata(key.tenant, "openai", launch.credential_ref, 3, 7000, True)
    approval = OpenAIManagedStageApproval(key, stage, launch.owner_decision_sha256,
        HEX("8"), tuple(e.sha256 for e in evidence), evidence[0].sha256 if stage == "A13" else None,
        "fixture-reservation", NOW+60, True)
    budget = OpenAIManagedBudgetMetadata(key.tenant,
        datetime.fromtimestamp(NOW, timezone.utc).strftime("%Y-%m"),
        10000, 3000, HEX("9"), 7000, 7000, 7000, 1, 5,
        approval.reservation_id, 1, "HELD")
    count = OpenAIManagedCountEvidence(payloadsha, cfgsha, config.tokenizer_sha256, 90)
    witness = dict(provider="openai", model=req.model, config_sha=cfgsha, credential_ref=launch.credential_ref,
        credential_generation=3, source_version_sha=approval.source_version_sha256,
        purpose="strategy-draft:"+stage, cap_micro=10000)
    if stage == "A01": witness["execution_plan_sha"] = HEX("a")
    return dict(request=req, launch=launch, permit=permit, stage_witness=witness,
        configuration=config, vault=vault, approval=approval, budget=budget, count=count, now=NOW)

def bind_request(f, req):
    """For negative cases, recompute hashes so semantic checks are exercised."""
    digest = _sha(_payload(req))
    f["request"] = req
    f["launch"] = replace(f["launch"], request_sha256=req.request_sha256,
        payload_sha256=digest, request_shape_sha256=exact_request_shape_sha256(req))
    f["permit"] = replace(f["permit"], request_sha256=req.request_sha256, payload_sha256=digest)
    f["count"] = replace(f["count"], payload_sha256=digest)

def bind_config(f, config):
    f["configuration"] = config
    sha = config.commitment()
    f["stage_witness"]["config_sha"] = sha
    f["launch"] = replace(f["launch"], configuration_sha256=sha)
    f["permit"] = replace(f["permit"], configuration_sha256=sha,
        input_rate_microusd_per_million=config.input_rate_microusd_per_million,
        output_rate_microusd_per_million=config.output_rate_microusd_per_million)
    f["count"] = replace(f["count"], configuration_sha256=sha, tokenizer_sha256=config.tokenizer_sha256)

class ManagedOpenAIReviewTests(unittest.TestCase):
    def check(self, f):
        # Physical networking must not even be attempted in this preparation path.
        with patch("socket.socket",side_effect=AssertionError("network forbidden")) as sock, \
             patch("internal.skills.openai_transport._https_once",side_effect=AssertionError("provider forbidden")) as wire:
            result = verify_managed_openai_review(**f)
            sock.assert_not_called()
            wire.assert_not_called()
        return result

    def test_a13_exact_actual_openai_payload_review_non_authorizing(self):
        f = fixture()
        result = self.check(f)
        self.assertIsNotNone(result)
        self.assertEqual(result.payload_sha256, _sha(_payload(f["request"])))
        self.assertEqual(result.request_shape_sha256, exact_request_shape_sha256(f["request"]))
        self.assertEqual(result.worst_case_cost_microusd, 140)
        self.assertEqual(result.max_reserved_context_tokens, 120)
        self.assertIs(result.dispatch_authorized, False)
        self.assertFalse(_exact_launch(f["launch"], f["request"], result.payload_sha256, NOW))

    def test_gm_review_uses_openai_exact_bytes(self):
        f = fixture("GM")
        self.assertIsNotNone(self.check(f))
        f["approval"] = replace(f["approval"], a13_ga4_aggregate_sha256=f["request"].evidence[0].sha256)
        self.assertIsNone(self.check(f))

    def test_a01_plan_pin_required(self):
        f = fixture("A01")
        self.assertIsNotNone(self.check(f))
        del f["stage_witness"]["execution_plan_sha"]
        self.assertIsNone(self.check(f))

    def test_a02_metadata_review(self):
        self.assertIsNotNone(self.check(fixture("A02")))

    def test_a14_metadata_review(self):
        self.assertIsNotNone(self.check(fixture("A14")))

    def test_provider_mix_denied(self):
        f = fixture()
        f["launch"] = replace(f["launch"], provider="deepseek")
        self.assertIsNone(self.check(f))

    def test_cross_tenant_evidence_rehash_denied(self):
        f = fixture()
        evidence = list(f["request"].evidence)
        evidence[0] = replace(evidence[0], tenant="other-tenant")
        bind_request(f, replace(f["request"], evidence=tuple(evidence)))
        self.assertIsNone(self.check(f))

    def test_wrong_scope_rehash_denied(self):
        f = fixture()
        evidence = list(f["request"].evidence)
        evidence[0] = replace(evidence[0], scope_grant_id="foreign-scope")
        bind_request(f, replace(f["request"], evidence=tuple(evidence)))
        self.assertIsNone(self.check(f))

    def test_source_digest_mismatch_denied(self):
        f = fixture()
        f["stage_witness"]["source_version_sha"] = HEX("b")
        self.assertIsNone(self.check(f))

    def test_a13_wrong_aggregate_digest_denied(self):
        f = fixture()
        f["approval"] = replace(f["approval"], a13_ga4_aggregate_sha256=HEX("b"))
        self.assertIsNone(self.check(f))

    def test_a13_missing_evidence_even_if_repinned_denied(self):
        f = fixture()
        ev = f["request"].evidence[:2]
        bind_request(f, replace(f["request"], evidence=ev))
        f["approval"] = replace(f["approval"], ordered_evidence_sha256=tuple(e.sha256 for e in ev))
        self.assertIsNone(self.check(f))

    def test_ordered_input_commitment_denies_reorder(self):
        f = fixture()
        bind_request(f, replace(f["request"], evidence=tuple(reversed(f["request"].evidence))))
        self.assertIsNone(self.check(f))

    def test_duplicate_evidence_even_if_repinned_denied(self):
        f = fixture()
        ev = (f["request"].evidence[0],)*3
        bind_request(f, replace(f["request"], evidence=ev))
        f["approval"] = replace(f["approval"], ordered_evidence_sha256=tuple(e.sha256 for e in ev))
        self.assertIsNone(self.check(f))

    def test_revoked_stage_denied(self):
        f = fixture()
        f["approval"] = replace(f["approval"], active=False)
        self.assertIsNone(self.check(f))

    def test_wrong_owner_decision_denied(self):
        f = fixture()
        f["approval"] = replace(f["approval"], owner_decision_sha256=HEX("b"))
        self.assertIsNone(self.check(f))

    def test_expired_launch_denied(self):
        f = fixture()
        f["launch"] = replace(f["launch"], expires_at=NOW)
        self.assertIsNone(self.check(f))

    def test_rotation_denied(self):
        f = fixture()
        f["vault"] = replace(f["vault"], generation=4)
        self.assertIsNone(self.check(f))

    def test_inactive_vault_denied(self):
        f = fixture()
        f["vault"] = replace(f["vault"], active=False)
        self.assertIsNone(self.check(f))

    def test_wrong_provider_credential_denied(self):
        f = fixture()
        f["vault"] = replace(f["vault"], credential_ref="deepseek-ref-fixture")
        self.assertIsNone(self.check(f))

    def test_config_modification_without_approval_denied(self):
        f = fixture()
        f["configuration"] = replace(f["configuration"], input_rate_microusd_per_million=10)
        self.assertIsNone(self.check(f))

    def test_combined_reserved_context_not_actual_count(self):
        f = fixture()
        bind_config(f, replace(f["configuration"], context_tokens=119))
        self.assertLessEqual(f["count"].input_tokens + f["request"].max_output_tokens,119)
        self.assertIsNone(self.check(f))

    def test_output_configuration_bound_denied(self):
        f = fixture()
        bind_config(f, replace(f["configuration"], max_output_tokens=19))
        self.assertIsNone(self.check(f))

    def test_wrong_tokenizer_denied(self):
        f = fixture()
        f["count"] = replace(f["count"], tokenizer_sha256=HEX("b"))
        self.assertIsNone(self.check(f))

    def test_wrong_body_count_denied(self):
        f = fixture()
        f["count"] = replace(f["count"], payload_sha256=HEX("b"))
        self.assertIsNone(self.check(f))

    def test_actual_count_exceeds_max_denied(self):
        f = fixture()
        f["count"] = replace(f["count"], input_tokens=101)
        self.assertIsNone(self.check(f))

    def test_bool_input_count_denied(self):
        f = fixture()
        f["count"] = replace(f["count"], input_tokens=True)
        self.assertIsNone(self.check(f))

    def test_openai_rate_from_unreviewed_source_denied(self):
        f = fixture()
        f["permit"] = replace(f["permit"], input_rate_microusd_per_million=300000, output_rate_microusd_per_million=1200000)
        self.assertIsNone(self.check(f))

    def test_worst_case_price_exceeds_cap_even_if_repinned(self):
        f = fixture()
        bind_config(f, replace(f["configuration"], input_rate_microusd_per_million=200000000))
        self.assertIsNone(self.check(f))

    def test_owner_combined_budget_denied(self):
        f = fixture()
        f["budget"] = replace(f["budget"], server_charge_minor=3001)
        self.assertIsNone(self.check(f))

    def test_wrong_month_denied(self):
        f = fixture()
        f["budget"] = replace(f["budget"], period="1970-01")
        self.assertIsNone(self.check(f))

    def test_tenant_cap_exceeds_vault_denied(self):
        f = fixture()
        f["vault"] = replace(f["vault"], monthly_cap_minor=6999)
        self.assertIsNone(self.check(f))

    def test_reservation_not_held_denied(self):
        f = fixture()
        f["budget"] = replace(f["budget"], reservation_state="SETTLED")
        self.assertIsNone(self.check(f))

    def test_wrong_reservation_amount_denied(self):
        f = fixture()
        f["budget"] = replace(f["budget"], reservation_minor=2, tenant_held_minor=2)
        self.assertIsNone(self.check(f))

    def test_request_shape_changed_even_when_payload_same_denied(self):
        f = fixture()
        changed = replace(f["request"], idempotency_key="other-idem")
        self.assertEqual(_sha(_payload(changed)), f["launch"].payload_sha256)
        f["request"] = changed
        self.assertIsNone(self.check(f))

    def test_worker_provider_does_not_gain_dispatch_authority(self):
        f = fixture()
        f["stage_witness"]["provider"] = "deepseek"
        self.assertIsNone(self.check(f))

if __name__ == "__main__":
    unittest.main(verbosity=2)
