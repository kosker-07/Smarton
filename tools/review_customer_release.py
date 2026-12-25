#!/usr/bin/env python3
"""Offline review handoff for the frozen SMARTon fixture candidate.
Reads bounded redacted JSON only, never connects to DB/network, never deploys.
All matching metadata still returns REVIEW_REQUIRED; this is not an authority.
"""
import json
import sys
INVENTORY=json.loads("{\"source\":\"5e3f2981ad335bbc356679b70cabacee5fe1dc65\",\"canonical\":[\"002_snapshot_v1\",\"003_snapshot_revocation\",\"004_snapshot_queue\",\"005_customer_session\",\"006_connector_aggregate\",\"007_budget_authority\",\"008_oidc_challenge\",\"009_artifact_receipts\",\"010_session_digest_revoke\",\"011_recovery_quarantine\",\"012_role_attempt_authority\",\"013_budget_read_authority\",\"014_production_provider_authority\",\"015_ga4_observation\",\"016_browser_session_generation\",\"017_customer_api_vault\",\"018_tenant_onboarding\",\"019_profile\",\"020_ga4_customer\",\"021_a13_draft_projection\",\"022_a13_atomic_promotion\",\"023_a13_preapproved_claim\",\"024_a13_ga4_source_lineage\"],\"customer_service_roles\":[\"a13_customer_reader\",\"browser_session_runtime\",\"connector_audit\",\"connector_reader\",\"customer_strategy_requester\",\"ga4_customer_reader\",\"ga4_report_reader\",\"gm_customer_draft_reader\",\"gm_final_status_reader\",\"gm_readiness_reader\",\"oidc_challenge_runtime\",\"profile_reader\",\"queue_reviewer\",\"queue_runtime\",\"session_issuer\",\"session_resolver\",\"session_revoker\",\"snapshot_reader\"],\"other_required_roles\":[\"a01_derived_approver\",\"a01_derived_projector\",\"a01_derived_reader\",\"a01_hold_writer\",\"a01_plan_reader\",\"a01_promotion_writer\",\"a01_review_source_reader\",\"a01_source_approver\",\"a01_source_importer\",\"a01_source_reader\",\"a02_aggregate_approver\",\"a02_aggregate_importer\",\"a02_hold_writer\",\"a02_market_approver\",\"a02_market_importer\",\"a02_plan_reader\",\"a02_promotion_writer\",\"a02_source_reader\",\"a02a14_review_reader\",\"a13_consent_approver\",\"a13_hold_releaser\",\"a13_hold_writer\",\"a13_projection_writer\",\"a13_promotion_writer\",\"a14_aggregate_approver\",\"a14_aggregate_reader\",\"a14_history_approver\",\"a14_history_importer\",\"a14_history_reader\",\"a14_hold_writer\",\"a14_plan_approver\",\"a14_plan_reader\",\"a14_promotion_writer\",\"a14_worker_reader\",\"customer_strategy_dispatcher\",\"customer_strategy_limit_admin\",\"customer_strategy_starter\",\"ga4_report_approver\",\"ga4_report_writer\",\"gm_customer_draft_writer\",\"gm_evidence_approver\",\"gm_final_review_writer\",\"gm_final_source_reader\",\"gm_hold_writer\",\"gm_input_reader\",\"gm_promotion_writer\",\"profile_approver\",\"profile_writer\",\"role_hold_releaser\"],\"groups\":{\"strategy\":[{\"id\":\"025_gm_evidence_readiness\",\"up\":\"9d1c0096af9515b0b603bd6a0ce309e4027eac33\"},{\"id\":\"026_a13_validated_aggregates\",\"up\":\"d4105033cca23938c3f3d723f4e70bb934082ec0\"},{\"id\":\"027_a01_public_evidence_intake\",\"up\":\"615c4047a612021db573bababa9fe55b684ab9a2\"},{\"id\":\"028_gm_input_binding\",\"up\":\"eccd8ca8918fa72f479dca104772fe03fbb663bb\"},{\"id\":\"029_gm_evidence_hardening\",\"up\":\"6f3b5966a4e9c5693c14bdacf55b3e29ea4d95ac\"},{\"id\":\"030_a01_source_fenced_worker\",\"up\":\"ebbf5ff1cdffb9c71be9f5cbb9f69965c15dd0f1\"},{\"id\":\"031_a01_public_derived_projection\",\"up\":\"81697bc5944fb89a3d72f8e1223fa915a38c6413\"},{\"id\":\"032_gm_scoped_preclaim_proof\",\"up\":\"d22ec1777775de4692521a18b0454e8045389cc6\"},{\"id\":\"033_a02_typed_source_intake\",\"up\":\"2dbd0374f40fedb604f28974351334b576e2f948\"},{\"id\":\"034_a14_historical_evidence\",\"up\":\"f1c9647569ddab4fbcb46a8d4f0e64290dab14cd\"},{\"id\":\"035_a01_atomic_hold\",\"up\":\"a965fdcf83ca2a5ab6150cf7bdcc40751f8659cb\"},{\"id\":\"037_a02_source_fenced_worker\",\"up\":\"b738e1e4687045e51e3236f4a16bb5d96948fe80\"},{\"id\":\"038_a14_exact_source_worker\",\"up\":\"58f05c610ef239fedcf256babcc6d73c8d07ce6d\"},{\"id\":\"039_gm_atomic_hold\",\"up\":\"8f4ae4ce0eb9839c353f1508690b75dfcc11753b\"},{\"id\":\"041_a02_atomic_hold\",\"up\":\"daa28593740cf57af72a6627dc8cbc823e97ed2f\"},{\"id\":\"043_shared_role_authority_union\",\"up\":\"50bff67c9a7771e611234de71250a95c3b4ead40\"},{\"id\":\"042_a02_review_sources\",\"up\":\"15af1bc44a6eec572e2d36af450cecf01ee1709e\"},{\"id\":\"042_a14_review_sources\",\"up\":\"3b9249f3a985ea397cd708bc326d91e4f3261ecb\"},{\"id\":\"042_a02_a14_review_lineage\",\"up\":\"50944038512e9224441c7d8dc33568ef88c84a1b\"},{\"id\":\"044_gm_exact_worker\",\"up\":\"1698861d318c90e63aae885b435cb2b3452f21da\"},{\"id\":\"044_gm_shared_union\",\"up\":\"1b71a663acde5f7d42438a9d3a7730d66f8a9a51\"},{\"id\":\"048_gm_strict_predecessor_gate\",\"up\":\"fd0ab39602bd1d845de0baa83d952c076aa6d6aa\"},{\"id\":\"gm_review_rows_once_v1\",\"up\":\"992f0d1b6d13d32427c6516fae552fbc3925d25a\"},{\"id\":\"gm_deepseek_union_v1\",\"up\":\"e7c8037e042d55c66ac9885a4e914fab6e912bff\"},{\"id\":\"gm_timezone_lookup_v1\",\"up\":\"24b40169ca7362cd431662216d1a651f86293350\"},{\"id\":\"role_deepseek_v1\",\"up\":\"7b32ef7e91f8dea50d3c2ebefeb9ba25fe12a104\",\"down\":\"c82dfdfbee81058beae0c6da07af4fcdebcda6fb\"},{\"id\":\"a13_consent_hold_v1\",\"up\":\"352ece40253fc1562eed26a35c17d90514a73c9c\",\"down\":\"5d05a1cdaa565876d12c62d15671f8451b79e2e3\"},{\"id\":\"051_gm_final_review\",\"up\":\"daac76d4ca17d3f9d7d3bf64a3e37a4a61a7bc86\"},{\"id\":\"054_gm_final_customer_status\",\"up\":\"f989082f0139b3c8651febeecde978cd927c00ce\"},{\"id\":\"059_gm_review_source_role\",\"up\":\"2455e8fa3380730b615a131ab704cc3751732e35\"},{\"id\":\"067_gm_customer_draft\",\"up\":\"68ad07a57c444ec86627338317292d98b8edd61e\"},{\"id\":\"gm_deepseek_final_review_v1\",\"up\":\"7fc6fcb3f9ebaea2758de6a725301a0476a278d1\"},{\"id\":\"role_deepseek_final_v1\",\"up\":\"b4b0588e60c11dafb1c47bb69416fa3405383d1e\",\"down\":\"b984158aa51b571634101268d3086a28e7393765\"},{\"id\":\"customer_strategy_request_v1\",\"up\":\"47f7066123f93152dbff61eed271e3eab8b4cb29\",\"down\":\"ace0afb5b164d1bebcfdf061ae8e9304a70c35ed\"},{\"id\":\"customer_strategy_dispatch_v1\",\"up\":\"bf155cd3d1846d6f33d0061c125f27527d48a36d\",\"down\":\"88974dfabe46ed812adae4ba9b7672418256a5a3\"}],\"ga4\":[{\"id\":\"046_ga4_extended_reports\",\"up\":\"f8f53ad4e074fa96b38ee0775e5d0f520ca0928c\",\"down\":\"776dc7542efcb02506ccb123aa51a8cdab8f68fe\"},{\"id\":\"ga4_answer_stream_v1\",\"up\":\"da3868185408f9e09b8baf1982bd94671ca4c27c\",\"down\":\"40466d1c3c0cf5f188946c934883c07c92d6337f\"},{\"id\":\"ga4_setup_proof_v1\",\"up\":\"b586f5ecb83cd7c1a60d9839ae9e9fbb3a593de6\",\"down\":\"ab426fa33d042598b70a0c49f9b989629ed43b25\"},{\"id\":\"ga4_report_proof_v1\",\"up\":\"93b2f086cad8b4a8c4cd854d0f6974f268bc2a22\",\"down\":\"ec4ab609235c93c90c50d1420f66ba94dcb90e69\"}]},\"gates\":[\"canonical_reviews_accepted\",\"exact_schema_and_acl_attested\",\"populated_backup_restore_verified\",\"dedicated_role_certificates_verified\",\"separate_customer_idp_approved\",\"exact_callback_registered\",\"separate_service_approved\",\"dns_https_verified\",\"real_customer_ready_and_login_verified\",\"budget_and_provider_approval_verified\",\"automatic_handover_verified\"]}")
FIELDS={"canonical","strategy","ga4","customer_roles","other_roles","gates","origin","db_host","callback"}
ORIGIN="https://smarton.4you-tech.com"
DB_HOST="smarton-db.railway.internal"
def _seq(group):
    return [[x["id"], x["up"]] for x in INVENTORY["groups"][group]]
def _compare(actual, expected, ordered):
    if not isinstance(actual,list):
        return {"missing":[x[0] if isinstance(x,list) else x for x in expected],"extra_count":0,"order_mismatch":True,"malformed":True}
    missing=[x[0] if isinstance(x,list) else x for x in expected if x not in actual]
    extras=sum(1 for x in actual if x not in expected)
    duplicates=len(actual)-len({json.dumps(x,sort_keys=True) for x in actual})
    return {"missing":missing,"extra_count":extras,"duplicate_count":duplicates,
            "order_mismatch":ordered and not missing and not extras and not duplicates and actual!=expected,
            "malformed":False}
def assess(evidence):
    if not isinstance(evidence,dict):
        return {"status":"HOLD","reason":"invalid_input"}
    result={
      "status":"HOLD",
      "unknown_field_count":len(set(evidence)-FIELDS),
      "canonical":_compare(evidence.get("canonical"),INVENTORY["canonical"],True),
      "strategy_fixture":_compare(evidence.get("strategy"),_seq("strategy"),True),
      "ga4_fixture":_compare(evidence.get("ga4"),_seq("ga4"),True),
      "customer_roles":_compare(evidence.get("customer_roles"),INVENTORY["customer_service_roles"],False),
      "other_roles":_compare(evidence.get("other_roles"),INVENTORY["other_required_roles"],False),
      "host_matches":evidence.get("origin")==ORIGIN and evidence.get("db_host")==DB_HOST and evidence.get("callback")==ORIGIN+"/oidc/callback",
    }
    gates=evidence.get("gates")
    if type(gates) is not dict:gates={}
    result["missing_claimed_gates"]=[g for g in INVENTORY["gates"] if gates.get(g) is not True]
    result["unknown_gate_count"]=len(set(gates)-set(INVENTORY["gates"]))
    result["down_files_not_verified"]=[x["id"] for group in INVENTORY["groups"].values() for x in group if "down" not in x]
    if not (result["unknown_field_count"] or result["unknown_gate_count"] or result["missing_claimed_gates"] or not result["host_matches"] or any(any(result[k].values()) for k in ("canonical","strategy_fixture","ga4_fixture","customer_roles","other_roles"))):
        result["status"]="REVIEW_REQUIRED"
    return result
def self_test():
    import unittest,copy
    class Checks(unittest.TestCase):
        def setUp(self):
            self.e={"canonical":INVENTORY["canonical"][:],"strategy":_seq("strategy"),"ga4":_seq("ga4"),"customer_roles":INVENTORY["customer_service_roles"][:],"other_roles":INVENTORY["other_required_roles"][:],"gates":dict.fromkeys(INVENTORY["gates"],True),"origin":ORIGIN,"db_host":DB_HOST,"callback":ORIGIN+"/oidc/callback"}
        def test_complete_never_ready(self):
            self.assertEqual(assess(self.e)["status"],"REVIEW_REQUIRED")
        def test_empty_holds(self):
            r=assess({});self.assertEqual(r["status"],"HOLD");self.assertEqual(len(r["canonical"]["missing"]),23)
        def test_wrong_order(self):
            self.e["strategy"][15:17]=self.e["strategy"][15:17][::-1]
            self.assertTrue(assess(self.e)["strategy_fixture"]["order_mismatch"])
        def test_wrong_pin(self):
            self.e["ga4"][0][1]="fixture-bad-pin";r=assess(self.e)
            self.assertEqual(r["status"],"HOLD");self.assertEqual(r["ga4_fixture"]["extra_count"],1)
        def test_missing_role(self):
            self.e["customer_roles"].remove("customer_strategy_requester")
            self.assertIn("customer_strategy_requester",assess(self.e)["customer_roles"]["missing"])
        def test_extra_role(self):
            self.e["customer_roles"].append("vault_writer")
            self.assertEqual(assess(self.e)["customer_roles"]["extra_count"],1)
        def test_role_order_irrelevant(self):
            self.e["customer_roles"].reverse();self.assertEqual(assess(self.e)["status"],"REVIEW_REQUIRED")
        def test_duplicates(self):
            self.e["canonical"].append(self.e["canonical"][0])
            self.assertEqual(assess(self.e)["canonical"]["duplicate_count"],1)
        def test_wrong_host(self):
            self.e["origin"]="https://smarton-app-production.up.railway.app"
            self.assertFalse(assess(self.e)["host_matches"])
        def test_unapproved(self):
            self.e["gates"]["automatic_handover_verified"]=False
            self.assertIn("automatic_handover_verified",assess(self.e)["missing_claimed_gates"])
        def test_unknown_never_echoed(self):
            self.e["unknown"]="secret-example";r=assess(self.e)
            self.assertNotIn("secret-example",json.dumps(r));self.assertEqual(r["status"],"HOLD")
        def test_rollback_gap(self):
            self.assertIn("043_shared_role_authority_union",assess(self.e)["down_files_not_verified"])
    return unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Checks)).wasSuccessful()
if __name__=="__main__":
    if sys.argv[1:]==["--inventory"]:
        print(json.dumps(INVENTORY,indent=2))
    elif sys.argv[1:]==["--self-test"]:
        raise SystemExit(0 if self_test() else 1)
    elif not sys.argv[1:]:
        try:
            raw=sys.stdin.buffer.read(65537)
            if len(raw)>65536:raise ValueError()
            def no_dupes(pairs):
                obj=dict(pairs)
                if len(obj)!=len(pairs):raise ValueError()
                return obj
            data=json.loads(raw,object_pairs_hook=no_dupes)
            print(json.dumps(assess(data),sort_keys=True))
        except Exception:
            print('{"status":"HOLD","reason":"invalid_input"}')
        raise SystemExit(2)
    else:
        raise SystemExit(2)
