#!/usr/bin/env python3
"""SMARTon frozen-candidate preflight (offline, redacted, no authority).

Never contacts a database, provider, identity service, DNS, or Railway. Never
starts services or changes flags. REVIEW_REQUIRED means only that submitted
metadata matches this inventory, NOT that the claims are authentic or ready.
"""
import hashlib
import json
import sys
from pathlib import Path

INVENTORY = json.loads("{\"format_version\":2,\"source\":\"d3f85c368e24acb3f8b54590784d6e2feeb94f6f\",\"scope\":\"Redacted offline review only. 387 strict empty combined PG16 installation/reverse/reapply of 61 ordered proposals; separate recovery phase extends to strict 459. Latest distinct TLS PG16 populated logical restore: 475 source and 98 target checks, exact 139 tables/36 populated/705 rows/124 fixture roles and 48 quarantine write denials. Not production restoration, canonical adoption, or real identity. Final targeted browser wrapper strict SUCCESS: 140 approved display, 203 actual Chromium signed-in TR/EN image, 239 request, disposable fixture only. All raw-source/storage/provider authority remains OFF.\",\"canonical\":[\"002_snapshot_v1\",\"003_snapshot_revocation\",\"004_snapshot_queue\",\"005_customer_session\",\"006_connector_aggregate\",\"007_budget_authority\",\"008_oidc_challenge\",\"009_artifact_receipts\",\"010_session_digest_revoke\",\"011_recovery_quarantine\",\"012_role_attempt_authority\",\"013_budget_read_authority\",\"014_production_provider_authority\",\"015_ga4_observation\",\"016_browser_session_generation\",\"017_customer_api_vault\",\"018_tenant_onboarding\",\"019_profile\",\"020_ga4_customer\",\"021_a13_draft_projection\",\"022_a13_atomic_promotion\",\"023_a13_preapproved_claim\",\"024_a13_ga4_source_lineage\"],\"rehearsed_order\":[{\"id\":\"025_gm_evidence_readiness\",\"up\":\"9d1c0096af9515b0b603bd6a0ce309e4027eac33\",\"path\":\"internal/db/025_gm_evidence_readiness.proposal.sql\"},{\"id\":\"026_a13_validated_aggregates\",\"up\":\"d4105033cca23938c3f3d723f4e70bb934082ec0\",\"path\":\"internal/db/026_a13_validated_aggregates.proposal.sql\"},{\"id\":\"027_a01_public_evidence_intake\",\"up\":\"615c4047a612021db573bababa9fe55b684ab9a2\",\"path\":\"internal/db/027_a01_public_evidence_intake.proposal.sql\"},{\"id\":\"028_gm_input_binding\",\"up\":\"eccd8ca8918fa72f479dca104772fe03fbb663bb\",\"path\":\"internal/db/028_gm_input_binding.proposal.sql\"},{\"id\":\"029_gm_evidence_hardening\",\"up\":\"6f3b5966a4e9c5693c14bdacf55b3e29ea4d95ac\",\"path\":\"internal/db/029_gm_evidence_hardening.proposal.sql\"},{\"id\":\"030_a01_source_fenced_worker\",\"up\":\"ebbf5ff1cdffb9c71be9f5cbb9f69965c15dd0f1\",\"path\":\"internal/db/030_a01_source_fenced_worker.proposal.sql\"},{\"id\":\"031_a01_public_derived_projection\",\"up\":\"81697bc5944fb89a3d72f8e1223fa915a38c6413\",\"path\":\"internal/db/031_a01_public_derived_projection.proposal.sql\"},{\"id\":\"032_gm_scoped_preclaim_proof\",\"up\":\"d22ec1777775de4692521a18b0454e8045389cc6\",\"path\":\"internal/db/032_gm_scoped_preclaim_proof.proposal.sql\"},{\"id\":\"033_a02_typed_source_intake\",\"up\":\"2dbd0374f40fedb604f28974351334b576e2f948\",\"path\":\"internal/db/033_a02_typed_source_intake.proposal.sql\"},{\"id\":\"034_a14_historical_evidence\",\"up\":\"f1c9647569ddab4fbcb46a8d4f0e64290dab14cd\",\"path\":\"internal/db/034_a14_historical_evidence.proposal.sql\"},{\"id\":\"035_a01_atomic_hold\",\"up\":\"a965fdcf83ca2a5ab6150cf7bdcc40751f8659cb\",\"path\":\"internal/db/035_a01_atomic_hold.proposal.sql\"},{\"id\":\"037_a02_source_fenced_worker\",\"up\":\"b738e1e4687045e51e3236f4a16bb5d96948fe80\",\"path\":\"internal/db/037_a02_source_fenced_worker.proposal.sql\"},{\"id\":\"038_a14_exact_source_worker\",\"up\":\"58f05c610ef239fedcf256babcc6d73c8d07ce6d\",\"path\":\"internal/db/038_a14_exact_source_worker.proposal.sql\"},{\"id\":\"039_gm_atomic_hold\",\"up\":\"8f4ae4ce0eb9839c353f1508690b75dfcc11753b\",\"path\":\"internal/db/039_gm_atomic_hold.proposal.sql\"},{\"id\":\"041_a02_atomic_hold\",\"up\":\"daa28593740cf57af72a6627dc8cbc823e97ed2f\",\"path\":\"internal/db/041_a02_atomic_hold.proposal.sql\"},{\"id\":\"043_shared_role_authority_union\",\"up\":\"50bff67c9a7771e611234de71250a95c3b4ead40\",\"path\":\"internal/db/043_shared_role_authority_union.proposal.sql\"},{\"id\":\"042_a02_review_sources\",\"up\":\"15af1bc44a6eec572e2d36af450cecf01ee1709e\",\"path\":\"internal/db/042_a02_review_sources.proposal.sql\"},{\"id\":\"042_a14_review_sources\",\"up\":\"3b9249f3a985ea397cd708bc326d91e4f3261ecb\",\"path\":\"internal/db/042_a14_review_sources.proposal.sql\"},{\"id\":\"042_a02_a14_review_lineage\",\"up\":\"50944038512e9224441c7d8dc33568ef88c84a1b\",\"path\":\"internal/db/042_a02_a14_review_lineage.proposal.sql\"},{\"id\":\"044_gm_exact_worker\",\"up\":\"1698861d318c90e63aae885b435cb2b3452f21da\",\"path\":\"internal/db/044_gm_exact_worker.proposal.sql\"},{\"id\":\"044_gm_shared_union\",\"up\":\"1b71a663acde5f7d42438a9d3a7730d66f8a9a51\",\"path\":\"internal/db/044_gm_shared_union.integration.sql\"},{\"id\":\"048_gm_strict_predecessor_gate\",\"up\":\"fd0ab39602bd1d845de0baa83d952c076aa6d6aa\",\"path\":\"internal/db/048_gm_strict_predecessor_gate.proposal.sql\"},{\"id\":\"gm_review_rows_once_v1\",\"up\":\"992f0d1b6d13d32427c6516fae552fbc3925d25a\",\"path\":\"internal/db/gm_review_rows_once_v1.proposal.sql\"},{\"id\":\"gm_deepseek_union_v1\",\"up\":\"e7c8037e042d55c66ac9885a4e914fab6e912bff\",\"path\":\"internal/db/gm_deepseek_union_v1.proposal.sql\"},{\"id\":\"gm_timezone_lookup_v1\",\"up\":\"24b40169ca7362cd431662216d1a651f86293350\",\"path\":\"internal/db/gm_timezone_lookup_v1.proposal.sql\"},{\"id\":\"role_deepseek_v1\",\"up\":\"7b32ef7e91f8dea50d3c2ebefeb9ba25fe12a104\",\"down\":\"c82dfdfbee81058beae0c6da07af4fcdebcda6fb\",\"path\":\"internal/db/role_deepseek_v1.proposal.sql\",\"down_path\":\"internal/db/role_deepseek_v1_down.proposal.sql\"},{\"id\":\"a13_consent_hold_v1\",\"up\":\"352ece40253fc1562eed26a35c17d90514a73c9c\",\"down\":\"5d05a1cdaa565876d12c62d15671f8451b79e2e3\",\"path\":\"internal/db/a13_consent_hold_v1.proposal.sql\",\"down_path\":\"internal/db/a13_consent_hold_v1_down.proposal.sql\"},{\"id\":\"051_gm_final_review\",\"up\":\"daac76d4ca17d3f9d7d3bf64a3e37a4a61a7bc86\",\"path\":\"internal/db/051_gm_final_review.proposal.sql\"},{\"id\":\"054_gm_final_customer_status\",\"up\":\"f989082f0139b3c8651febeecde978cd927c00ce\",\"path\":\"internal/db/054_gm_final_customer_status.proposal.sql\"},{\"id\":\"059_gm_review_source_role\",\"up\":\"2455e8fa3380730b615a131ab704cc3751732e35\",\"path\":\"internal/db/059_gm_review_source_role.proposal.sql\"},{\"id\":\"067_gm_customer_draft\",\"up\":\"68ad07a57c444ec86627338317292d98b8edd61e\",\"path\":\"internal/db/067_gm_customer_draft.proposal.sql\"},{\"id\":\"gm_deepseek_final_review_v1\",\"up\":\"7fc6fcb3f9ebaea2758de6a725301a0476a278d1\",\"path\":\"internal/db/gm_deepseek_final_review_v1.proposal.sql\"},{\"id\":\"role_deepseek_final_v1\",\"up\":\"b4b0588e60c11dafb1c47bb69416fa3405383d1e\",\"down\":\"b984158aa51b571634101268d3086a28e7393765\",\"path\":\"internal/db/role_deepseek_final_v1.proposal.sql\",\"down_path\":\"internal/db/role_deepseek_final_v1_down.proposal.sql\"},{\"id\":\"customer_strategy_request_v1\",\"up\":\"47f7066123f93152dbff61eed271e3eab8b4cb29\",\"down\":\"ace0afb5b164d1bebcfdf061ae8e9304a70c35ed\",\"path\":\"internal/db/customer_strategy_request_v1.proposal.sql\",\"down_path\":\"internal/db/customer_strategy_request_v1_down.proposal.sql\"},{\"id\":\"customer_strategy_dispatch_v1\",\"up\":\"bf155cd3d1846d6f33d0061c125f27527d48a36d\",\"down\":\"88974dfabe46ed812adae4ba9b7672418256a5a3\",\"path\":\"internal/db/customer_strategy_dispatch_v1.proposal.sql\",\"down_path\":\"internal/db/customer_strategy_dispatch_v1_down.proposal.sql\"},{\"id\":\"customer_strategy_manifest_v1\",\"path\":\"internal/db/customer_strategy_manifest_v1.proposal.sql\",\"up\":\"a78d0e8179bcc50a783b703a18a7469ad1ef12de\",\"down_path\":\"internal/db/customer_strategy_manifest_v1_down.proposal.sql\",\"down\":\"6cc45783da8962840af21e6bbf17038b42390b42\"},{\"id\":\"customer_strategy_manifest_a01_derivation\",\"path\":\"internal/db/customer_strategy_manifest_a01_derivation.proposal.sql\",\"up\":\"31671e6968991518ec851267bb0451765a0c405e\",\"down_path\":\"internal/db/customer_strategy_manifest_a01_derivation_down.proposal.sql\",\"down\":\"ac3c505d5c209c278ace970a6822067cdc22e7f1\"},{\"id\":\"046_ga4_extended_reports\",\"up\":\"f8f53ad4e074fa96b38ee0775e5d0f520ca0928c\",\"down\":\"776dc7542efcb02506ccb123aa51a8cdab8f68fe\",\"path\":\"internal/db/046_ga4_extended_reports.proposal.sql\",\"down_path\":\"internal/db/046_ga4_extended_reports_down.proposal.sql\"},{\"id\":\"ga4_answer_stream_v1\",\"up\":\"da3868185408f9e09b8baf1982bd94671ca4c27c\",\"down\":\"40466d1c3c0cf5f188946c934883c07c92d6337f\",\"path\":\"internal/db/ga4_answer_stream_v1.proposal.sql\",\"down_path\":\"internal/db/ga4_answer_stream_v1_down.proposal.sql\"},{\"id\":\"ga4_setup_proof_v1\",\"up\":\"b586f5ecb83cd7c1a60d9839ae9e9fbb3a593de6\",\"down\":\"ab426fa33d042598b70a0c49f9b989629ed43b25\",\"path\":\"internal/db/ga4_setup_proof_v1.proposal.sql\",\"down_path\":\"internal/db/ga4_setup_proof_v1_down.proposal.sql\"},{\"id\":\"ga4_report_proof_v1\",\"up\":\"93b2f086cad8b4a8c4cd854d0f6974f268bc2a22\",\"down\":\"ec4ab609235c93c90c50d1420f66ba94dcb90e69\",\"path\":\"internal/db/ga4_report_proof_v1.proposal.sql\",\"down_path\":\"internal/db/ga4_report_proof_v1_down.proposal.sql\"},{\"id\":\"customer_strategy_manifest_a02_derivation\",\"path\":\"internal/db/customer_strategy_manifest_a02_derivation.proposal.sql\",\"up\":\"6e21bc579c676e649299ee16e287eccb3a775f9a\",\"down_path\":\"internal/db/customer_strategy_manifest_a02_derivation_down.proposal.sql\",\"down\":\"01dd42c836916651926255821e521239437a15ac\"},{\"id\":\"customer_strategy_manifest_a13_derivation\",\"path\":\"internal/db/customer_strategy_manifest_a13_derivation.proposal.sql\",\"up\":\"8416acd063d1886e88e06bea46b36b716661b4fe\",\"down_path\":\"internal/db/customer_strategy_manifest_a13_derivation_down.proposal.sql\",\"down\":\"965084cf23987df86783da5fc928e92db9a169a9\"},{\"id\":\"customer_strategy_manifest_a14_hold_bridge\",\"path\":\"internal/db/customer_strategy_manifest_a14_hold_bridge.proposal.sql\",\"up\":\"06567a5668e68bcf9e8a13199575e253e2af5fc0\",\"down_path\":\"internal/db/customer_strategy_manifest_a14_hold_bridge_down.proposal.sql\",\"down\":\"2ffa8c2d9dc41fa9ab0caa8dd765fc419f6ed7c4\"},{\"id\":\"customer_strategy_manifest_a14_form2\",\"path\":\"internal/db/customer_strategy_manifest_a14_form2.proposal.sql\",\"up\":\"1cc63440f84a5e0b909c11a0235ec46a1b60de08\",\"down_path\":\"internal/db/customer_strategy_manifest_a14_form2_down.proposal.sql\",\"down\":\"28c6520e93bc2d9217720fff62ba374670d04729\"},{\"id\":\"customer_strategy_manifest_a14_derivation\",\"path\":\"internal/db/customer_strategy_manifest_a14_derivation.proposal.sql\",\"up\":\"be897ec2b3a0cbbb89b0d8640ab143a2235084bd\",\"down_path\":\"internal/db/customer_strategy_manifest_a14_derivation_down.proposal.sql\",\"down\":\"e3b3e9b6a076170aa675b3675409bf7cf81a9fe9\"},{\"id\":\"customer_budget_read_v1\",\"path\":\"internal/db/customer_budget_read_v1.proposal.sql\",\"up\":\"c49943121920c0a2afe1a24614f0166567d81c42\",\"down_path\":\"internal/db/customer_budget_read_v1_down.proposal.sql\",\"down\":\"d017cba1d86d35fdc541b6dfc380163bff282665\"},{\"id\":\"gm_accepted_display_v1\",\"path\":\"internal/db/gm_accepted_display_v1.proposal.sql\",\"up\":\"33c183630254943b95cced0de03ab9e14eaa9fd1\",\"down_path\":\"internal/db/gm_accepted_display_v1_down.proposal.sql\",\"down\":\"637748a0f3ba3586a6b6d662fb34a9ee9161d10e\"},{\"id\":\"customer_strategy_manifest_a01_runtime\",\"path\":\"internal/db/customer_strategy_manifest_a01_runtime.proposal.sql\",\"up\":\"d2004319f22ca680877e183c2684b4c55898fd6f\",\"down_path\":\"internal/db/customer_strategy_manifest_a01_runtime_down.proposal.sql\",\"down\":\"391531788bec84dd7778374e6fc4a51cae29adb7\"},{\"id\":\"customer_strategy_manifest_a02_runtime\",\"path\":\"internal/db/customer_strategy_manifest_a02_runtime.proposal.sql\",\"up\":\"6d089ed294b25ee1cabd80e0883443e9f9fbc1e8\",\"down_path\":\"internal/db/customer_strategy_manifest_a02_runtime_down.proposal.sql\",\"down\":\"4602eb03b62ed4f707bcc9099625f0680185b5d7\"},{\"id\":\"customer_strategy_manifest_a13_runtime\",\"path\":\"internal/db/customer_strategy_manifest_a13_runtime.proposal.sql\",\"up\":\"501ef1eccbaf6814e34ff5b5cdb576a8e67ca94a\",\"down_path\":\"internal/db/customer_strategy_manifest_a13_runtime_down.proposal.sql\",\"down\":\"39c46b9f60c217ea05156a6dc2364dcb0e5190f3\"},{\"id\":\"customer_strategy_manifest_transport_deny\",\"path\":\"internal/db/customer_strategy_manifest_transport_deny.proposal.sql\",\"up\":\"049d6868c733e7ea3b3ae3e883648b8e46451148\",\"down_path\":\"internal/db/customer_strategy_manifest_transport_deny_down.proposal.sql\",\"down\":\"52ba1f6c681816d2a9cb2d012c77f01992bd5dee\"},{\"id\":\"gm_commitment_enrollment_v1\",\"path\":\"internal/db/gm_commitment_enrollment_v1.proposal.sql\",\"up\":\"2dc12d7ba2709f78787aa85e01f87d42607f2935\",\"down_path\":\"internal/db/gm_commitment_enrollment_v1_down.proposal.sql\",\"down\":\"b3919330e2bfff5219164eba0f9c68a4c0741226\"},{\"id\":\"gm_custody_enrollment_v1\",\"path\":\"internal/db/gm_custody_enrollment_v1.proposal.sql\",\"up\":\"2aecd5c57e13214b735909105b4b6424d35926a6\",\"down_path\":\"internal/db/gm_custody_enrollment_v1_down.proposal.sql\",\"down\":\"e41800cc3658e5eb671fc572b4df0aaff667438b\"},{\"id\":\"gm_commitment_profile_parity_v1\",\"path\":\"internal/db/gm_commitment_profile_parity_v1.proposal.sql\",\"up\":\"ff6d0987c29e8ff99886b5439027357f501fda73\",\"down_path\":\"internal/db/gm_commitment_profile_parity_v1_down.proposal.sql\",\"down\":\"973d71661f8a718974e895d29f64dbc53e9fccb1\"},{\"id\":\"gm_commitment_tx_witness_v1\",\"path\":\"internal/db/gm_commitment_tx_witness_v1.proposal.sql\",\"up\":\"dee759e34eabd2effdfd47be5567da8968bb36ab\",\"down_path\":\"internal/db/gm_commitment_tx_witness_v1_down.proposal.sql\",\"down\":\"ac61801e0814b4ac8ffee8583794d955873032f3\"},{\"id\":\"gm_commitment_full_source_parity_v1\",\"path\":\"internal/db/gm_commitment_full_source_parity_v1.proposal.sql\",\"up\":\"e05cf814c698701067bddec3e486886673f368a8\",\"down_path\":\"internal/db/gm_commitment_full_source_parity_v1_down.proposal.sql\",\"down\":\"9da2b42194cc82145c916b9ffd34d347ead178c1\"},{\"id\":\"gm_commitment_full_proof_witness_v1\",\"path\":\"internal/db/gm_commitment_full_proof_witness_v1.proposal.sql\",\"up\":\"a1266497e1be6d82d20e3de86e3dbe1d95c85669\",\"down_path\":\"internal/db/gm_commitment_full_proof_witness_v1_down.proposal.sql\",\"down\":\"610dd7996e9e109f1e8e922e8d63d73d0a2f0b33\"},{\"id\":\"gm_commitment_form2_current_v1\",\"path\":\"internal/db/gm_commitment_form2_current_v1.proposal.sql\",\"up\":\"c4884405a6cf2febcbef7504ab08d8660444b0bd\",\"down_path\":\"internal/db/gm_commitment_form2_current_v1_down.proposal.sql\",\"down\":\"ddc3427100fb594f3518fd4abda2ca0576a6dd1f\"},{\"id\":\"gm_commitment_full_witness_current_v1\",\"path\":\"internal/db/gm_commitment_full_witness_current_v1.proposal.sql\",\"up\":\"de572ec347a87cd14befcc50c448d68ddd1d5273\",\"down_path\":\"internal/db/gm_commitment_full_witness_current_v1_down.proposal.sql\",\"down\":\"16621c86af4172509f6ed48a3806c0b0024437a5\"},{\"id\":\"customer_strategy_manifest_launch_observation\",\"path\":\"internal/db/customer_strategy_manifest_launch_observation.proposal.sql\",\"up\":\"c3613eac1efed7c4e5bba2a66d908653cb47839d\",\"down_path\":\"internal/db/customer_strategy_manifest_launch_observation_down.proposal.sql\",\"down\":\"54882caa073ddf7ef210f5dcd8c435ad9c762bbe\"}],\"additional_review_order\":[{\"id\":\"gm_metadata_recovery_gate_v1\",\"path\":\"internal/db/gm_metadata_recovery_gate_v1.proposal.sql\",\"up\":\"69173db00afcec00403b4edd475640faaaa3bc64\",\"down_path\":\"internal/db/gm_metadata_recovery_gate_v1_down.proposal.sql\",\"down\":\"27440c3a43efc73bad24f5f64b589e97c46b2421\"}],\"customer_service_roles\":[\"a13_customer_reader\",\"browser_session_runtime\",\"connector_audit\",\"connector_reader\",\"customer_budget_reader\",\"customer_strategy_requester\",\"ga4_customer_reader\",\"ga4_report_reader\",\"gm_customer_draft_reader\",\"gm_final_status_reader\",\"gm_readiness_reader\",\"oidc_challenge_runtime\",\"profile_reader\",\"queue_reviewer\",\"queue_runtime\",\"session_issuer\",\"session_resolver\",\"session_revoker\",\"snapshot_reader\"],\"separate_role_review\":[\"a01_derived_approver\",\"a01_derived_projector\",\"a01_derived_reader\",\"a01_hold_writer\",\"a01_plan_reader\",\"a01_promotion_writer\",\"a01_review_source_reader\",\"a01_source_approver\",\"a01_source_importer\",\"a01_source_reader\",\"a02_aggregate_approver\",\"a02_aggregate_importer\",\"a02_hold_writer\",\"a02_market_approver\",\"a02_market_importer\",\"a02_plan_reader\",\"a02_promotion_writer\",\"a02_source_reader\",\"a02a14_review_reader\",\"a13_consent_approver\",\"a13_hold_releaser\",\"a13_hold_writer\",\"a13_projection_writer\",\"a13_promotion_writer\",\"a14_aggregate_approver\",\"a14_aggregate_reader\",\"a14_history_approver\",\"a14_history_importer\",\"a14_history_reader\",\"a14_hold_writer\",\"a14_plan_approver\",\"a14_plan_reader\",\"a14_promotion_writer\",\"a14_worker_reader\",\"budget_reconciler\",\"customer_strategy_dispatcher\",\"customer_strategy_gm_custody_approver\",\"customer_strategy_gm_custody_reader\",\"customer_strategy_launch_reviewer\",\"customer_strategy_limit_admin\",\"customer_strategy_manifest_a02_gate\",\"customer_strategy_manifest_a13_gate\",\"customer_strategy_manifest_a13_owner\",\"customer_strategy_manifest_a14_gate\",\"customer_strategy_manifest_gate\",\"customer_strategy_starter\",\"ga4_report_approver\",\"ga4_report_writer\",\"gm_customer_draft_writer\",\"gm_display_approver\",\"gm_evidence_approver\",\"gm_final_review_writer\",\"gm_final_source_reader\",\"gm_hold_writer\",\"gm_input_reader\",\"gm_plan_owner_approver\",\"gm_plan_projector\",\"gm_plan_source_approver\",\"gm_promotion_writer\",\"owner_spend_approver\",\"production_grant_issuer\",\"production_provider_approver\",\"production_provider_revoker\",\"profile_approver\",\"profile_writer\",\"role_attempt_runtime\",\"role_hold_releaser\"],\"optional_customer_roles_closed\":[\"apple_customer_reader\",\"play_country_status_reader\"],\"customer_flag_review_target\":{\"SMARTON_RAILWAY_CUSTOMER_EDGE_ENABLE\":\"1\",\"SMARTON_RAILWAY_CUSTOMER_MTLS_ENABLE\":\"1\",\"SMARTON_DATABASE\":\"smarton\",\"SMARTON_ORIGIN\":\"https://smarton.4you-tech.com\",\"PORT\":\"8080\",\"SMARTON_PROVIDER_MODE\":\"local_chatgpt\",\"SMARTON_DELIVERY_AUTHORIZED\":\"0\",\"SMARTON_GA4_ENABLE\":\"0\",\"SMARTON_OIDC_ENABLE\":\"1\",\"SMARTON_PROFILE_ENABLE\":\"1\",\"SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1\":\"1\",\"SMARTON_PLAY_COUNTRY_STATUS_ENABLE\":\"0\",\"SMARTON_PLAY_COUNTRY_STATUS_READ_AUTHORIZED\":\"0\",\"SMARTON_APPLE_CUSTOMER_ENABLE\":\"0\",\"SMARTON_APPLE_CUSTOMER_READ_AUTHORIZED\":\"0\",\"SMARTON_GA4_CUSTOMER_ENABLE\":\"1\",\"SMARTON_GA4_CUSTOMER_READ_AUTHORIZED\":\"1\",\"SMARTON_A13_CUSTOMER_ENABLE\":\"1\",\"SMARTON_A13_CUSTOMER_READ_AUTHORIZED\":\"1\",\"SMARTON_GM_READINESS_ENABLE\":\"1\",\"SMARTON_GM_READINESS_READ_AUTHORIZED\":\"1\",\"SMARTON_GA4_EXTENDED_ENABLE\":\"1\",\"SMARTON_GA4_EXTENDED_READ_AUTHORIZED\":\"1\",\"SMARTON_GM_FINAL_STATUS_ENABLE\":\"1\",\"SMARTON_GM_FINAL_STATUS_READ_AUTHORIZED\":\"1\",\"SMARTON_GM_CUSTOMER_DRAFT_ENABLE\":\"1\",\"SMARTON_GM_CUSTOMER_DRAFT_READ_AUTHORIZED\":\"1\",\"SMARTON_CUSTOMER_BUDGET_READ_ENABLE\":\"1\",\"SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED\":\"1\",\"SMARTON_CUSTOMER_STRATEGY_REQUEST_ENABLE\":\"1\",\"SMARTON_CUSTOMER_STRATEGY_REQUEST_AUTHORIZED\":\"1\"},\"selected_source_artifacts\":[[\"deploy/smarton/railway-customer-mtls-entry.py\",\"c77195845dfee03f700bda825bad15d652afaaf3\"],[\"deploy/smarton/requirements.customer.txt\",\"5fe701f16fa7b8e4bd1370eb861caeaa4779af4e\"],[\"deploy/smarton/roles.py\",\"c46e1393682fd0ca047f5a1bcbc195c6cffb3437\"],[\"Dockerfile.railway-customer-mtls\",\"9ce5912938a2aeedfee0c94eabb61c85e2e4b478\"],[\"internal/connectors/ga4_extended_contract.py\",\"82560b892b30fd8b74dda348c8f845226a3f2d4b\"],[\"internal/connectors/ga4_extended.py\",\"15fa1ac58a7a3c1a0cfbcadb31afee160674d570\"],[\"internal/connectors/ga4_live.py\",\"a907f47b15a4c7df78ecd6741da560f47bc21835\"],[\"internal/db/002_snapshot_v1_up.sql\",\"0c6a5d4f9d6bbf8876a72ea7dc6bf519033095dc\"],[\"internal/db/003_snapshot_revocation_up.sql\",\"f2be51c18ea503c15510e6c37e23f068800fcf1e\"],[\"internal/db/004_snapshot_queue_up.sql\",\"18c7517b8087bcebf698dcdb472f578a2fb03b5a\"],[\"internal/db/005_customer_session_up.sql\",\"d4d0c42df21ac4fc5a61fa213f134c79907184c4\"],[\"internal/db/006_connector_aggregate_up.sql\",\"9de27d263a7a163be0c038519537591c7bc32781\"],[\"internal/db/007_budget_authority_up.sql\",\"4ef2a782c83935c69b8d04817cb4bbacc1b94796\"],[\"internal/db/008_oidc_challenge_up.sql\",\"78cc1511ba5539d04e8c66b487778c2ae4b41919\"],[\"internal/db/009_artifact_receipts_up.sql\",\"cc8b88d7d4c2ab7bc9f2fa98fe1457f1a594bffc\"],[\"internal/db/010_session_digest_revoke_up.sql\",\"e18255645f57a85743b3ac1b504a1349f8a59d4f\"],[\"internal/db/011_recovery_quarantine_up.sql\",\"897d2ec33acb1be1d760e85c9f249ceb3d29bf60\"],[\"internal/db/012_role_attempt_authority_up.sql\",\"cd5ad99c2b07107d301dcb3ce2f552d3a862433c\"],[\"internal/db/013_budget_read_authority_up.sql\",\"2434132f9fc45557f691de87eef16820d0a4cf24\"],[\"internal/db/014_production_provider_authority_up.sql\",\"876d1ce95a7d6a8a66825deb5205e38437e372d0\"],[\"internal/db/015_ga4_observation_up.sql\",\"fb5b2e259083a8ff1ff12ec125ae4aa63211f58a\"],[\"internal/db/016_browser_session_generation_up.sql\",\"2b1743dd4cc38de4d636aa2937cf2aacc85badd8\"],[\"internal/db/017_customer_api_vault_up.sql\",\"65314d92a0ab5a40f3eb777c9441c25ca2ac8d65\"],[\"internal/db/018_tenant_onboarding_up.sql\",\"eddf070168249ade188accacc6f653f897970735\"],[\"internal/db/019_profile_up.sql\",\"256642dc1c2f1759efd5b4aec904b58779600d0a\"],[\"internal/db/020_ga4_customer_up.sql\",\"3e42825b063a465e6b2f9b54a711e260880f6b46\"],[\"internal/db/021_a13_draft_projection.proposal.sql\",\"eb079527d97d744246f2ecd561b9b076c3322c31\"],[\"internal/db/022_a13_atomic_promotion.proposal.sql\",\"93d2e5a0779902ab67c345300de64f1c3778edbb\"],[\"internal/db/023_a13_preapproved_claim.proposal.sql\",\"23c441984e5090aca1dede040bdcd495c61819c3\"],[\"internal/db/024_a13_ga4_source_lineage.proposal.sql\",\"0ba364f3a448b82d03209d935f8212d039359001\"],[\"internal/db/a13_migration.py\",\"e460336ef8cdb4cbf3e3b0e693a2ac1c2f4a953a\"],[\"internal/db/a13_source_migration.py\",\"dd038cefbc1d95a063020fce3ad9a4be625bf244\"],[\"internal/db/ga4_customer_migration.py\",\"ba1a76c02a072b82ff51080a37f3ca13a73f0c06\"],[\"internal/db/migration_authority.py\",\"4a9a873ae4993432030a5801fb641d71551f39b8\"],[\"internal/db/profile_migration.py\",\"5fca670d909e0b92e22143582e624b49419718a7\"],[\"internal/runtime/customer_budget_reader.py\",\"e9467c963bc13158539789e2d93fcdd34677704d\"],[\"internal/runtime/customer_private_tls.py\",\"e2fabef803467cf16718dfb33cb53266555e6cf1\"],[\"internal/runtime/customer_strategy_dispatch.py\",\"ac06fab0d590eb61fe13cbae628e7973713df746\"],[\"internal/runtime/customer_strategy_request.py\",\"d3e99d684df8956838bec1f33c6d023018aba616\"],[\"internal/runtime/customer.py\",\"1785611e891b55e7ef5cd6b4caf74088afaa6b5f\"],[\"internal/runtime/ga4_customer_repository.py\",\"2886fbce72aebbe1f57726ba9dfde2b621e788e5\"],[\"internal/runtime/ga4_extended_customer_repository.py\",\"752ddfd94990b683c39cc99a2f63aa1c6d3397be\"],[\"internal/runtime/ga4_extended_launch.py\",\"a792be5cdbde8b43936d6f470f8f414d2b98b7ce\"],[\"internal/runtime/ga4_extended_repository.py\",\"d0c767be7200773a14ca6b3a1121518b90f62a6c\"],[\"internal/runtime/gm_commitment_broker_proposal.py\",\"a1623357648b562e4bbde72341f1b22339f3ab5c\"],[\"internal/runtime/gm_customer_draft_repository.py\",\"749cdebf0cca65e51d0f02cd51f3814ccea6188a\"],[\"internal/runtime/gm_metadata_peer_proposal.py\",\"d0159c01a807209d7331943f482deaaf56553539\"],[\"internal/runtime/gm_private_store_custody_proposal.py\",\"6021fa2a737ff54f396035e23d0b2158b720b8f5\"],[\"internal/runtime/gm_sql_metadata_peer_proposal.py\",\"319c925bc81e2728118e055016d031f3ac421b27\"],[\"internal/runtime/launch.py\",\"367c6e0a68a3daa6253c9c5768393bffa8b8b311\"],[\"internal/runtime/provider_transport_broker_proposal.py\",\"e3d2cccf431f4dcf8c930783d741d12bcc988157\"],[\"internal/runtime/public_oidc.py\",\"1266fa02099d4dd2cf7232c167482503ca8d7882\"],[\"internal/runtime/railway_customer_mtls_main.py\",\"1f65270fa71be536b6a16824de6af6b4334261dd\"],[\"internal/runtime/railway_mtls_closed_db.py\",\"c6bc6b4d00da45e8b9b2d5e9610a32ee604704f2\"],[\"internal/runtime/railway_mtls_customer.py\",\"14d80e6a1e6038164b472a48d690feda5b7ff634\"],[\"internal/runtime/railway_owner_ingress_081.py\",\"493bb6b2ae4f016671c3296be7404824dfe83bd0\"],[\"tests/gm_metadata_peer_proposal_test.py\",\"a31776c69b56e598f0893edba76b134586c2abb4\"],[\"tests/postgres/combined_adoption_harness.py\",\"c7d5ca8a1bec900ff0c782efe03f4478b2d42f98\"],[\"tests/postgres/customer_strategy_request_flow.py\",\"0eaf93a346bcecd6ba5e68fd5f9a930811ab74d8\"],[\"tests/postgres/full_chain_055_harness.py\",\"a85da5541b49223978039cc08c9aaa8a92ee644e\"],[\"tests/postgres/ga4_tls_harness.py\",\"a8a8b441bc93c9907a0da0b5c59df3601f01a03b\"],[\"tests/postgres/gm_accepted_display_flow.py\",\"80bfc0279c39dbcb25a17f8456f3bf9b9123473b\"],[\"tests/postgres/gm_customer_draft_067.py\",\"755dc984f5c67cb8a4dceb0c51dd6c9fada9f74c\"],[\"tests/postgres/gm_form2_current_probe.py\",\"f50dca979bd59313ea74e7f89d0765c00ff0516b\"],[\"tests/postgres/gm_full_proof_witness_probe.py\",\"b6835c5e85a5113c07d37fbcc0183ca68e406426\"],[\"tests/postgres/gm_full_source_parity_probe.py\",\"7eef1cbed31e48790e6fbfc3c8b0281e325fa992\"],[\"tests/postgres/gm_metadata_recovery_gate_case.py\",\"e56a470349cd95479f88764d1be9777115e191b9\"],[\"tests/postgres/gm_sql_peer_callback_probe.py\",\"80196df398828f3ac80a320d2e75cd8d2deaccc5\"],[\"tests/postgres/gm_sql_peer_ipc_supervisor.py\",\"e651e98bb226e72132780b43683151696d72b8a6\"],[\"tests/postgres/populated_restore_fixture_hook.py\",\"93bab43d390bd77a7eeab78738afe27a8742be5a\"],[\"tests/postgres/populated_restore_gate_fixture_hook.py\",\"ad891076d139956acd495b8b3725ee282a4e49eb\"],[\"tests/postgres/populated_restore_rehearsal.py\",\"5d9194671a5208fda5f9d9a80e6a67643eb201ce\"],[\"tests/postgres/signed_in_customer_flow.py\",\"e3d1a04cc290d5ae35cefbae846ea6bbb2e69078\"],[\"tests/unit/test_provider_transport_broker_proposal.py\",\"09fa6df06e56e1c1e72348ad8506768fcb043eeb\"],[\"tests/unit/test_railway_customer_package.py\",\"cc6919ec09e96c1915795fdf6716186f36074e5d\"],[\"web/customer/a13.mjs\",\"dceda29dc1181be8786bb469e533772895da9daf\"],[\"web/customer/api.mjs\",\"ff3df413353958ec8a491891a2e10f8d358dc0cc\"],[\"web/customer/ga4-extended.mjs\",\"f8c64e6ed53c2ee3992987e0bb49f6970d5cd9f3\"],[\"web/customer/ga4.mjs\",\"ab0d5168cb77189012c375f7b711637973a0782d\"],[\"web/customer/gm-customer-draft.mjs\",\"b47dca545a77b74839dec9610467bf25512a8da0\"],[\"web/customer/gm-final-status.mjs\",\"3d968a0b471eb51c7516e3ca7cc777fb09924126\"],[\"web/customer/gm-readiness.mjs\",\"8da75b6995ffc05d5dc8ab5d832c6674602485f4\"],[\"web/customer/index.html\",\"b0de841b5b7f26b1ddb24961833c3181ca46216e\"],[\"web/customer/locale.mjs\",\"387d293896ef32d1b4266f16b0be71834f6ef56a\"],[\"web/customer/main.mjs\",\"8a6f9cef12b8828ade3a0406b3a4bdf54255730a\"],[\"web/customer/panel.css\",\"92ffa978fd8d4af9b1801e78e419a6b6f32d3469\"],[\"web/customer/panel.mjs\",\"128de7829c9167b3a6d1290f247990472e810f68\"],[\"web/customer/profile.mjs\",\"719f5ef71f7fcb92f5481e38c0344136e65b7a88\"],[\"web/customer/strategy.mjs\",\"e9c1815eb263e269748f9030a24c24ec732539c2\"]],\"known_source_gaps\":[\"latest_populated_logical_restore_success_not_signed_production_restore_or_network_fence\",\"targeted_chromium_fixture_green_no_real_customer_login\",\"gm_full_source_profile_and_current_form2_witness_metadata_only_no_real_source_access\",\"gm_custody_lock_and_peer_metadata_only_no_real_storage_read_authority\",\"gm_broker_custody_not_enrolled_or_wired_to_real_identity\",\"independent_launch_observation_and_provider_transport_contract_do_not_authorize_send\",\"normal_manifest_provider_dispatch_and_presend_remain_denied\",\"separate_customer_service_real_oidc_private_pg_dns_and_customer_acceptance_not_proven_by_fixture\",\"real_ga4_production_data_and_paid_provider_not_proven_by_fixture\"],\"gate_groups\":{\"installation\":[\"canonical_review_explicitly_accepted\",\"all_ordered_proposals_and_current_additional_layers_verified_together\",\"exact_schema_and_acl_attested\",\"existing_records_preserved_and_populated_backup_restore_verified\",\"real_postgresql16_private_tls_verified\",\"dedicated_service_role_certificates_verified\",\"gm_accepted_display_principal_independently_enrolled\"],\"customer\":[\"separate_customer_service_approved_and_deployed\",\"old_owner_service_isolated_and_unchanged\",\"branded_dns_and_https_verified\",\"separate_customer_idp_approved\",\"exact_customer_callback_registered\",\"actual_customer_login_tr_and_en_verified\",\"actual_customer_tenant_isolation_and_logout_verified\",\"actual_customer_budget_current_usd_and_negative_scope_verified\",\"actual_customer_ga4_read_and_negative_scope_verified\",\"actual_customer_strategy_request_and_status_verified\",\"prior_approved_draft_preserved_during_pending_request\",\"owner_vault_provider_advertising_and_general_queue_routes_denied\"],\"external\":[\"real_ga4_production_stream_and_read_permission_verified\",\"real_paid_provider_credential_and_owner_budget_consent_verified\",\"gm_independent_source_projection_and_storage_read_authority_verified\",\"automatic_independently_approved_handover_verified\",\"provider_send_one_shot_safety_and_terminal_unknown_verified\",\"no_publishing_or_advertising_spend_verified\"]},\"scoped_test_evidence\":{\"empty_combined\":{\"checks\":387,\"run\":\"51773547845\",\"job\":\"160056404551\"},\"combined_recovery\":{\"checks\":459,\"run\":\"51773731149\",\"scope\":\"isolated actual PG16; no production activation\"},\"populated_restore\":{\"source_checks\":475,\"target_checks\":98,\"run\":\"51774202212\",\"job\":\"160058519417\",\"tables\":139,\"populated_tables\":36,\"rows\":705,\"fixture_roles\":124,\"target_write_denials\":48,\"production_restore\":false},\"display_targeted_restore\":{\"checks\":46,\"scope\":\"earlier exact synthetic accepted display raw result; wrapper red due count mismatch, not final strict result\"},\"targeted_browser\":{\"run\":\"51773671506\",\"job\":\"160056809374\",\"workflow\":\"30f8bb681fc056346bf62a4da34bf08272de0980\",\"approved_display_checks\":140,\"actual_chromium_TR_EN_mtls_checks\":203,\"distinct_request_checks\":239,\"failed\":0,\"provider_calls\":0,\"canonical_adopted\":false,\"real_customer_login\":false,\"scope\":\"actual disposable signed-in customer image, fixture identity only; strict wrapper SUCCESS\"}}}")
ORIGIN="https://smarton.4you-tech.com"
OWNER_ORIGIN="https://smarton-app-production.up.railway.app"
DB_HOST="smarton-db.railway.internal"
FIELDS=frozenset({"format_version","source","canonical","rehearsed_order",
  "additional_review_order","customer_roles","separate_roles","selected_source_artifacts",
  "flags","gates","origin","owner_origin","db_host","callback"})
ALL_GATES=frozenset(g for values in INVENTORY["gate_groups"].values() for g in values)

def _seq(group):
    # Order and down-file pins are part of the claim, not permission to install.
    return [[x["id"],x["up"],x.get("down")] for x in INVENTORY[group]]

def _compare(actual,expected,ordered):
    names=[x[0] if isinstance(x,list) else x for x in expected]
    if type(actual) is not list or len(actual)>1024:
        return {"missing":names,"extra_count":0,"duplicate_count":0,"order_mismatch":True,"malformed":True}
    # Compare fixed expected values without ever printing caller-supplied data.
    missing=[names[i] for i,x in enumerate(expected) if x not in actual]
    extras=sum(1 for x in actual if x not in expected)
    duplicates=len(actual)-len({json.dumps(x,sort_keys=True,allow_nan=False) for x in actual})
    return {"missing":missing,"extra_count":extras,"duplicate_count":duplicates,
            "order_mismatch":bool(ordered and not missing and not extras and not duplicates and actual!=expected),
            "malformed":False}

def _map_compare(actual,expected):
    if type(actual) is not dict:
        return {"missing":sorted(expected),"mismatched":[],"unknown_count":0,"malformed":True}
    return {"missing":sorted(set(expected)-set(actual)),
            "mismatched":sorted(k for k in expected.keys() & actual.keys() if type(actual[k]) is not type(expected[k]) or actual[k]!=expected[k]),
            "unknown_count":len(set(actual)-set(expected)),"malformed":False}

def _fixed():
    return {"status":"HOLD","production_ready":False,"claims_verified":False,
            "activation_authorized":False,"external_provider_calls":0,
            "known_source_gaps":INVENTORY["known_source_gaps"][:],
            "unverified_down_files":[x["id"] for group in ("rehearsed_order","additional_review_order")
                                      for x in INVENTORY[group] if "down" not in x]}

def assess(evidence):
    result=_fixed()
    if type(evidence) is not dict:
        return dict(result,reason="invalid_input")
    try:
        result.update({
          "unknown_field_count":len(set(evidence)-FIELDS),
          "source_matches":type(evidence.get("format_version")) is int and evidence["format_version"]==INVENTORY["format_version"] and evidence.get("source")==INVENTORY["source"],
          "host_matches":evidence.get("origin")==ORIGIN and evidence.get("owner_origin")==OWNER_ORIGIN and evidence.get("db_host")==DB_HOST and evidence.get("callback")==ORIGIN+"/oidc/callback",
          "canonical":_compare(evidence.get("canonical"),INVENTORY["canonical"],True),
          "rehearsed_order":_compare(evidence.get("rehearsed_order"),_seq("rehearsed_order"),True),
          "additional_review_order":_compare(evidence.get("additional_review_order"),_seq("additional_review_order"),True),
          "customer_roles":_compare(evidence.get("customer_roles"),INVENTORY["customer_service_roles"],False),
          "separate_roles":_compare(evidence.get("separate_roles"),INVENTORY["separate_role_review"],False),
          "selected_source_artifacts":_compare(evidence.get("selected_source_artifacts"),INVENTORY["selected_source_artifacts"],False),
          "flags":_map_compare(evidence.get("flags"),INVENTORY["customer_flag_review_target"]),
        })
        gates=evidence.get("gates")
        if type(gates) is not dict:gates={}
        result["unknown_gate_count"]=len(set(gates)-ALL_GATES)
        result["missing_claimed_gates"]={name:[g for g in group if gates.get(g) is not True]
                                           for name,group in INVENTORY["gate_groups"].items()}
        sections=("canonical","rehearsed_order","additional_review_order","customer_roles","separate_roles","selected_source_artifacts","flags")
        if (not result["unknown_field_count"] and not result["unknown_gate_count"] and result["source_matches"] and result["host_matches"]
            and not any(result["missing_claimed_gates"].values())
            and not any(any(result[k].values()) for k in sections)):
            result["status"]="REVIEW_REQUIRED"
        return result
    except (TypeError,ValueError,RecursionError):
        return dict(_fixed(),reason="invalid_input")

def expected_metadata():
    """Synthetic shape for local tests/review; never evidence for deployment."""
    return {"format_version":INVENTORY["format_version"],"source":INVENTORY["source"],
      "canonical":INVENTORY["canonical"][:],"rehearsed_order":_seq("rehearsed_order"),
      "additional_review_order":_seq("additional_review_order"),
      "customer_roles":INVENTORY["customer_service_roles"][:],
      "separate_roles":INVENTORY["separate_role_review"][:],
      "selected_source_artifacts":[x[:] for x in INVENTORY["selected_source_artifacts"]],
      "flags":dict(INVENTORY["customer_flag_review_target"]),
      "gates":dict.fromkeys(ALL_GATES,True),"origin":ORIGIN,"owner_origin":OWNER_ORIGIN,
      "db_host":DB_HOST,"callback":ORIGIN+"/oidc/callback"}

def _pins():
    entries=dict(INVENTORY["selected_source_artifacts"])
    for group in ("rehearsed_order","additional_review_order"):
        for row in INVENTORY[group]:
            entries[row["path"]]=row["up"]
            if "down" in row:entries[row["down_path"]]=row["down"]
    return entries

def check_checkout(root,entries=None):
    """Check only fixed public repository paths, no Git/DB/network/credentials."""
    root=Path(root).resolve()
    chosen=_pins() if entries is None else entries
    missing=[];mismatch=[]
    for name,pin in sorted(chosen.items()):
        rel=Path(name)
        try:
            if rel.is_absolute() or ".." in rel.parts or not rel.parts:
                raise ValueError()
            path=root
            for part in rel.parts:
                path=path/part
                if path.is_symlink():raise ValueError()
            if not path.is_file():raise FileNotFoundError()
            # Files are bounded source artifacts, never arbitrary large data.
            if path.stat().st_size>2_000_000:raise ValueError()
            raw=path.read_bytes()
            if hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+bytes([0])+raw).hexdigest()!=pin:
                mismatch.append(name)
        except FileNotFoundError:missing.append(name)
        except (OSError,ValueError):mismatch.append(name)
    # Only known inventory labels and counts are output.
    return {"status":"CHECKOUT_PINS_MATCH_ONLY" if not missing and not mismatch else "HOLD",
            "source":INVENTORY["source"],"checked":len(chosen),"missing":missing,
            "mismatched":mismatch,"production_ready":False,"activation_authorized":False}

def decode_claim(raw):
    if len(raw)>65536:raise ValueError("claim bounds")
    def no_dupes(pairs):
        obj=dict(pairs)
        if len(obj)!=len(pairs):raise ValueError("duplicate field")
        return obj
    def no_constant(_):raise ValueError("invalid number")
    return json.loads(raw,object_pairs_hook=no_dupes,parse_constant=no_constant)

def self_test():
    import unittest,tempfile
    class Checks(unittest.TestCase):
        def setUp(self):self.e=expected_metadata()
        def test_complete_never_ready(self):
            r=assess(self.e);self.assertEqual(r["status"],"REVIEW_REQUIRED")
            self.assertEqual((r["production_ready"],r["activation_authorized"],r["claims_verified"]),(False,False,False))
            self.assertIn("normal_manifest_provider_dispatch_and_presend_remain_denied",r["known_source_gaps"])
        def test_empty_holds(self):
            r=assess({});self.assertEqual(r["status"],"HOLD")
            self.assertEqual(len(r["canonical"]["missing"]),23)
            self.assertEqual(set(r["missing_claimed_gates"]),{"installation","customer","external"})
            self.assertTrue(all(r["missing_claimed_gates"].values()))
        def test_legacy_format_held(self):
            self.e.pop("format_version");self.assertFalse(assess(self.e)["source_matches"])
        def test_wrong_source(self):
            self.e["source"]="5e3f2981ad335bbc356679b70cabacee5fe1dc65";self.assertEqual(assess(self.e)["status"],"HOLD")
        def test_wrong_interleaved_order(self):
            self.e["rehearsed_order"][35:39]=self.e["rehearsed_order"][35:39][::-1]
            self.assertTrue(assess(self.e)["rehearsed_order"]["order_mismatch"])
        def test_missing_display_layer(self):
            self.e["rehearsed_order"]=[x for x in self.e["rehearsed_order"] if x[0]!="gm_accepted_display_v1"]
            self.assertIn("gm_accepted_display_v1",assess(self.e)["rehearsed_order"]["missing"])
        def test_extra_additional_layer(self):
            self.e["additional_review_order"].append(["unexpected","bad",None])
            self.assertEqual(assess(self.e)["additional_review_order"]["extra_count"],1)
        def test_wrong_down_pin(self):
            self.e["additional_review_order"][0][2]="different";self.assertEqual(assess(self.e)["status"],"HOLD")
        def test_wrong_source_artifact(self):
            self.e["selected_source_artifacts"][0][1]="different";self.assertEqual(assess(self.e)["selected_source_artifacts"]["extra_count"],1)
        def test_missing_budget_role(self):
            self.e["customer_roles"].remove("customer_budget_reader");self.assertIn("customer_budget_reader",assess(self.e)["customer_roles"]["missing"])
        def test_extra_provider_role(self):
            self.e["customer_roles"].append("vault_writer");self.assertEqual(assess(self.e)["customer_roles"]["extra_count"],1)
        def test_optional_apple_role_closed(self):
            self.e["customer_roles"].append("apple_customer_reader");self.assertEqual(assess(self.e)["status"],"HOLD")
        def test_separate_role_missing(self):
            self.e["separate_roles"].remove("gm_display_approver");self.assertIn("gm_display_approver",assess(self.e)["separate_roles"]["missing"])
        def test_role_order_irrelevant(self):
            self.e["customer_roles"].reverse();self.assertEqual(assess(self.e)["status"],"REVIEW_REQUIRED")
        def test_duplicates(self):
            self.e["canonical"].append(self.e["canonical"][0]);self.assertEqual(assess(self.e)["canonical"]["duplicate_count"],1)
        def test_owner_origin_rejected(self):
            self.e["origin"]=OWNER_ORIGIN;self.assertFalse(assess(self.e)["host_matches"])
        def test_wrong_callback(self):
            self.e["callback"]=OWNER_ORIGIN+"/oidc/callback";self.assertEqual(assess(self.e)["status"],"HOLD")
        def test_provider_in_customer_denied(self):
            self.e["flags"]["SMARTON_DELIVERY_AUTHORIZED"]="1";self.assertIn("SMARTON_DELIVERY_AUTHORIZED",assess(self.e)["flags"]["mismatched"])
        def test_request_without_display_denied(self):
            self.e["flags"]["SMARTON_GM_CUSTOMER_DRAFT_DISPLAY_V1"]="0";self.assertEqual(assess(self.e)["status"],"HOLD")
        def test_budget_read_flag_pair(self):
            self.e["flags"]["SMARTON_CUSTOMER_BUDGET_READ_AUTHORIZED"]="0";self.assertEqual(assess(self.e)["status"],"HOLD")
        def test_external_claims_not_substitutable(self):
            self.e["gates"]["automatic_independently_approved_handover_verified"]=False
            r=assess(self.e);self.assertIn("automatic_independently_approved_handover_verified",r["missing_claimed_gates"]["external"])
            self.assertEqual(r["missing_claimed_gates"]["customer"],[])
        def test_claimed_fixture_not_real_customer(self):
            self.e["gates"]["actual_customer_login_tr_and_en_verified"]=1
            self.assertIn("actual_customer_login_tr_and_en_verified",assess(self.e)["missing_claimed_gates"]["customer"])
        def test_unknown_never_echoed(self):
            self.e["secret-example"]="credential-demo";self.e["flags"]["secret-demo"]="sensitive-value"
            r=assess(self.e);self.assertNotIn("secret-example",json.dumps(r));self.assertNotIn("sensitive-value",json.dumps(r));self.assertEqual(r["status"],"HOLD")
        def test_rollback_gap(self):
            self.assertIn("043_shared_role_authority_union",assess(self.e)["unverified_down_files"])
        def test_decode_duplicate(self):
            with self.assertRaises(ValueError):decode_claim(b'{"source":"a","source":"b"}')
        def test_decode_oversized(self):
            with self.assertRaises(ValueError):decode_claim(b"x"*65537)
        def test_decode_nonfinite(self):
            with self.assertRaises(ValueError):decode_claim(b'{"source":NaN}')
        def test_checkout_known_files_only(self):
            with tempfile.TemporaryDirectory() as td:
                root=Path(td);p=root/"expected";raw=b"test";p.write_bytes(raw)
                pin=hashlib.sha1(b"blob 4"+bytes([0])+raw).hexdigest()
                r=check_checkout(root,{"expected":pin});self.assertEqual(r["status"],"CHECKOUT_PINS_MATCH_ONLY");self.assertFalse(r["production_ready"])
                p.write_bytes(b"changed");self.assertEqual(check_checkout(root,{"expected":pin})["mismatched"],["expected"])
                p.unlink();self.assertEqual(check_checkout(root,{"expected":pin})["missing"],["expected"])
        def test_checkout_symlink_never_read(self):
            with tempfile.TemporaryDirectory() as td:
                root=Path(td);(root/"target").write_bytes(b"test");(root/"expected").symlink_to(root/"target")
                self.assertEqual(check_checkout(root,{"expected":"x"})["mismatched"],["expected"])
        def test_checkout_exact_snapshot(self):
            r=check_checkout(Path(__file__).resolve().parents[1])
            self.assertEqual(r["status"],"CHECKOUT_PINS_MATCH_ONLY",r)
            self.assertGreater(r["checked"],100)
        def test_service_roles_disjoint(self):
            self.assertFalse(set(INVENTORY["customer_service_roles"])&set(INVENTORY["separate_role_review"]))
            self.assertFalse(set(INVENTORY["customer_service_roles"])&set(INVENTORY["optional_customer_roles_closed"]))
    return unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Checks)).wasSuccessful()

if __name__=="__main__":
    if sys.argv[1:]==["--inventory"]:
        print(json.dumps(INVENTORY,indent=2))
    elif sys.argv[1:]==["--self-test"]:
        raise SystemExit(0 if self_test() else 1)
    elif sys.argv[1:]==["--check-checkout"]:
        result=check_checkout(Path(__file__).resolve().parents[1])
        print(json.dumps(result,sort_keys=True))
        raise SystemExit(0 if result["status"]=="CHECKOUT_PINS_MATCH_ONLY" else 2)
    elif not sys.argv[1:]:
        try:print(json.dumps(assess(decode_claim(sys.stdin.buffer.read(65537))),sort_keys=True))
        except Exception:print(json.dumps(dict(_fixed(),reason="invalid_input"),sort_keys=True))
        # Never return exit success from a claimed-evidence assessment.
        raise SystemExit(2)
    else:
        raise SystemExit(2)
