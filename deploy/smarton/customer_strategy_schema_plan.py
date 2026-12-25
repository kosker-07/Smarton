"""Review-only strategy schema preparation inventory.

No DB connection or runtime role activation. Each exact SQL file is pinned in the
order exercised by the isolated combined fixtures. Only a fresh prospective
profile may use this plan; 021--024 precede *all* business overlays. Keep new
authority logins dormant (no password and no CONNECT) pending distinct approval
and mTLS/peer provisioning. Never point this at the current v4/v5 volume.
"""
from hashlib import sha256
from pathlib import Path
from internal.runtime.railway_customer_db_params import CUSTOMER_ROLES

A13_DEFERRED = frozenset(("a13_customer_reader","a13_projection_writer","a13_promotion_writer"))
# The original customer bootstrap omitted this deferral; 021 creates all three.
PRE_CANONICAL_CUSTOMER_ROLES = CUSTOMER_ROLES - {"a13_customer_reader","profile_reader","ga4_customer_reader"}
# Additional isolated strategy roles required by the reviewed SQL; all dormant.
STRATEGY_ROLES = frozenset((
    "a01_derived_approver","a01_derived_projector","a01_derived_reader","a01_hold_writer",
    "a01_plan_reader","a01_promotion_writer","a01_review_source_reader","a01_source_approver",
    "a01_source_importer","a01_source_reader","a02_aggregate_approver","a02_aggregate_importer",
    "a02_hold_writer","a02_market_approver","a02_market_importer","a02_plan_reader",
    "a02_promotion_writer","a02_source_reader","a14_aggregate_approver","a14_aggregate_reader",
    "a14_history_approver","a14_history_importer","a14_history_reader","a14_hold_writer",
    "a14_plan_approver","a14_plan_reader","a14_promotion_writer","a14_worker_reader",
    "gm_evidence_approver","gm_hold_writer","gm_input_reader","gm_readiness_reader",
    "a02a14_review_reader","gm_promotion_writer","a13_consent_approver","a13_hold_writer",
    "a13_hold_releaser","role_hold_releaser","gm_final_review_writer","gm_final_status_reader",
    "gm_final_source_reader","gm_customer_draft_writer","gm_customer_draft_reader",
    "customer_strategy_requester","customer_strategy_limit_admin","customer_strategy_dispatcher",
    "customer_strategy_starter","customer_strategy_manifest_gate","ga4_report_approver",
    "ga4_report_writer","ga4_report_reader","customer_strategy_manifest_a02_gate",
    "customer_strategy_manifest_a13_owner","customer_strategy_manifest_a13_gate",
    "customer_strategy_manifest_a14_gate","customer_budget_reader","gm_display_approver",
)) - CUSTOMER_ROLES
ZERO_PARAMETER_LOGGING = frozenset(("a01_source_importer","a01_derived_projector",
   "a02_aggregate_importer","a02_market_importer","a14_history_importer","gm_promotion_writer",
   "gm_customer_draft_writer","a13_projection_writer"))
ROOT=Path(__file__).resolve().parents[2]
# (file, sha256, required session_user). This is source identity, not a migration ledger.
STAGES = (
    ("025_gm_evidence_readiness.proposal.sql","89a8720739ae79e9747fbe5144397f16efcbeda438737b9a89296db2b1fcd0b6","smarton_admin"),
    ("026_a13_validated_aggregates.proposal.sql","c595962740cd5ecb66de2d59773443c62d69ccb7d55736bf82138254c3408845","smarton_admin"),
    ("027_a01_public_evidence_intake.proposal.sql","f2736687edab3c04d6ec6a9541aba5a6dbd89bccd33b47b1f99cc950e31bd4ee","smarton_admin"),
    ("028_gm_input_binding.proposal.sql","1dea7cad8c59dceb2142d1f70bd08d7b9b8a6620d8096ea8597ca49d27d61be4","smarton_admin"),
    ("029_gm_evidence_hardening.proposal.sql","e592d01c5f15b929ac977d089159c76704dd50cefef131d9d0c22980a980768b","smarton_admin"),
    ("030_a01_source_fenced_worker.proposal.sql","0830b1fc8a7f9029ea64b390a384ec2267a18d8df3d672b161fd59566a5ac890","smarton_admin"),
    ("031_a01_public_derived_projection.proposal.sql","53114969dca94d12095632e169cf1d585b1e844dddf02e9fe23e353caa181a87","smarton_admin"),
    ("032_gm_scoped_preclaim_proof.proposal.sql","d194a93b1e168aca472dc63a2d5b7cfe3b404859356250aea89f0bb3eedd8d97","smarton_admin"),
    ("033_a02_typed_source_intake.proposal.sql","589a4cfca5cdab2ffcd8245b2a7474e1b6a6280b391effa55f3eba283cc87e08","smarton_admin"),
    ("034_a14_historical_evidence.proposal.sql","190a10aa787ec1c7227e17591cd2260fa436a6b3a0afe0d911e43ff4949ae96a","smarton_admin"),
    ("035_a01_atomic_hold.proposal.sql","4ce735953df1091a3e82f79a157dad12d638e503606c58bfaefc1b77bbc5b0a3","smarton_admin"),
    ("037_a02_source_fenced_worker.proposal.sql","f0f02b465d44620722580faaab8d45e942364b70acdc78c5c1810382c1613218","smarton_admin"),
    ("038_a14_exact_source_worker.proposal.sql","a8f6af10ca51c30448b2b1bba2dca89fe051abf1307a658c22635f43e33adc24","smarton_admin"),
    ("039_gm_atomic_hold.proposal.sql","d8ab9a79c4e60513f7648d09034bb53d4b64a49397b1258ceb2d553cb29b3c7d","smarton_admin"),
    ("041_a02_atomic_hold.proposal.sql","be34f958d043c301145dc8c458da2657eaee72da257744eb69c7f5092c6703cc","smarton_admin"),
    ("043_shared_role_authority_union.proposal.sql","629901c736ce1eaf1b5dbf64fe14f29e05cf88fd0641a6306286856dd3429c8c","smarton_admin"),
    ("042_a02_review_sources.proposal.sql","7ce6ccb7b78acc6de2cf379bee316d730d21e5c3752ccf7e515a1d11dadefd4a","smarton_admin"),
    ("042_a14_review_sources.proposal.sql","00712188d05c791c6d46c5d095b66d1e09889e977f222e66501fcf68f9cc2843","smarton_admin"),
    ("042_a02_a14_review_lineage.proposal.sql","dfa73fa05d4e48a4053e3455d705a689dc451bbca010ab9ff604a99c42dcd4f1","smarton_admin"),
    ("044_gm_exact_worker.proposal.sql","f92bb968dcc676acecccd5305726ba93dfe948b236e64b25701537c28485bbf2","smarton_admin"),
    ("044_gm_shared_union.integration.sql","061be765a670476db07a7c6e8c4de817b7af265518979f0ed60dc508a8c0035d","smarton_admin"),
    ("048_gm_strict_predecessor_gate.proposal.sql","3fd59d09161a577fc8441866e3572fe9e577d3d157e1898966925d4e975026fa","smarton_admin"),
    ("gm_review_rows_once_v1.proposal.sql","d413614cf5b7f3e8b07e8639c8ed7b51561da6e3111135180bde7b6ac89e3f87","smarton_admin"),
    ("gm_deepseek_union_v1.proposal.sql","88fb6e88152de14d22798db2257af21db8cf0959e015b83447062ae35d7ac404","smarton_admin"),
    ("gm_timezone_lookup_v1.proposal.sql","375ecea87b062bff87e3e714ff562e2a1b600a153cde19acbec6e21ef72374dc","snapshot_owner"),
    ("role_deepseek_v1.proposal.sql","93259b2e5ffcb7215d4b84dacf4761c58aacfb9e85e1235d8a0339054a4a27ed","smarton_admin"),
    ("a13_consent_hold_v1.proposal.sql","5a4d9a30ca58999d027def930caaedfe3de4cadeb6d4787164ee48c3ed0b5b2d","smarton_admin"),
    ("051_gm_final_review.proposal.sql","b67cc09208c3f4505f5905badbcd50f95c04813e56d24ffa46af266fcb355e64","smarton_admin"),
    ("054_gm_final_customer_status.proposal.sql","d94a1ca301f1de3e3c2be6171ad2830223894818ad9ed59207c742b8d4d2f030","smarton_admin"),
    ("059_gm_review_source_role.proposal.sql","4ca9ffac8856ce73491dd76325f4a0a7df2c6df07fc98dc775f2d1fb6542fa89","smarton_admin"),
    ("067_gm_customer_draft.proposal.sql","ccfd0dcc76bd836166a7f4c3778eced288b61f652eb4ae2525a013dd0cded0e7","smarton_admin"),
    ("gm_deepseek_final_review_v1.proposal.sql","dc382391da7dff6686c0633767a134c1b1b725eec113004acce800b120b0d14a","smarton_admin"),
    ("role_deepseek_final_v1.proposal.sql","33a841446802bf028fec7f3ef2ffcdde5cdc6af4b4d6ea957a3b49e7d15c70b2","smarton_admin"),
    ("customer_strategy_request_v1.proposal.sql","017bd5bd8a8be5fd0fe0445db7671494e559d350b5daeb81ed4d29808900b00f","smarton_admin"),
    ("customer_strategy_dispatch_v1.proposal.sql","ec0fad31e4a32b0bcbd5c665beb2279c20fc4cb197d6b9d1f8761eaab49707f9","smarton_admin"),
    ("customer_strategy_manifest_v1.proposal.sql","ccf997d873e7eea62f510dd7d01c0991d6cadfc569780a5df30f1a9b5a552222","smarton_admin"),
    ("customer_strategy_manifest_a01_derivation.proposal.sql","9078efa135014dda49f032f975af5fdad35c0b4f15c8a9538e943058c5c1f93d","smarton_admin"),
    ("046_ga4_extended_reports.proposal.sql","13243131aa5962bcc9104fd59c3ba69180e27207b88a260dcc444b900cb4a45b","smarton_admin"),
    ("ga4_answer_stream_v1.proposal.sql","5cbb6b80bf4a0b2649ede8637d1eefd6e7caa29241b40a841e3459278eda99c1","smarton_admin"),
    ("ga4_setup_proof_v1.proposal.sql","3003082f504ff9000d66712768009d823c5aa12c36457d9b8b70748884898c07","smarton_admin"),
    ("ga4_report_proof_v1.proposal.sql","0e59bd1ee1abb0609e49bea24fd92e09093568d3c01890da1f544a1156f22f09","smarton_admin"),
    ("customer_strategy_manifest_a02_derivation.proposal.sql","91dab0c4cfcf9a8591de17b19c6ebc1977daf4ef26f51cf024c9e915bd0a34c2","smarton_admin"),
    ("customer_strategy_manifest_a13_derivation.proposal.sql","a70d83928de33e696e9aa459a922e65d75365beec7cc9e12e737d0df939a2130","smarton_admin"),
    ("customer_strategy_manifest_a14_hold_bridge.proposal.sql","05ddce5dbfa24272e5c7d1c0375950e08c3f13b81927dff4c7a96d8bc3a0fb13","smarton_admin"),
    ("customer_strategy_manifest_a14_form2.proposal.sql","2110dcc0ed5756ed93e8e36bb6b4ba1f788abd58169bbd29c802ac567886d4f2","smarton_admin"),
    ("customer_strategy_manifest_a14_derivation.proposal.sql","6810c23cabbd6de57c5b7b7279bb3b0e7c688a9f4e45c38aa6be29ae2d93676d","smarton_admin"),
    ("customer_budget_read_v1.proposal.sql","3bbfbf0fb7de016c85a769fd0771c848025776b2cb108431877f7f0afee32e4f","smarton_admin"),
    ("gm_accepted_display_v1.proposal.sql","3ca31c4c23baa95c2a6a8bbe2b1ed0a22aa5b3283e090b4ec454fa2723ff1870","smarton_admin"),
    ("customer_strategy_manifest_a01_runtime.proposal.sql","70980f2ddfe35d49f4e65ab7a0c4393a6196a03744a098dc072fab35d182b004","smarton_admin"),
    ("customer_strategy_manifest_a02_runtime.proposal.sql","5956251d69957dc7aa093235ff12202d5de5e794ef5ad53052ea2a08237249f2","smarton_admin"),
    ("customer_strategy_manifest_a13_runtime.proposal.sql","5c09c9989a6ea7a65fbf6ab61ef59c18f359fd62bf4b2d2237ebb1cdc411c425","smarton_admin"),
    ("customer_strategy_manifest_transport_deny.proposal.sql","16ea38753c6243937766139febb30b00924b47b0638422661ec58f6406138b02","smarton_admin"),
)

def source_inventory(root=ROOT):
    seen=set()
    out=[]
    for filename,pin,actor in STAGES:
        if filename in seen or actor not in ("smarton_admin","snapshot_owner"):
            raise ValueError("strategy-schema-plan")
        seen.add(filename)
        raw=(Path(root)/"internal/db"/filename).read_bytes()
        if sha256(raw).hexdigest()!=pin:
            raise ValueError("strategy-schema-source-drift")
        text=raw.decode("utf-8")
        out.append((filename,pin,actor,text))
    return tuple(out)
