"""Synthetic unit only: deterministic bounded review intent, never authority."""
from hashlib import sha256
import json
import unittest
from internal.runtime.current115_a01_metadata_review_intent import (
    MetadataReviewIntent,prepare_review_intent,PLAN,SCOPE,REVIEW_PROFILE,PURPOSE,NATIVE_PURPOSE,
)
NOW=1700000000
def h(v):return sha256(v.encode("ascii")).hexdigest()

def fixture():
    request="a"*48
    return dict(tenant_id="tenant-a",subject="customer-a",request_key=request,
        job_id=h("customer-strategy-stage-1|"+request+"|A01")[:48],stage="A01",
        worker_actor="worker-a",generation=1,attempt_id="b"*32,attempt_state="PRESEND",
        manifest_sha=h("manifest"),launch_sha=h("launch"),plan_sha=h("plan"),source_sha=h("source"),
        request_sha=h("request"),payload_sha=h("payload"),configuration_sha=h("configuration"),
        owner_actor="owner-a",operator_actor="operator-a",launch_reviewer_actor="reviewer-a",configuration_reviewer_actor="reviewer-config",
        proposed_metadata_reviewer_actor="reviewer-b",proposed_broker_actor="broker-a",
        reservation_id="reservation-a",reservation_generation=1,hold_commitment_sha=h("hold"),
        credential_ref_commitment_sha=h("credential-reference-only"),credential_generation=1,held_amount_minor=1,reserved_microusd=10000,
        hold_commitment_version="smarton-a01-metadata-hold-v2",reference_commitment_version="smarton-a01-metadata-ref-v2",
        owner_review_until=NOW+60,launch_review_until=NOW+45,lease_until=NOW+45,
        hold_until=NOW+50,requested_review_until=NOW+30,
        profile_scope=SCOPE,profile_plan_sha=PLAN,profile_journal_sha=h("journal"),
        profile_cluster_identifier="12345678901234567890",native_request_sha=h(request),
        native_approval_sha=h("native-approval"),native_approval_purpose=NATIVE_PURPOSE,native_approval_until=NOW+80,
        scratch_identity_commitment_sha=h("scratch-identity"),review_profile=REVIEW_PROFILE,broker_binding_present=False,actual_broker_epoch=None,
        launch_observed=True,budget_state="HELD",fixture_only=True)

class MetadataReviewIntentTests(unittest.TestCase):
    def test_exact_review_intent_is_not_authority(self):
        v=fixture()
        out=prepare_review_intent(v,now=NOW)
        self.assertIs(type(out),MetadataReviewIntent)
        self.assertEqual(out.status,"HOLD_METADATA_ENROLLMENT_NOT_IMPLEMENTED")
        self.assertIsNone(out.broker_epoch)
        self.assertFalse(out.binding_created)
        self.assertFalse(out.execution_authorized)
        self.assertEqual(json.loads(out.canonical_record),{"purpose":PURPOSE,"intent":v})
        self.assertEqual(sha256(out.canonical_record).hexdigest(),out.commitment_sha256)
        self.assertEqual(out,prepare_review_intent(dict(reversed(list(v.items()))),now=NOW))
        self.assertNotIn("customer-a",repr(out))
    def test_no_epoch_transport_credential_payload_or_extra_override(self):
        for key,value in (("epoch",1),("transport_url","https://example.test"),
                          ("api_key","not-a-key"),("payload_bytes","not-allowed"),
                          ("credential_ref","raw-reference"),("send_authorized",True)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                prepare_review_intent(dict(fixture(),**{key:value}),now=NOW)
        for field,val in (("actual_broker_epoch",1),("broker_binding_present",True),
                          ("fixture_only",False),("generation",True),("reservation_generation",2),
                          ("stage","GM"),("attempt_state","CLAIMED"),("launch_observed",False),
                          ("budget_state","SETTLED"),("profile_plan_sha","a"*64),("native_approval_purpose","SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_V1")):
            with self.subTest(field=field),self.assertRaises(ValueError):
                prepare_review_intent(dict(fixture(),**{field:val}),now=NOW)
    def test_owner_operator_launch_proposal_actors_distinct(self):
        v=fixture()
        for a,b in (("proposed_broker_actor","worker_actor"),("proposed_metadata_reviewer_actor","launch_reviewer_actor"),
                    ("owner_actor","operator_actor"),("launch_reviewer_actor","subject"),
                    ("proposed_broker_actor","proposed_metadata_reviewer_actor")):
            with self.subTest(a=a,b=b),self.assertRaises(ValueError):
                prepare_review_intent(dict(v,**{a:v[b]}),now=NOW)
    def test_exact_json_scalar_types_match_sql(self):
        for field,value in (("request_key",123456789012345678901234567890123456789012345678),("job_id",123456789012345678901234567890123456789012345678),
            ("attempt_id",12345678901234567890123456789012),("profile_cluster_identifier",12345678901234567890),
            ("credential_generation",10**12),("owner_review_until",10**12),("held_amount_minor",True),("reserved_microusd",9999),("hold_commitment_version","unknown")):
            with self.subTest(field=field),self.assertRaises(ValueError):prepare_review_intent(dict(fixture(),**{field:value}),now=NOW)
    def test_scope_mapping_and_current_bounds(self):
        v=fixture()
        for key,val in (("request_key","c"*48),("job_id","c"*48),("native_request_sha","d"*64),
                        ("requested_review_until",NOW+46),("launch_review_until",NOW+29),
                        ("lease_until",NOW+29),("hold_until",NOW+29),("owner_review_until",NOW+29),("native_approval_until",NOW+29)):
            with self.subTest(key=key),self.assertRaises(ValueError):
                prepare_review_intent(dict(v,**{key:val}),now=NOW)
        with self.assertRaises(ValueError):prepare_review_intent(v,now=NOW+30)
        # No database verification occurs here: a different syntactically valid
        # tenant or commitment creates a DIFFERENT HOLD intent, never enrollment.
        baseline=prepare_review_intent(v,now=NOW)
        for key,val in (("tenant_id","tenant-b"),("manifest_sha",h("other manifest")),("launch_sha",h("other launch")),("native_approval_sha",h("different native approval")),("scratch_identity_commitment_sha",h("different scratch"))):
            out=prepare_review_intent(dict(v,**{key:val}),now=NOW)
            self.assertNotEqual(out.commitment_sha256,baseline.commitment_sha256)
            self.assertFalse(out.execution_authorized)
if __name__=="__main__":unittest.main()
