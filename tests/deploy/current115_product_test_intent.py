"""Only disposable product-test intent encoding, not approval or evidence.

Trusted independent operator MUST reconstruct actual locked canonical context
and bind approved test environment/reviewer policy before signing. This pure
encoding is distinct from both old reviewer fixture and normal product
intent. Neither parser accepts it. No provider/enrollment/identity authority.
"""
from dataclasses import dataclass
from hashlib import sha256
import json,re
from internal.runtime.current115_a01_metadata_review_intent import (
 FIELDS as BASE_FIELDS,DIGESTS as BASE_DIGESTS,LABELS,TIMES,SCOPE,PLAN,
)
from tests.deploy.current115_product_test_profile_compiler import (
 TEST_PROFILE,TEST_INTENT_PURPOSE,TEST_NATIVE_PURPOSE,
)
FIELDS=BASE_FIELDS|frozenset(("product_environment_sha","product_identity_policy_sha","run_policy_version","limit_version"))
DIGESTS=BASE_DIGESTS|frozenset(("product_environment_sha","product_identity_policy_sha"))
def need(ok):
    if ok is not True:raise ValueError("product-test intent unavailable")
def hexn(v,n):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+"}",v) is not None

@dataclass(frozen=True,slots=True,repr=False)
class ProductTestIntent:
    canonical_record:bytes
    commitment_sha256:str
    status:str="HOLD_DISPOSABLE_PRODUCT_TEST_ONLY"
    execution_authorized:bool=False
    receipt_verified:bool=False

def prepare_product_test_intent(observed,*,expected_test_environment_sha,expected_test_policy_sha,now):
    need(type(observed) is dict and set(observed)==FIELDS and type(now) is int and now>0)
    v=dict(observed)
    need((v["stage"],v["review_profile"],v["profile_scope"],v["profile_plan_sha"],v["native_approval_purpose"])==
         ("A01",TEST_PROFILE,SCOPE,PLAN,TEST_NATIVE_PURPOSE))
    need(all(hexn(v[k],64) for k in DIGESTS))
    need(hexn(expected_test_environment_sha,64) and hexn(expected_test_policy_sha,64))
    need(v["product_environment_sha"]==v["scratch_identity_commitment_sha"]==expected_test_environment_sha and v["product_identity_policy_sha"]==expected_test_policy_sha)
    need(all(type(v[k]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}",v[k]) is not None for k in LABELS))
    need(hexn(v["request_key"],48) and hexn(v["job_id"],48) and hexn(v["attempt_id"],32))
    need(v["native_request_sha"]==sha256(v["request_key"].encode("ascii")).hexdigest())
    need(v["job_id"]==sha256(("customer-strategy-stage-1|"+v["request_key"]+"|A01").encode("ascii")).hexdigest()[:48])
    need(type(v["generation"]) is int and v["generation"]==1 and type(v["reservation_generation"]) is int and v["reservation_generation"]==1)
    need(type(v["credential_generation"]) is int and 1<=v["credential_generation"]<=999999999999)
    need(all(type(v[k]) is int and 1<=v[k]<=2147483647 for k in ("run_policy_version","limit_version")))
    need(type(v["held_amount_minor"]) is int and 1<=v["held_amount_minor"]<=100000000 and type(v["reserved_microusd"]) is int and v["reserved_microusd"]==v["held_amount_minor"]*10000)
    need(v["hold_commitment_version"]=="smarton-a01-metadata-hold-v2" and v["reference_commitment_version"]=="smarton-a01-metadata-ref-v2")
    need(v["attempt_state"]=="PRESEND" and v["launch_observed"] is True and v["budget_state"]=="HELD")
    need(v["broker_binding_present"] is False and v["actual_broker_epoch"] is None and v["fixture_only"] is True)
    need(type(v["profile_cluster_identifier"]) is str and re.fullmatch(r"[0-9]{19,20}",v["profile_cluster_identifier"]) is not None)
    actors=("subject","worker_actor","owner_actor","operator_actor","launch_reviewer_actor","configuration_reviewer_actor","proposed_metadata_reviewer_actor","proposed_broker_actor")
    need(len({v[k] for k in actors})==len(actors))
    need(all(type(v[k]) is int and 1<=v[k]<=999999999999 for k in TIMES))
    need(now<v["requested_review_until"]<=min(v[k] for k in TIMES))
    raw=json.dumps({"purpose":TEST_INTENT_PURPOSE,"intent":v},sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return ProductTestIntent(raw,sha256(raw).hexdigest())
