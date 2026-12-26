"""Compile review-only disposable product-test SQL variants, never install.

Separate product test namespace/policy. Exact sources and literal changes
only; no production/fixture file is edited and no role or grant is issued.
The new product step-up gates remain hard FALSE pending independently
reviewed transaction-time canonical read authority. Old receipt RPC in the
generated test variant is explicitly disabled. No actual test activation.
"""
from hashlib import sha1
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
TEST_PROFILE="current115-product-a01-metadata-test-v1"
TEST_INTENT_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_METADATA_INTENT_V1"
TEST_NATIVE_PURPOSE="SMARTON_CURRENT115_PRODUCT_CALLBACK_TEST_DISPOSABLE_V1"
TEST_SCOPE_PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_REVIEW_SCOPE_V1"
TEST_SCOPE_SCHEMA="current115_product_test_scope_v1"
TEST_AUDIENCE="smarton-product-metadata-review-test-v1"
REVIEWED_TEST_COMPILER_ACTIVATION_PINS=()
OWNER="internal/db/current115_metadata_owner_decision_v1.proposal.sql"
ADMISSION="internal/db/current115_metadata_admission_v1.proposal.sql"
UI="internal/db/current115_metadata_ui_v1.proposal.sql"
STEPUP="internal/db/current115_product_stepup_transaction_v1.proposal.sql"
SCOPE="internal/db/current115_metadata_review_scope_sandbox_v1.proposal.sql"
SOURCES={
 OWNER:"262c8f288acafeae591587c42e28ee3762d96450",
 ADMISSION:"d0b0e8e9673226f2c59251506a682e5152c60b75",
 UI:"f53a76bee52efc23fe97ccec24215def25520b2c",
 STEPUP:"c783d1a214a38f12d31f29d3da1c5134c1293a2b",
 SCOPE:"f194a8b36907ea3e5944fdc45df6e9fafb8c8d42",
}
def need(ok):
    if ok is not True:raise ValueError("product-test source boundary unavailable")
def exact(path):
    raw=(ROOT/path).read_bytes()
    need(sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==SOURCES[path])
    return raw.decode("utf-8")
def replace(source,old,new,count=1):
    need(source.count(old)==count)
    return source.replace(old,new)
def _body(source,start,end,transform):
    need(source.count(start)==source.count(end)==1)
    a=source.index(start);b=source.index(end,a);need(a<b)
    return source[:a]+transform(source[a:b])+source[b:]

def _admission(source):
    def parser(v):
        v=replace(v,"SMARTON_CURRENT115_A01_METADATA_REVIEW_INTENT_V1",TEST_INTENT_PURPOSE)
        v=replace(v,"current115-a01-owner-only-review",TEST_PROFILE)
        v=replace(v,"SMARTON_CURRENT115_NATIVE_A01_METADATA_REVIEW_DISPOSABLE_V1",TEST_NATIVE_PURPOSE)
        v=replace(v,"<>51","<>55",2)
        v=replace(v,"'launch_observed','budget_state','fixture_only'])","'launch_observed','budget_state','fixture_only','product_environment_sha','product_identity_policy_sha','run_policy_version','limit_version'])")
        v=replace(v,"'native_approval_sha','scratch_identity_commitment_sha'] LOOP","'native_approval_sha','scratch_identity_commitment_sha','product_environment_sha','product_identity_policy_sha'] LOOP")
        v=replace(v,"'generation','reservation_generation','credential_generation']) LOOP","'generation','reservation_generation','credential_generation','run_policy_version','limit_version']) LOOP")
        v=replace(v," OR v->'generation' IS DISTINCT FROM '1'::jsonb"," OR (v->>'run_policy_version')::bigint>2147483647 OR (v->>'limit_version')::bigint>2147483647\n OR v->'generation' IS DISTINCT FROM '1'::jsonb")
        return v
    source=_body(source,"CREATE FUNCTION current115_metadata_admission_v1.parse_intent","CREATE FUNCTION current115_metadata_admission_v1.owner_current",parser)
    # Actual canonical policy/version fields come from the same signed
    # manifest read by the original runtime collector. No caller values.
    source=replace(source,"'launch_sha',encode(sha256(convert_to(to_jsonb(l)::text,'UTF8')),'hex'),'plan_sha'","'run_policy_version',m.run_policy_version,'limit_version',m.limit_version,\n  'launch_sha',encode(sha256(convert_to(to_jsonb(l)::text,'UTF8')),'hex'),'plan_sha'")
    source=replace(source,"IF v IS NULL OR expires<=clock_timestamp() OR expires>to_timestamp((v->>'requested_review_until')::bigint)","IF v IS NULL OR v->>'product_identity_policy_sha' IS DISTINCT FROM policy_sha OR expires<=clock_timestamp() OR expires>to_timestamp((v->>'requested_review_until')::bigint)")
    def reviewer_acl(v):
        v=replace(v,"('current115_metadata_admission_v1.approve_verified_review(text,text,text,text,text,text,bigint,text,timestamptz)'),","('current115_product_stepup_v1.open_stepup(text,text,text,text,text,text,text,text,text,text,text,text,timestamptz)'),\n ('current115_product_stepup_v1.claim_stepup(text,text,text,text,text,text,text,text,text,text,text)'),\n ('current115_product_stepup_v1.finish_stepup(text,text,text,text,text,text,text,text,text,text,timestamptz)'),")
        v=replace(v,"has_function_privilege(session_user,to_regprocedure(sig),'EXECUTE'))=6","has_function_privilege(session_user,to_regprocedure(sig),'EXECUTE'))=8")
        v=replace(v,"'current115_metadata_admission_v1','current115_metadata_ui_v1')","'current115_metadata_admission_v1','current115_metadata_ui_v1','current115_product_stepup_v1')",2)
        return v
    source=_body(source,"CREATE FUNCTION current115_metadata_admission_v1.reviewer_service()","CREATE FUNCTION current115_metadata_admission_v1.read_review_challenge",reviewer_acl)
    def close_old(v):
        first=v.index("\n RETURNS boolean")
        return v[:first]+"\n RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$ SELECT false $f$;\n\n"
    source=_body(source,"CREATE FUNCTION current115_metadata_admission_v1.approve_verified_review","-- Shared actual current-runtime context",close_old)
    return source

def _scope(source):
    # Separate test schema, root approval purpose and protected product-test
    # policy commitments. The original exact current-runtime collector gate
    # and hard-disabled enrollment are retained; no normal product scope.
    source=source.replace("current115_metadata_review_scope_v1",TEST_SCOPE_SCHEMA)
    source=replace(source,"SMARTON_CURRENT115_METADATA_REVIEW_SCOPE_ONLY_V1",TEST_SCOPE_PURPOSE)
    source=replace(source,"OR v->>'scratch_identity_commitment_sha' IS DISTINCT FROM d->>'scratch_sha'","OR v->>'scratch_identity_commitment_sha' IS DISTINCT FROM d->>'scratch_sha'\n  OR v->>'product_environment_sha' IS DISTINCT FROM d->>'scratch_sha'\n  OR v->>'product_identity_policy_sha' IS DISTINCT FROM d->>'identity_policy_sha'")
    return source

def _stepup(source):
    # A disposable product-test receipt is not normal product provenance.
    # Both FALSE gates stay intact; future canonical read mapping absent.
    source=replace(source,"c.intent->>'review_profile'='current115-product-a01-metadata-v1' AND c.intent->'fixture_only'='false'::jsonb",
        "c.intent->>'review_profile'='"+TEST_PROFILE+"' AND c.intent->'fixture_only'='true'::jsonb")
    need(source.count("AS $f$ SELECT false $f$")==2)
    return source

def compile_product_test_sources():
    """Review-only strings; never executes/installs/grants any SQL."""
    # Order is deliberate: step-up dormant preflight before scope overlay.
    values=(exact(OWNER),_admission(exact(ADMISSION)),exact(UI),_stepup(exact(STEPUP)),_scope(exact(SCOPE)))
    need(all("COMMIT;" in value for value in values))
    return dict(zip((OWNER,ADMISSION,UI,STEPUP,SCOPE),values))

def activation_ready():
    # No deploy entrypoint, protected root scope installer or actual current
    # authority in this compiler. Nonempty review pins are not permission.
    return False
