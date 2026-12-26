"""Source-only scoped current visibility install/retirement proposal.

Only independently approved fresh disposable product-test namespace. Actual
protected independent visibility descriptor signer/host verifier and exact
catalog retirement witness are missing. No SQL execution, grants, login or
root-scope registration by this module; no receipt/step-up activation.
"""
from hashlib import sha256
import json
from tests.deploy.current115_product_test_profile_compiler import TEST_SCOPE_SCHEMA,TEST_PROFILE,TEST_NATIVE_PURPOSE
from tests.deploy.current115_product_test_current_policy_map import POLICY_MAP,review_policy_text

S=TEST_SCOPE_SCHEMA
PURPOSE="SMARTON_CURRENT115_PRODUCT_TEST_CURRENT_VISIBILITY_ONLY_V1"
REVIEWED_VISIBILITY_ACTIVATION_PINS=()
POLICY_MAP_SHA=sha256(json.dumps({t:{"predicate":p.predicate,"row_lock":p.row_lock} for t,p in POLICY_MAP.items()},
    sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()

def visibility_install_proposal():
    """Exact dormant-policy-source variant; no execution or grant."""
    return f"""-- REVIEW ONLY. Fresh disposable product-test slot, no operational activation.
-- External independent signature/approval and exact protected root host
-- verifier MUST be reviewed before calling register_visibility_approval.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$
BEGIN
 IF current_database()<>'smarton' OR to_regnamespace('{S}') IS NULL
 OR to_regclass('{S}.visibility_approval') IS NOT NULL OR to_regrole('customer_strategy_metadata_review_service') IS NOT NULL
 OR EXISTS(SELECT FROM {S}.approved_scope)
 OR {S}.proof_enabled() IS DISTINCT FROM false
 OR current115_product_stepup_v1.enabled() IS DISTINCT FROM false
 OR current115_product_stepup_v1.product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL) IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_policy WHERE polname IN ('product_test_current_read','product_test_current_lock_only'))
 OR NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid='{S}.proof_enabled()'::regprocedure
   AND trim(p.prosrc)='SELECT false' AND NOT p.prosecdef AND p.provolatile='i'
   AND pg_get_userbyid(p.proowner)='snapshot_owner' AND cardinality(p.proconfig)=1
   AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))
 THEN RAISE EXCEPTION 'product-test visibility prerequisites unavailable';END IF;
END;$pre$;
CREATE TABLE {S}.visibility_approval(
 slot boolean PRIMARY KEY DEFAULT true CHECK(slot),
 approval_sha text NOT NULL UNIQUE CHECK(approval_sha~'^[a-f0-9]{{64}}$'),
 scope_approval_sha text NOT NULL UNIQUE CHECK(scope_approval_sha~'^[a-f0-9]{{64}}$'),
 intent_sha text NOT NULL CHECK(intent_sha~'^[a-f0-9]{{64}}$'),
 identity_policy_sha text NOT NULL CHECK(identity_policy_sha~'^[a-f0-9]{{64}}$'),
 scratch_sha text NOT NULL CHECK(scratch_sha~'^[a-f0-9]{{64}}$'),
 policy_map_sha text NOT NULL CHECK(policy_map_sha='{POLICY_MAP_SHA}'),
 operator_actor snapshot_v1.label NOT NULL,
 operator_until bigint NOT NULL CHECK(operator_until>0),
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(to_timestamp(operator_until)>registered_at)
);
CREATE TABLE {S}.visibility_revoked(
 slot boolean PRIMARY KEY REFERENCES {S}.visibility_approval(slot),
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
DO $p$
DECLARE rel text;BEGIN
 FOREACH rel IN ARRAY ARRAY['visibility_approval','visibility_revoked'] LOOP
  EXECUTE format('ALTER TABLE {S}.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE {S}.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON {S}.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY visibility_root_or_service_read ON {S}.%I FOR SELECT TO snapshot_owner USING(session_user IN (''snapshot_owner'',''customer_strategy_metadata_review_service''))',rel);
  EXECUTE format('CREATE POLICY visibility_root_insert ON {S}.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''snapshot_owner'' AND inet_client_addr() IS NULL)',rel);
 END LOOP;
END;$p$;
CREATE TRIGGER visibility_immutable BEFORE UPDATE OR DELETE ON {S}.visibility_approval FOR EACH ROW EXECUTE FUNCTION {S}.immutable();
CREATE TRIGGER visibility_revoked_immutable BEFORE UPDATE OR DELETE ON {S}.visibility_revoked FOR EACH ROW EXECUTE FUNCTION {S}.immutable();

-- This is NOT independent signature verification. Only a separately reviewed
-- protected root host adapter may call after verifying a detached independent
-- synthetic operator signature, exact scratch/environment/source/profile and
-- actual fresh canonical request/manifest/current scope. Never app/caller.
CREATE FUNCTION {S}.register_visibility_approval(raw_scope text,approval_sha text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE root json;d jsonb;v jsonb;b {S}.approved_scope%ROWTYPE;until_epoch bigint;
BEGIN
 IF session_user<>'snapshot_owner' OR current_user<>'snapshot_owner' OR inet_client_addr() IS NOT NULL
 OR current_database()<>'smarton' OR raw_scope IS NULL OR octet_length(raw_scope) NOT BETWEEN 1 AND 8192
 OR (approval_sha~'^[a-f0-9]{{64}}$') IS DISTINCT FROM true
 OR encode(sha256(convert_to(raw_scope,'UTF8')),'hex') IS DISTINCT FROM approval_sha THEN RETURN false;END IF;
 BEGIN
  root:=raw_scope::json;d:=root::jsonb;
  IF json_typeof(root) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM json_each(root))<>12
  OR (SELECT count(DISTINCT key) FROM json_each(root))<>12
  OR NOT(d ?& ARRAY['purpose','scope_approval_sha','intent_sha','identity_policy_sha','scratch_sha','policy_map_sha','operator_actor','operator_until','visibility_only','receipt_authorized','enrollment_authorized','transport_authorized'])
  OR d->>'purpose' IS DISTINCT FROM '{PURPOSE}'
  OR d->'visibility_only' IS DISTINCT FROM 'true'::jsonb OR d->'receipt_authorized' IS DISTINCT FROM 'false'::jsonb
  OR d->'enrollment_authorized' IS DISTINCT FROM 'false'::jsonb OR d->'transport_authorized' IS DISTINCT FROM 'false'::jsonb
  OR d->>'policy_map_sha' IS DISTINCT FROM '{POLICY_MAP_SHA}'
  OR jsonb_typeof(d->'operator_until') IS DISTINCT FROM 'number'
  OR (d->>'operator_actor'~'^[A-Za-z0-9][A-Za-z0-9_-]{{0,95}}$' AND d->>'operator_until'~'^[1-9][0-9]{{0,11}}$') IS DISTINCT FROM true THEN RETURN false;END IF;
  SELECT * INTO b FROM {S}.approved_scope x WHERE x.approval_sha=d->>'scope_approval_sha';
  IF NOT FOUND THEN RETURN false;END IF;
  v:=b.intent;until_epoch:=(d->>'operator_until')::bigint;
  IF (b.intent_sha,b.identity_policy_sha,b.scratch_sha) IS DISTINCT FROM (d->>'intent_sha',d->>'identity_policy_sha',d->>'scratch_sha')
   OR v->>'review_profile' IS DISTINCT FROM '{TEST_PROFILE}' OR v->>'native_approval_purpose' IS DISTINCT FROM '{TEST_NATIVE_PURPOSE}'
   OR v->'fixture_only' IS DISTINCT FROM 'true'::jsonb
   OR v->>'product_environment_sha' IS DISTINCT FROM b.scratch_sha OR v->>'product_identity_policy_sha' IS DISTINCT FROM b.identity_policy_sha
   OR d->>'operator_actor' IN(b.root_operator_actor::text,v->>'subject',v->>'owner_actor',v->>'operator_actor',v->>'worker_actor',v->>'launch_reviewer_actor',v->>'configuration_reviewer_actor',v->>'proposed_metadata_reviewer_actor',v->>'proposed_broker_actor')
   OR until_epoch<=extract(epoch FROM clock_timestamp()) OR until_epoch>least(b.operator_approval_until,(v->>'requested_review_until')::bigint)
   OR {S}.active_scope() IS NULL THEN RETURN false;END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||(v->>'tenant_id'),0));
  PERFORM pg_advisory_xact_lock(hashtextextended('smarton_metadata:'||(v->>'tenant_id')||':'||(v->>'request_key'),0));
  IF {S}.active_scope() IS NULL OR until_epoch<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
  INSERT INTO {S}.visibility_approval(approval_sha,scope_approval_sha,intent_sha,identity_policy_sha,scratch_sha,policy_map_sha,operator_actor,operator_until)
   VALUES(approval_sha,b.approval_sha,b.intent_sha,b.identity_policy_sha,b.scratch_sha,d->>'policy_map_sha',d->>'operator_actor',until_epoch) ON CONFLICT DO NOTHING;
  RETURN FOUND;
 EXCEPTION WHEN OTHERS THEN RETURN false;END;
END;$f$;
CREATE FUNCTION {S}.revoke_visibility_approval(expected_sha text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE v jsonb;
BEGIN
 IF session_user<>'snapshot_owner' OR current_user<>'snapshot_owner' OR inet_client_addr() IS NOT NULL THEN RETURN false;END IF;
 SELECT b.intent INTO v FROM {S}.visibility_approval a JOIN {S}.approved_scope b ON a.scope_approval_sha=b.approval_sha WHERE a.approval_sha=expected_sha;
 IF NOT FOUND THEN RETURN false;END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||(v->>'tenant_id'),0));
 PERFORM pg_advisory_xact_lock(hashtextextended('smarton_metadata:'||(v->>'tenant_id')||':'||(v->>'request_key'),0));
 INSERT INTO {S}.visibility_revoked(slot) VALUES(true) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;

-- Replaces only the previously hard-FALSE new TEST proof gate. Independent
-- scope + visibility approval, actual reviewer service identity, fixed map,
-- expiry and independent revocation all required; no product/receipt gate.
CREATE OR REPLACE FUNCTION {S}.proof_enabled() RETURNS boolean LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='customer_strategy_metadata_review_service'
 AND EXISTS(SELECT FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
  AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
  AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND has_function_privilege(session_user,to_regprocedure('{S}.observe_current()'),'EXECUTE')
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
   WHERE (n.nspname IN ('snapshot_v1','profile_v1','current115_metadata_owner_v1','current115_metadata_admission_v1','current115_metadata_ui_v1','current115_product_stepup_v1','{S}') OR n.nspname LIKE 'gm_%')
   AND p.oid<>to_regprocedure('{S}.observe_current()') AND has_function_privilege(session_user,p.oid,'EXECUTE'))
 AND NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
   WHERE (n.nspname IN ('snapshot_v1','profile_v1','current115_metadata_owner_v1','current115_metadata_admission_v1','current115_metadata_ui_v1','current115_product_stepup_v1','{S}') OR n.nspname LIKE 'gm_%')
   AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 AND EXISTS(SELECT FROM {S}.visibility_approval a JOIN {S}.approved_scope b ON a.scope_approval_sha=b.approval_sha
  WHERE (a.intent_sha,a.identity_policy_sha,a.scratch_sha)=(b.intent_sha,b.identity_policy_sha,b.scratch_sha)
  AND a.policy_map_sha='{POLICY_MAP_SHA}' AND a.operator_until>extract(epoch FROM clock_timestamp())
  AND NOT EXISTS(SELECT FROM {S}.visibility_revoked)
  AND {S}.active_scope() IS NOT NULL)
$f$;
-- No direct user-selected keys. Only exact current protected root scope and
-- fixed boolean proof. No receipt, raw source, model credential or epoch.
CREATE FUNCTION {S}.observe_current() RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE v jsonb;
BEGIN
 IF {S}.proof_enabled() IS DISTINCT FROM true THEN RETURN false;END IF;
 v:={S}.proof_scope();
 IF v IS NULL THEN RETURN false;END IF;
 RETURN {S}.current_proof(v->>'tenant_id',v->>'subject',v->>'request_key',v->>'job_id',v->>'worker_actor',(v->>'generation')::bigint,v->>'request_sha') IS TRUE;
EXCEPTION WHEN OTHERS THEN RETURN false;END;$f$;
{review_policy_text()}
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA {S} FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA {S} FROM PUBLIC;
DO $post$
BEGIN
 IF {S}.proof_enabled() IS DISTINCT FROM false
 OR EXISTS(SELECT FROM {S}.visibility_approval) OR EXISTS(SELECT FROM {S}.visibility_revoked)
 OR current115_product_stepup_v1.enabled() IS DISTINCT FROM false
 OR current115_product_stepup_v1.product_scope_current(NULL,NULL,NULL,NULL,NULL,NULL) IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid='{S}.observe_current()'::regprocedure AND a.grantee<>p.proowner)
 THEN RAISE EXCEPTION 'product-test visibility must remain dormant';END IF;
END;$post$;
COMMIT;
"""

def visibility_retirement_proposal():
    """Review only. Root host must first verify exact installed policy inventory.

    Required before execution: scope/visibility revoked, service ACL/login
    retired, exact policy expression/body/role snapshot matches install
    witness, independently verified historical baseline retained. No broad
    DROP/revoke or policy replacement for unrelated rows.
    """
    drops=[]
    for table,p in POLICY_MAP.items():
        drops.append("DROP POLICY product_test_current_read ON snapshot_v1."+table+";")
        if p.row_lock:drops.append("DROP POLICY product_test_current_lock_only ON snapshot_v1."+table+";")
    return f"""-- REVIEW ONLY: exact test-only retirement, after protected host checks.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$
BEGIN
 IF to_regrole('customer_strategy_metadata_review_service') IS NOT NULL
 OR EXISTS(SELECT FROM {S}.visibility_approval WHERE NOT EXISTS(SELECT FROM {S}.visibility_revoked))
 OR EXISTS(SELECT FROM {S}.approved_scope WHERE NOT EXISTS(SELECT FROM {S}.revoked))
 OR current115_product_stepup_v1.enabled() IS DISTINCT FROM false
 THEN RAISE EXCEPTION 'product-test visibility retirement prerequisites unavailable';END IF;
END;$pre$;
{chr(10).join(drops)}
CREATE OR REPLACE FUNCTION {S}.proof_enabled() RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$ SELECT false $f$;
DO $post$
BEGIN
 IF {S}.proof_enabled() IS DISTINCT FROM false
 OR EXISTS(SELECT FROM pg_policy WHERE polname IN ('product_test_current_read','product_test_current_lock_only'))
 THEN RAISE EXCEPTION 'product-test visibility retirement incomplete';END IF;
END;$post$;
COMMIT;
"""
def activation_ready():
    return False
