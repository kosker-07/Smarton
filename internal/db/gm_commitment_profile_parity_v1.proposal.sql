-- Review-only exact profile-owner internal raw projection seam and digest parity.
-- Depends on gm_commitment_enrollment_v1 proposal. Raw bytes are visible ONLY
-- within profile_owner (NOLOGIN); neither projector nor snapshot_owner gets
-- raw function EXECUTE. The public-to-projector wrapper returns hashes and
-- explicitly false source-access authority. The full canonical GA4/vault/
-- predecessor proof must still be joined before a broker can materialize
-- anything outside the existing profile owner. No worker/provider/hold route.
BEGIN;
DO $pre$ BEGIN
 IF to_regprocedure('gm_commitment_v1.locked_enrollment()') IS NULL
 OR to_regprocedure('profile_v1._payload_ok(text,jsonb)') IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='profile_owner' AND NOT(rolcanlogin OR rolsuper OR rolbypassrls OR rolcreaterole OR rolinherit))
 OR has_schema_privilege('profile_owner','gm_commitment_v1','USAGE')
 THEN RAISE EXCEPTION 'independent GM enrollment/profile scope required'; END IF;
END;$pre$;
SET LOCAL ROLE snapshot_owner;
-- Exact enrolled period only; no general owner budget read privilege.
CREATE POLICY gm_plan_profile_cap_read ON snapshot_v1.owner_monthly_spend_policy FOR SELECT TO snapshot_owner
 USING(session_user='gm_plan_projector' AND EXISTS(
 SELECT 1 FROM gm_commitment_v1.enrollment e JOIN snapshot_v1.gm_evidence_bundle b
 ON (b.tenant_id,b.subject,b.job_id)=(e.tenant,e.subject,e.job)
 WHERE b.period_start=owner_monthly_spend_policy.period_start));
CREATE POLICY gm_plan_profile_cap_lock ON snapshot_v1.owner_monthly_spend_policy FOR UPDATE TO snapshot_owner
 USING(session_user='gm_plan_projector' AND EXISTS(
 SELECT 1 FROM gm_commitment_v1.enrollment e JOIN snapshot_v1.gm_evidence_bundle b
 ON (b.tenant_id,b.subject,b.job_id)=(e.tenant,e.subject,e.job)
 WHERE b.period_start=owner_monthly_spend_policy.period_start)) WITH CHECK(false);
CREATE FUNCTION gm_commitment_v1.profile_scope() RETURNS TABLE(
 enrollment_sha text,profile_tenant text,brand_version bigint,brand_sha text,goal_version bigint,goal_sha text,
 owner_cap bigint,customer_cap bigint,server_charge bigint,period_value date,expiry bigint,
 expected_brand text,expected_goals text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE; b snapshot_v1.gm_evidence_bundle%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; g record; v1 jsonb; v2 jsonb;
 BEGIN
 IF session_user<>'gm_plan_projector' THEN RETURN; END IF;
 SELECT * INTO g FROM gm_commitment_v1.locked_enrollment();
 IF NOT FOUND OR g.source_access_authorized IS DISTINCT FROM false THEN RETURN; END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR gm_commitment_v1.enrollment_sha(e)<>g.enrollment_sha256 THEN RETURN; END IF;
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle x WHERE (x.tenant_id,x.subject,x.job_id)=(e.tenant,e.subject,e.job) FOR SHARE;
 IF NOT FOUND OR NOT b.active OR b.expires_at<to_timestamp(e.expiry) THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy x WHERE x.period_start=b.period_start FOR SHARE;
 IF NOT FOUND OR p.server_charge_minor IS NULL OR b.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
 OR p.cap_minor<>b.owner_cap_minor OR p.server_receipt_sha256 IS DISTINCT FROM b.server_receipt_sha256 THEN RETURN; END IF;
 SELECT x INTO v1 FROM jsonb_array_elements(e.sources) x WHERE x->>0='versioned_brand_facts';
 SELECT x INTO v2 FROM jsonb_array_elements(e.sources) x WHERE x->>0='approved_goals_caps';
 IF v1 IS NULL OR v2 IS NULL OR v1->>2<>b.brand_sha256
 OR v1->>1<>'brand-v'||b.brand_version||'-'||b.brand_sha256
 OR v2->>1<>'goals-v'||b.goal_version||'-'||(v2->>2)
 OR e.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN QUERY SELECT g.enrollment_sha256,e.tenant,b.brand_version,b.brand_sha256,b.goal_version,b.goal_sha256,
 b.owner_cap_minor,b.customer_cap_minor,p.server_charge_minor,b.period_start,e.expiry,v1->>2,v2->>2;
 END;$fn$;
REVOKE ALL ON FUNCTION gm_commitment_v1.profile_scope() FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_commitment_v1 TO profile_owner;
GRANT EXECUTE ON FUNCTION gm_commitment_v1.profile_scope() TO profile_owner;
RESET ROLE;
SET LOCAL ROLE profile_owner;
-- Latest-version detection requires seeing versions of brand/goal in this
-- exact enrolled tenant internally. No projector schema/table ACL; no other
-- tenant/kind, no raw SELECT endpoint. Other metadata scoped to pinned versions.
CREATE POLICY gm_plan_profile_version_read ON profile_v1.profile FOR SELECT TO profile_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.profile_scope() s
 WHERE s.profile_tenant=profile.tenant_id AND profile.kind IN ('brand','goal')));
CREATE POLICY gm_plan_profile_approval_read ON profile_v1.approval FOR SELECT TO profile_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.profile_scope() s WHERE s.profile_tenant=approval.tenant_id
 AND approval.operation='import' AND ((approval.kind='brand' AND approval.payload_sha256=s.brand_sha) OR (approval.kind='goal' AND approval.payload_sha256=s.goal_sha))));
CREATE POLICY gm_plan_profile_use_read ON profile_v1.approval_use FOR SELECT TO profile_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.profile_scope() s WHERE s.profile_tenant=approval_use.tenant_id
 AND approval_use.operation='import' AND ((approval_use.kind='brand' AND approval_use.version=s.brand_version) OR (approval_use.kind='goal' AND approval_use.version=s.goal_version))));
CREATE POLICY gm_plan_profile_revocation_read ON profile_v1.revocation FOR SELECT TO profile_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.profile_scope() s WHERE s.profile_tenant=revocation.tenant_id
 AND ((revocation.kind='brand' AND revocation.version=s.brand_version) OR (revocation.kind='goal' AND revocation.version=s.goal_version))));
-- Private internal helper, SECURITY INVOKER, NO grant to snapshot_owner or
-- any LOGIN. Called only within profile_owner digest wrapper. Both canonical
-- profile advisory locks are held, current versions/approval/revocation/hash
-- and schema validated before either raw byte string leaves local helper.
CREATE FUNCTION profile_v1.gm_plan_locked_profile_payloads() RETURNS TABLE(
 kind_value text,version_value bigint,payload bytea,expiry_value bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE s record; p profile_v1.profile%ROWTYPE; k text; v bigint; h text;
 brand bytea; goals bytea; brand_exp bigint; goal_exp bigint;
 BEGIN
 IF session_user<>'gm_plan_projector' OR current_user<>'profile_owner' THEN RETURN; END IF;
 SELECT * INTO s FROM gm_commitment_v1.profile_scope();
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(s.profile_tenant||':brand',54119019));
 PERFORM pg_advisory_xact_lock(hashtextextended(s.profile_tenant||':goal',54119019));
 FOREACH k IN ARRAY ARRAY['brand','goal'] LOOP
  v:=CASE WHEN k='brand' THEN s.brand_version ELSE s.goal_version END;
  h:=CASE WHEN k='brand' THEN s.brand_sha ELSE s.goal_sha END;
  SELECT * INTO p FROM profile_v1.profile x WHERE (x.tenant_id,x.kind,x.version,x.payload_sha256)=(s.profile_tenant,k,v,h);
  IF NOT FOUND OR profile_v1._hash(p.payload)<>h OR NOT profile_v1._payload_ok(k,p.payload)
   OR p.valid_until<s.expiry OR p.valid_until<=extract(epoch FROM clock_timestamp())
   OR NOT EXISTS(SELECT 1 FROM profile_v1.approval_use u JOIN profile_v1.approval a ON a.approval_digest=u.approval_digest
     WHERE u.tenant_id=s.profile_tenant AND u.kind=k AND u.version=v AND u.operation='import'
      AND a.tenant_id=s.profile_tenant AND a.kind=k AND a.operation='import'
      AND a.payload_sha256=h AND a.valid_until=p.valid_until AND a.source_key=p.source_key)
   OR EXISTS(SELECT 1 FROM profile_v1.revocation r WHERE (r.tenant_id,r.kind,r.version)=(s.profile_tenant,k,v))
   OR v IS DISTINCT FROM (SELECT max(x.version) FROM profile_v1.profile x WHERE (x.tenant_id,x.kind)=(s.profile_tenant,k))
   THEN RETURN; END IF;
  IF k='brand' THEN brand:=convert_to(p.payload::text,'UTF8');brand_exp:=p.valid_until;
  ELSE goals:=convert_to(p.payload::text,'UTF8');goal_exp:=p.valid_until; END IF;
 END LOOP;
 IF brand IS NULL OR goals IS NULL OR s.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN QUERY VALUES('brand',s.brand_version,brand,brand_exp),('goal',s.goal_version,goals,goal_exp);
 END;$fn$;
REVOKE ALL ON FUNCTION profile_v1.gm_plan_locked_profile_payloads() FROM PUBLIC;
CREATE FUNCTION profile_v1.gm_plan_profile_commitments() RETURNS TABLE(
 enrollment_sha text,brand_sha256 text,goals_caps_sha256 text,expires_at bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE s record; r record; brand bytea; goals bytea; caps bytea; bd text; gd text;
 BEGIN
 IF session_user<>'gm_plan_projector' THEN RETURN; END IF;
 SELECT * INTO s FROM gm_commitment_v1.profile_scope();
 IF NOT FOUND THEN RETURN; END IF;
 FOR r IN SELECT * FROM profile_v1.gm_plan_locked_profile_payloads() LOOP
  IF r.kind_value='brand' AND brand IS NULL THEN brand:=r.payload;
  ELSIF r.kind_value='goal' AND goals IS NULL THEN goals:=r.payload;
  ELSE RETURN; END IF;
 END LOOP;
 IF brand IS NULL OR goals IS NULL OR s.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 IF encode(sha256(brand),'hex')<>s.brand_sha OR encode(sha256(goals),'hex')<>s.goal_sha THEN RETURN; END IF;
 caps:=convert_to(jsonb_build_object('goals',convert_from(goals,'UTF8')::jsonb,'currency','USD',
 'owner_cap_minor',s.owner_cap,'customer_cap_minor',s.customer_cap,'measured_server_charge_minor',s.server_charge,
 'period_start',to_char(s.period_value,'YYYY-MM-DD'),'goal_version',s.goal_version)::text,'UTF8');
 bd:=encode(sha256(brand),'hex');gd:=encode(sha256(caps),'hex');
 IF (bd,gd) IS DISTINCT FROM (s.expected_brand,s.expected_goals) THEN RETURN; END IF;
 RETURN QUERY SELECT s.enrollment_sha,bd,gd,s.expiry;
 END;$fn$;
REVOKE ALL ON FUNCTION profile_v1.gm_plan_profile_commitments() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION profile_v1.gm_plan_profile_commitments() TO snapshot_owner;
RESET ROLE;
SET LOCAL ROLE snapshot_owner;
CREATE FUNCTION gm_commitment_v1.profile_parity() RETURNS TABLE(
 enrollment_sha256 text,brand_sha256 text,goals_caps_sha256 text,expires_at bigint,source_access_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g record; p record;
 BEGIN
 IF session_user<>'gm_plan_projector' THEN RETURN; END IF;
 SELECT * INTO g FROM gm_commitment_v1.locked_enrollment();
 IF NOT FOUND OR g.source_access_authorized IS DISTINCT FROM false THEN RETURN; END IF;
 SELECT * INTO p FROM profile_v1.gm_plan_profile_commitments();
 IF NOT FOUND OR p.enrollment_sha<>g.enrollment_sha256 OR p.expires_at<>g.expires_at
 OR p.expires_at<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN QUERY SELECT p.enrollment_sha,p.brand_sha256,p.goals_caps_sha256,p.expires_at,false;
 END;$fn$;
REVOKE ALL ON FUNCTION gm_commitment_v1.profile_parity() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gm_commitment_v1.profile_parity() TO gm_plan_projector;
RESET ROLE;
COMMIT;
