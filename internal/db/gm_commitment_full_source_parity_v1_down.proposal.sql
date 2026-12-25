-- Stateless full source parity reversal. Exact profile helper restoration
-- and new policies/functions only. No role, source, profile or enrollment rows.
BEGIN;
SET LOCAL ROLE snapshot_owner;
DO $pre$ BEGIN
 PERFORM pg_advisory_xact_lock(726485108::bigint);
 PERFORM pg_advisory_xact_lock(726485109::bigint);
 IF (SELECT p.prosrc FROM pg_proc p WHERE p.oid=to_regprocedure('gm_commitment_v1.profile_scope()')) IS DISTINCT FROM $expected$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE; b snapshot_v1.gm_evidence_bundle%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; g record; v1 jsonb; v2 jsonb;
 BEGIN
 IF session_user<>'gm_plan_projector' THEN RETURN; END IF;
 -- Actual lock mode selects equally scoped metadata proof; no lock is authority.
 IF EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid=726485108::oid AND l.objsubid=1)
 AND NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ExclusiveLock' AND l.granted AND l.classid=0::oid AND l.objid=726485108::oid AND l.objsubid=1)
 THEN SELECT * INTO g FROM gm_witness_v1.locked_source_enrollment();
 ELSE SELECT * INTO g FROM gm_commitment_v1.locked_enrollment(); END IF;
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
 END;$expected$
 THEN RAISE EXCEPTION 'shared profile scope differs from reviewed parity proposal'; END IF;
END;$pre$;
CREATE OR REPLACE FUNCTION gm_commitment_v1.profile_scope() RETURNS TABLE(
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
DROP POLICY gm_projection_exact_read ON snapshot_v1.role_attempt_grant;
DROP POLICY gm_projection_exact_lock ON snapshot_v1.role_attempt_grant;
DROP POLICY gm_projection_exact_read ON snapshot_v1.role_attempt;
DROP POLICY gm_projection_exact_read ON snapshot_v1.production_dispatch;
DROP POLICY gm_projection_exact_read ON snapshot_v1.production_usage_receipt;
DROP POLICY gm_projection_exact_read ON snapshot_v1.role_attempt_audit;
DROP POLICY gm_projection_exact_read ON snapshot_v1.artifact_receipt;
DROP POLICY gm_projection_exact_read ON snapshot_v1.membership;
DROP POLICY gm_projection_exact_lock ON snapshot_v1.membership;
DROP POLICY gm_projection_exact_read ON snapshot_v1.queue_grant;
DROP POLICY gm_projection_exact_lock ON snapshot_v1.queue_grant;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a01_output_source;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a01_public_approval;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a02_output_source;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a02_source_approval;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a14_output_source;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a14_history_approval;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a14_source_seal;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a01_public_snapshot;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a01_public_revocation;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a02_source_snapshot;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a02_source_revocation;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a14_history_snapshot;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a14_history_revocation;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a01_public_derived;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a01_public_derived_consent;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a01_public_derived_revoke;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a14_aggregate_handoff;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a13_validated_aggregate;
DROP POLICY gm_projection_exact_read ON snapshot_v1.a13_ga4_lineage;
DROP POLICY gm_projection_exact_read ON snapshot_v1.ga4_live_binding;
DROP POLICY gm_projection_exact_lock ON snapshot_v1.ga4_live_binding;
DROP POLICY gm_projection_exact_read ON snapshot_v1.connector_grant;
DROP POLICY gm_projection_exact_lock ON snapshot_v1.connector_grant;
DROP POLICY gm_projection_exact_read ON snapshot_v1.ga4_live_observation;
DROP POLICY gm_projection_exact_read ON snapshot_v1.ga4_live_ok;
DROP POLICY gm_projection_exact_read ON snapshot_v1.tenant_model_allocation;
DROP POLICY gm_projection_exact_read ON snapshot_v1.customer_api_vault;
DROP POLICY gm_projection_exact_lock ON snapshot_v1.customer_api_vault;
DROP POLICY gm_projection_exact_read ON snapshot_v1.deepseek_vault;
DROP POLICY gm_projection_exact_lock ON snapshot_v1.deepseek_vault;
DROP FUNCTION gm_projection_v1.source_parity();
DROP FUNCTION gm_projection_v1.gm_handoff_status(text,text,text,text);
DROP FUNCTION gm_projection_v1.a13_derived_source_lineage_current(text,text,text,text,bigint,text);
DROP FUNCTION gm_projection_v1.gm_a02_a14_handoff_current(text,text,text,text);
DROP FUNCTION gm_projection_v1.a02_a14_accepted_current(text,text,text,bigint,text,text);
DROP FUNCTION gm_projection_v1.review_a02_a14_rows(text,text,text,bigint,text,text);
DROP FUNCTION gm_projection_v1.a14_review_sources_current(text,text,text,text,bigint,text,bigint,text);
DROP FUNCTION gm_projection_v1.a14_review_source_rows(text,text,text,text,bigint,text,bigint,text);
DROP FUNCTION gm_projection_v1.a14_review_aggregate_source(text,text,text,bigint);
DROP FUNCTION gm_projection_v1.a14_review_ga4_current(text,text,text,text,bigint,text);
DROP FUNCTION gm_projection_v1.a02_review_sources_current(text,text,text,text,bigint,text,bigint,text);
DROP FUNCTION gm_projection_v1.a02a14_review_a01_source(text,text,text,bigint,text);
DROP FUNCTION gm_projection_v1.a02a14_review_a01_bind(text,text);
DROP FUNCTION gm_projection_v1.provider_exact(text,text);
DROP FUNCTION gm_projection_v1.period_exact(date);
DROP FUNCTION gm_projection_v1.ga4_receipt_exact(text,text,bytea);
DROP FUNCTION gm_projection_v1.account_exact(text,text,text);
DROP FUNCTION gm_projection_v1.parent_exact(text,text,text,bigint,text,text,text);
DROP FUNCTION gm_projection_v1.source_exact(text,text,text,bigint,text);
DROP FUNCTION gm_projection_v1.target_exact(text,text,text);
DROP FUNCTION gm_projection_v1.enrollment_expiry(text,text);
DROP FUNCTION gm_projection_v1.tenant_subject(text,text);
DROP SCHEMA gm_projection_v1 RESTRICT;
RESET ROLE;
COMMIT;
