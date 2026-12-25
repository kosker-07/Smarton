-- REVIEW ONLY: exact independently approved customer offboarding, never re-enrollment.
-- Three separately provisioned roles: customer_offboard_approver, customer_offboard_runtime, customer_offboard_auditor.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.customer_offboard_approval(
 approval_digest bytea PRIMARY KEY CHECK(octet_length(approval_digest)=32),
 tenant_id label NOT NULL, subject label NOT NULL,
 approved_at timestamptz NOT NULL DEFAULT clock_timestamp(), expires_at timestamptz NOT NULL,
 consumed_at timestamptz,
 CHECK(length(tenant_id)<=256 AND length(subject)<=256 AND tenant_id!~'[[:cntrl:]]' AND subject!~'[[:cntrl:]]'),
 CHECK(expires_at>approved_at AND expires_at<=approved_at+interval '10 minutes'),
 CHECK(consumed_at IS NULL OR (consumed_at>=approved_at AND consumed_at<expires_at)),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.customer_offboard_audit(
 approval_digest bytea PRIMARY KEY REFERENCES snapshot_v1.customer_offboard_approval(approval_digest),
 tenant_id label NOT NULL, subject label NOT NULL, committed_at timestamptz NOT NULL,
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
ALTER TABLE snapshot_v1.customer_offboard_approval ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_offboard_approval FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_offboard_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_offboard_audit FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.customer_offboard_approval,snapshot_v1.customer_offboard_audit FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO customer_offboard_approver,customer_offboard_runtime,customer_offboard_auditor;
GRANT SELECT ON snapshot_v1.customer_offboard_approval,snapshot_v1.customer_offboard_audit TO customer_offboard_auditor;
CREATE POLICY offboard_review_approval ON snapshot_v1.customer_offboard_approval FOR SELECT TO snapshot_owner,customer_offboard_auditor
 USING(session_user IN ('snapshot_owner','customer_offboard_auditor'));
CREATE POLICY offboard_review_audit ON snapshot_v1.customer_offboard_audit FOR SELECT TO snapshot_owner,customer_offboard_auditor
 USING(session_user IN ('snapshot_owner','customer_offboard_auditor'));
CREATE POLICY independent_offboard_approval ON snapshot_v1.customer_offboard_approval FOR INSERT TO customer_offboard_approver
 WITH CHECK(session_user='customer_offboard_approver' AND consumed_at IS NULL AND approved_at<=clock_timestamp() AND expires_at>clock_timestamp());
GRANT INSERT(approval_digest,tenant_id,subject,expires_at) ON snapshot_v1.customer_offboard_approval TO customer_offboard_approver;
CREATE POLICY offboard_current_approval ON snapshot_v1.customer_offboard_approval FOR SELECT TO snapshot_owner
 USING(session_user='customer_offboard_runtime' AND encode(approval_digest,'hex')=nullif(current_setting('smarton.offboard_digest',true),''));
CREATE POLICY offboard_consume ON snapshot_v1.customer_offboard_approval FOR UPDATE TO snapshot_owner
 USING(session_user='customer_offboard_runtime' AND consumed_at IS NULL AND encode(approval_digest,'hex')=nullif(current_setting('smarton.offboard_digest',true),''))
 WITH CHECK(session_user='customer_offboard_runtime' AND consumed_at IS NOT NULL AND encode(approval_digest,'hex')=nullif(current_setting('smarton.offboard_digest',true),''));
CREATE POLICY offboard_exact_audit ON snapshot_v1.customer_offboard_audit FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='customer_offboard_runtime' AND encode(approval_digest,'hex')=nullif(current_setting('smarton.offboard_digest',true),'') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.offboard_subject',true),''));
-- Existing owner definer policies remain unchanged for all other sessions.
CREATE POLICY offboard_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='customer_offboard_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.offboard_subject',true),''));
CREATE POLICY offboard_member_update ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='customer_offboard_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.offboard_subject',true),'') AND active AND member_role='viewer')
 WITH CHECK(session_user='customer_offboard_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.offboard_subject',true),'') AND NOT active AND member_role='viewer');
CREATE POLICY offboard_member_update_scope ON snapshot_v1.membership AS RESTRICTIVE FOR UPDATE TO snapshot_owner
 USING(session_user<>'customer_offboard_runtime' OR (tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.offboard_subject',true),'') AND active AND member_role='viewer'))
 WITH CHECK(session_user<>'customer_offboard_runtime' OR (tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.offboard_subject',true),'') AND NOT active AND member_role='viewer'));
CREATE FUNCTION snapshot_v1.offboard_approved_customer(a bytea,t text,s text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE r snapshot_v1.customer_offboard_approval%ROWTYPE; moment timestamptz;
 BEGIN
  IF session_user<>'customer_offboard_runtime' OR a IS NULL OR octet_length(a)<>32 OR t IS NULL OR s IS NULL OR length(t)>256 OR length(s)>256
   OR t!~'[^[:space:]]' OR s!~'[^[:space:]]' OR t~'[[:cntrl:]]' OR s~'[[:cntrl:]]'
   OR nullif(current_setting('smarton.tenant',true),'') IS NOT NULL OR nullif(current_setting('smarton.offboard_digest',true),'') IS NOT NULL OR nullif(current_setting('smarton.offboard_subject',true),'') IS NOT NULL
   OR nullif(current_setting('smarton.session_digest',true),'') IS NOT NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
  PERFORM set_config('smarton.offboard_digest',encode(a,'hex'),true);
  SELECT * INTO r FROM snapshot_v1.customer_offboard_approval WHERE approval_digest=a FOR UPDATE;
  IF NOT FOUND OR r.consumed_at IS NOT NULL OR r.expires_at<=clock_timestamp() OR r.tenant_id<>t OR r.subject<>s THEN
   PERFORM set_config('smarton.offboard_digest','',true); RETURN false; END IF;
  PERFORM set_config('smarton.tenant',t,true);
  PERFORM set_config('smarton.offboard_subject',s,true);
  UPDATE snapshot_v1.membership SET active=false WHERE tenant_id=t AND subject=s AND active AND member_role='viewer';
  IF NOT FOUND THEN
   PERFORM set_config('smarton.tenant','',true); PERFORM set_config('smarton.offboard_subject','',true); PERFORM set_config('smarton.offboard_digest','',true); RETURN false; END IF;
  moment:=clock_timestamp();
  IF moment>=r.expires_at THEN RAISE EXCEPTION 'offboarding expired'; END IF;
  UPDATE snapshot_v1.customer_offboard_approval SET consumed_at=moment WHERE approval_digest=a AND consumed_at IS NULL;
  IF NOT FOUND THEN RAISE EXCEPTION 'offboarding approval unavailable'; END IF;
  INSERT INTO snapshot_v1.customer_offboard_audit VALUES(a,t,s,moment);
  PERFORM set_config('smarton.tenant','',true); PERFORM set_config('smarton.offboard_subject','',true); PERFORM set_config('smarton.offboard_digest','',true);
  RETURN true;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.offboard_approved_customer(bytea,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.offboard_approved_customer(bytea,text,text) TO customer_offboard_runtime;
COMMIT;
