-- Provisional 018 until independently accepted after canonical 017.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.tenant_onboarding_approval (
 approval_digest bytea PRIMARY KEY CHECK(octet_length(approval_digest)=32),
 policy_digest bytea NOT NULL CHECK(octet_length(policy_digest)=32),
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),
 tenant_id label NOT NULL CHECK(char_length(tenant_id)<=256 AND tenant_id !~ '[[:cntrl:]]'),
 subject label NOT NULL CHECK(char_length(subject)<=256 AND subject !~ '[[:cntrl:]]'),
 approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 consumed_at timestamptz,
 revoked_at timestamptz,
 CHECK(expires_at>approved_at AND expires_at<=approved_at+interval '10 minutes'),
 CHECK(consumed_at IS NULL OR (consumed_at>=approved_at AND consumed_at<expires_at)),
 CHECK(revoked_at IS NULL OR revoked_at>=approved_at),
 CHECK(consumed_at IS NULL OR revoked_at IS NULL)
);
CREATE TABLE snapshot_v1.tenant_onboarding_audit (
 approval_digest bytea PRIMARY KEY REFERENCES snapshot_v1.tenant_onboarding_approval(approval_digest),
 binding_digest bytea NOT NULL CHECK(octet_length(binding_digest)=32),
 policy_digest bytea NOT NULL CHECK(octet_length(policy_digest)=32),
 tenant_id label NOT NULL,
 subject label NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
ALTER TABLE snapshot_v1.tenant_onboarding_approval ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.tenant_onboarding_approval FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.tenant_onboarding_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.tenant_onboarding_audit FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.tenant_onboarding_approval,snapshot_v1.tenant_onboarding_audit FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO tenant_onboarding_issuer,tenant_onboarding_revoker,
 tenant_onboarding_runtime,tenant_onboarding_auditor;
CREATE POLICY tenant_boundary ON snapshot_v1.tenant_onboarding_approval TO snapshot_owner,
 tenant_onboarding_issuer,tenant_onboarding_revoker,tenant_onboarding_auditor
 USING(session_user IN ('tenant_onboarding_revoker','tenant_onboarding_auditor') OR
 (session_user='tenant_onboarding_runtime' AND encode(approval_digest,'hex')=nullif(current_setting('smarton.onboarding_digest',true),'')))
 WITH CHECK((session_user='tenant_onboarding_issuer' AND revoked_at IS NULL AND consumed_at IS NULL
   AND approved_at<=clock_timestamp() AND expires_at>clock_timestamp()) OR
  (session_user='tenant_onboarding_revoker' AND revoked_at IS NOT NULL AND consumed_at IS NULL) OR
  (session_user='tenant_onboarding_runtime' AND consumed_at IS NOT NULL AND revoked_at IS NULL
   AND encode(approval_digest,'hex')=nullif(current_setting('smarton.onboarding_digest',true),'')));
CREATE POLICY tenant_onboarding_revoke_once ON snapshot_v1.tenant_onboarding_approval
 AS RESTRICTIVE FOR UPDATE TO tenant_onboarding_revoker
 USING(consumed_at IS NULL AND revoked_at IS NULL) WITH CHECK(revoked_at IS NOT NULL AND consumed_at IS NULL);
CREATE POLICY tenant_boundary ON snapshot_v1.tenant_onboarding_audit TO snapshot_owner,tenant_onboarding_auditor
 USING(session_user='tenant_onboarding_auditor')
 WITH CHECK(session_user='tenant_onboarding_runtime' AND encode(approval_digest,'hex')=nullif(current_setting('smarton.onboarding_digest',true),'') AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
GRANT INSERT(approval_digest,policy_digest,binding_digest,tenant_id,subject,expires_at)
 ON snapshot_v1.tenant_onboarding_approval TO tenant_onboarding_issuer;
GRANT SELECT(approval_digest,consumed_at,revoked_at),UPDATE(revoked_at)
 ON snapshot_v1.tenant_onboarding_approval TO tenant_onboarding_revoker;
GRANT SELECT ON snapshot_v1.tenant_onboarding_approval,snapshot_v1.tenant_onboarding_audit TO tenant_onboarding_auditor;

-- The definer may read/insert only the approved tenant, never update or
-- re-activate any existing member, or seed any queue/provider/budget grant.
CREATE POLICY onboarding_tenant_read ON snapshot_v1.tenant FOR SELECT TO snapshot_owner
 USING(session_user='tenant_onboarding_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY onboarding_tenant_insert ON snapshot_v1.tenant FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='tenant_onboarding_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY onboarding_member_insert ON snapshot_v1.membership FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='tenant_onboarding_runtime' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
   AND subject=nullif(current_setting('smarton.onboarding_subject',true),'') AND member_role='viewer' AND active);

CREATE FUNCTION snapshot_v1.onboard_approved_customer(a bytea,p bytea,b bytea,t text,s text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE rowdata snapshot_v1.tenant_onboarding_approval%ROWTYPE; moment timestamptz;
 BEGIN
   IF session_user<>'tenant_onboarding_runtime' OR a IS NULL OR octet_length(a)<>32 OR p IS NULL OR octet_length(p)<>32 OR b IS NULL OR octet_length(b)<>32
      OR t IS NULL OR s IS NULL OR length(t)>256 OR length(s)>256 OR t !~ '[^[:space:]]' OR s !~ '[^[:space:]]'
      OR t ~ '[[:cntrl:]]' OR s ~ '[[:cntrl:]]'
      OR nullif(current_setting('smarton.tenant',true),'') IS NOT NULL
      OR nullif(current_setting('smarton.session_digest',true),'') IS NOT NULL
      OR nullif(current_setting('smarton.onboarding_subject',true),'') IS NOT NULL
      OR nullif(current_setting('smarton.onboarding_digest',true),'') IS NOT NULL
      OR NOT snapshot_v1.recovery_is_open()
      OR NOT EXISTS(SELECT 1 FROM snapshot_v1.schema_migrations WHERE version='018_tenant_onboarding') THEN RETURN false; END IF;
   PERFORM set_config('smarton.onboarding_digest',encode(a,'hex'),true);
   SELECT * INTO rowdata FROM snapshot_v1.tenant_onboarding_approval WHERE approval_digest=a FOR UPDATE;
   moment:=clock_timestamp();
   IF NOT FOUND OR rowdata.consumed_at IS NOT NULL OR rowdata.revoked_at IS NOT NULL OR rowdata.expires_at<=moment
      OR rowdata.policy_digest<>p OR rowdata.binding_digest<>b OR rowdata.tenant_id<>t OR rowdata.subject<>s THEN RETURN false; END IF;
   PERFORM set_config('smarton.tenant',t,true);
   PERFORM set_config('smarton.onboarding_subject',s,true);
   INSERT INTO snapshot_v1.tenant(tenant_id) VALUES(t) ON CONFLICT DO NOTHING;
   -- A duplicate membership (even inactive) aborts the complete transaction.
   INSERT INTO snapshot_v1.membership(tenant_id,subject,member_role,active) VALUES(t,s,'viewer',true);
   moment:=clock_timestamp();
   IF moment>=rowdata.expires_at THEN RAISE EXCEPTION 'onboarding expired'; END IF;
   UPDATE snapshot_v1.tenant_onboarding_approval SET consumed_at=moment WHERE approval_digest=a;
   IF NOT FOUND THEN RAISE EXCEPTION 'onboarding approval unavailable'; END IF;
   INSERT INTO snapshot_v1.tenant_onboarding_audit(approval_digest,binding_digest,policy_digest,tenant_id,subject,created_at)
    VALUES(a,b,p,t,s,moment);
   RETURN true;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.onboard_approved_customer(bytea,bytea,bytea,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.onboard_approved_customer(bytea,bytea,bytea,text,text) TO tenant_onboarding_runtime;
COMMIT;
