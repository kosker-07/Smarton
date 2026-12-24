-- Explicit irreversible recovery quarantine; no automatic reopen.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.recovery_control (
 singleton boolean PRIMARY KEY CHECK(singleton),
 state text NOT NULL CHECK(state IN ('OPEN','QUARANTINED')),
 quarantined_at timestamptz,
 revoked_sessions bigint NOT NULL DEFAULT 0 CHECK(revoked_sessions>=0),
 invalidated_challenges bigint NOT NULL DEFAULT 0 CHECK(invalidated_challenges>=0),
 CHECK((state='QUARANTINED')=(quarantined_at IS NOT NULL)),
 CHECK(state<>'OPEN' OR (revoked_sessions=0 AND invalidated_challenges=0))
);
INSERT INTO snapshot_v1.recovery_control(singleton,state) VALUES(true,'OPEN');
ALTER TABLE snapshot_v1.recovery_control ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.recovery_control FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.recovery_control TO snapshot_owner,recovery_auditor
 USING(true) WITH CHECK(session_user='recovery_operator');
REVOKE ALL ON snapshot_v1.recovery_control FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO recovery_operator,recovery_auditor;
GRANT SELECT ON snapshot_v1.recovery_control TO recovery_auditor;

-- Actual shared row lock, not an unlocked health flag: all admitted guarded
-- work serializes with the exclusive quarantine transition until commit.
CREATE FUNCTION snapshot_v1.recovery_is_open() RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE current_state text;
 BEGIN
   SELECT state INTO current_state FROM snapshot_v1.recovery_control WHERE singleton FOR SHARE;
   RETURN coalesce(current_state='OPEN',false);
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.recovery_is_open() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.recovery_is_open() TO queue_runtime,queue_reviewer;

-- The recovery role gains no direct table ACL; only the fixed function
-- below can cross tenant boundaries. Legacy digest and tenant revocation
-- paths retain exact scopes and idempotence.
ALTER POLICY tenant_boundary ON snapshot_v1.customer_session
 USING(
  session_user='recovery_operator'
  OR (session_user IN ('snapshot_owner','session_issuer','session_revoker')
    AND tenant_id=nullif(current_setting('smarton.tenant',true),''))
  OR (session_user='session_resolver' AND encode(token_digest,'hex')=current_setting('smarton.session_digest',true))
  OR (session_user='session_revoker' AND nullif(current_setting('smarton.tenant',true),'') IS NULL
      AND encode(token_digest,'hex')=current_setting('smarton.session_digest',true)))
 WITH CHECK(
  session_user='recovery_operator'
  OR (session_user IN ('snapshot_owner','session_issuer','session_revoker')
    AND tenant_id=nullif(current_setting('smarton.tenant',true),''))
  OR (session_user='session_revoker' AND nullif(current_setting('smarton.tenant',true),'') IS NULL
      AND encode(token_digest,'hex')=current_setting('smarton.session_digest',true)));
ALTER POLICY session_revoke_guard ON snapshot_v1.customer_session
 USING(revoked_at IS NULL AND (session_user='recovery_operator'
  OR tenant_id=nullif(current_setting('smarton.tenant',true),'')
  OR (session_user='session_revoker' AND nullif(current_setting('smarton.tenant',true),'') IS NULL
      AND encode(token_digest,'hex')=current_setting('smarton.session_digest',true))))
 WITH CHECK(revoked_at IS NOT NULL);
CREATE POLICY recovery_session_read_gate ON snapshot_v1.customer_session AS RESTRICTIVE FOR SELECT TO snapshot_owner
 USING(CASE WHEN session_user='session_resolver' THEN snapshot_v1.recovery_is_open() ELSE true END);
CREATE POLICY recovery_session_issue_gate ON snapshot_v1.customer_session AS RESTRICTIVE FOR INSERT TO snapshot_owner
 WITH CHECK(snapshot_v1.recovery_is_open());

ALTER TABLE snapshot_v1.oidc_challenge ADD COLUMN invalidated_at timestamptz;
ALTER TABLE snapshot_v1.oidc_challenge ADD CONSTRAINT recovery_challenge_invalidated
 CHECK(invalidated_at IS NULL OR (invalidated_at>=issued_at AND redeemed_at IS NULL));
ALTER POLICY tenant_boundary ON snapshot_v1.oidc_challenge
 USING(session_user IN ('oidc_challenge_runtime','recovery_operator'))
 WITH CHECK(session_user IN ('oidc_challenge_runtime','recovery_operator'));
CREATE POLICY recovery_challenge_gate ON snapshot_v1.oidc_challenge AS RESTRICTIVE TO snapshot_owner
 USING(CASE WHEN session_user='recovery_operator' THEN true
            ELSE invalidated_at IS NULL AND snapshot_v1.recovery_is_open() END)
 WITH CHECK(CASE WHEN session_user='recovery_operator' THEN true
            ELSE invalidated_at IS NULL AND snapshot_v1.recovery_is_open() END);

CREATE POLICY recovery_queue_insert_gate ON snapshot_v1.queue_job AS RESTRICTIVE FOR INSERT TO queue_runtime
 WITH CHECK(snapshot_v1.recovery_is_open());
CREATE POLICY recovery_queue_update_gate ON snapshot_v1.queue_job AS RESTRICTIVE FOR UPDATE TO queue_runtime,queue_reviewer
 USING(snapshot_v1.recovery_is_open()) WITH CHECK(snapshot_v1.recovery_is_open());

CREATE POLICY recovery_queue_event_gate ON snapshot_v1.queue_event AS RESTRICTIVE FOR INSERT TO queue_runtime,queue_reviewer
 WITH CHECK(snapshot_v1.recovery_is_open());

CREATE FUNCTION snapshot_v1.quarantine_restored_database() RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE current_state text; sessions_count bigint; challenges_count bigint; instant timestamptz;
 BEGIN
   IF session_user<>'recovery_operator'
      OR nullif(current_setting('smarton.tenant',true),'') IS NOT NULL
      OR nullif(current_setting('smarton.session_digest',true),'') IS NOT NULL THEN RETURN false; END IF;
   SELECT state INTO current_state FROM snapshot_v1.recovery_control WHERE singleton FOR UPDATE;
   IF current_state='QUARANTINED' THEN RETURN true; END IF;
   IF current_state IS DISTINCT FROM 'OPEN' THEN RETURN false; END IF;
   instant:=clock_timestamp();
   UPDATE snapshot_v1.recovery_control SET state='QUARANTINED',quarantined_at=instant WHERE singleton;
   UPDATE snapshot_v1.customer_session SET revoked_at=greatest(instant,issued_at) WHERE revoked_at IS NULL;
   GET DIAGNOSTICS sessions_count=ROW_COUNT;
   UPDATE snapshot_v1.oidc_challenge SET invalidated_at=greatest(instant,issued_at)
      WHERE redeemed_at IS NULL AND invalidated_at IS NULL AND expires_at>instant;
   GET DIAGNOSTICS challenges_count=ROW_COUNT;
   UPDATE snapshot_v1.recovery_control SET revoked_sessions=sessions_count,invalidated_challenges=challenges_count WHERE singleton;
   RETURN true;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.quarantine_restored_database() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.quarantine_restored_database() TO recovery_operator;
COMMIT;
