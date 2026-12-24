-- Server session authority; no password/IdP or HTTP login endpoint.
BEGIN;
SET LOCAL search_path = pg_catalog, snapshot_v1;
CREATE TABLE snapshot_v1.customer_session (
 token_digest bytea PRIMARY KEY CHECK(pg_catalog.octet_length(token_digest)=32),
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 mfa boolean NOT NULL CHECK(mfa), revoked_at timestamptz,
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject),
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '15 minutes'),
 CHECK(revoked_at IS NULL OR revoked_at>=issued_at)
);
ALTER TABLE snapshot_v1.customer_session ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_session FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.customer_session TO snapshot_owner
 USING((session_user IN ('snapshot_owner','session_issuer','session_revoker')
          AND tenant_id=nullif(current_setting('smarton.tenant',true),''))
   OR (session_user='session_resolver' AND encode(token_digest,'hex')=current_setting('smarton.session_digest',true)))
 WITH CHECK(session_user IN ('snapshot_owner','session_issuer','session_revoker')
            AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY session_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING((session_user IN ('snapshot_owner','session_issuer','session_revoker')
          AND tenant_id=nullif(current_setting('smarton.tenant',true),'')) OR
      (session_user='session_resolver' AND EXISTS (
 SELECT 1 FROM snapshot_v1.customer_session s WHERE s.tenant_id=membership.tenant_id AND s.subject=membership.subject
 AND encode(s.token_digest,'hex')=current_setting('smarton.session_digest',true))));
CREATE POLICY session_grant_read ON snapshot_v1.queue_grant FOR SELECT TO snapshot_owner
 USING(session_user='session_resolver' AND EXISTS (SELECT 1 FROM snapshot_v1.customer_session s
 WHERE s.tenant_id=queue_grant.tenant_id AND s.subject=queue_grant.subject
 AND encode(s.token_digest,'hex')=current_setting('smarton.session_digest',true)));
CREATE POLICY session_insert_guard ON snapshot_v1.customer_session AS RESTRICTIVE FOR INSERT TO snapshot_owner
 WITH CHECK(revoked_at IS NULL AND mfa);
CREATE POLICY session_revoke_guard ON snapshot_v1.customer_session AS RESTRICTIVE FOR UPDATE TO snapshot_owner
 USING(revoked_at IS NULL AND tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(revoked_at IS NOT NULL);
CREATE POLICY session_delete_guard ON snapshot_v1.customer_session AS RESTRICTIVE FOR DELETE TO snapshot_owner USING(false);
REVOKE ALL ON snapshot_v1.customer_session FROM PUBLIC;
CREATE FUNCTION snapshot_v1.resolve_customer_session(d bytea)
 RETURNS TABLE(tenant text, subject text, mfa boolean, can_submit boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE previous_digest text;
 BEGIN
   IF session_user<>'session_resolver' OR d IS NULL OR octet_length(d)<>32 THEN RETURN; END IF;
   -- PostgreSQL rejects SET clauses for unregistered custom parameters in
   -- non-superuser CREATE FUNCTION. Local GUC restoration is explicit on
   -- success; statement/subtransaction rollback restores it on error.
   previous_digest := current_setting('smarton.session_digest',true);
   PERFORM set_config('smarton.session_digest',encode(d,'hex'),true);
   RETURN QUERY SELECT s.tenant_id::text,s.subject::text,s.mfa,
     EXISTS(SELECT 1 FROM snapshot_v1.queue_grant g WHERE g.tenant_id=s.tenant_id AND g.subject=s.subject
       AND g.active AND g.expires_at>statement_timestamp())
   FROM snapshot_v1.customer_session s JOIN snapshot_v1.membership m
    ON m.tenant_id=s.tenant_id AND m.subject=s.subject
   WHERE s.token_digest=d AND s.revoked_at IS NULL AND s.mfa
    AND s.issued_at<=statement_timestamp() AND s.expires_at>statement_timestamp()
    AND m.active AND m.member_role='viewer';
   PERFORM set_config('smarton.session_digest',coalesce(previous_digest,''),true);
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.issue_customer_session(d bytea,t text,sub text,verified_mfa boolean,ttl integer)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp
 AS $fn$
 BEGIN
   IF session_user<>'session_issuer' OR d IS NULL OR octet_length(d)<>32 OR verified_mfa IS DISTINCT FROM true
     OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
     OR ttl IS NULL OR ttl NOT BETWEEN 1 AND 900 THEN RETURN false; END IF;
   IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=sub
      AND m.active AND m.member_role='viewer') THEN RETURN false; END IF;
   INSERT INTO snapshot_v1.customer_session(token_digest,tenant_id,subject,mfa,issued_at,expires_at)
       VALUES(d,t,sub,true,statement_timestamp(),statement_timestamp()+ttl*interval '1 second')
       ON CONFLICT DO NOTHING;
   RETURN FOUND;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.revoke_customer_session(d bytea,t text,sub text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp
 AS $fn$
 BEGIN
   IF session_user<>'session_revoker' OR d IS NULL OR octet_length(d)<>32
    OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') THEN RETURN false; END IF;
   UPDATE snapshot_v1.customer_session SET revoked_at=statement_timestamp()
      WHERE token_digest=d AND tenant_id=t AND subject=sub AND revoked_at IS NULL;
   RETURN FOUND;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.resolve_customer_session(bytea),snapshot_v1.issue_customer_session(bytea,text,text,boolean,integer),
 snapshot_v1.revoke_customer_session(bytea,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO session_resolver,session_issuer,session_revoker;
GRANT EXECUTE ON FUNCTION snapshot_v1.resolve_customer_session(bytea) TO session_resolver;
GRANT EXECUTE ON FUNCTION snapshot_v1.issue_customer_session(bytea,text,text,boolean,integer) TO session_issuer;
GRANT EXECUTE ON FUNCTION snapshot_v1.revoke_customer_session(bytea,text,text) TO session_revoker;
COMMIT;
