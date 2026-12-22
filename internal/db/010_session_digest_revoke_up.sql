-- Possession-based logout. No membership lookup or identity disclosure.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
-- The existing identity-bound operation keeps its tenant scope. The digest-only
-- path may see/update exactly one digest only when tenant context is empty.
ALTER POLICY tenant_boundary ON snapshot_v1.customer_session
 USING(
  (session_user IN ('snapshot_owner','session_issuer','session_revoker')
    AND tenant_id=nullif(current_setting('smarton.tenant',true),''))
  OR (session_user='session_resolver' AND encode(token_digest,'hex')=current_setting('smarton.session_digest',true))
  OR (session_user='session_revoker' AND nullif(current_setting('smarton.tenant',true),'') IS NULL
      AND encode(token_digest,'hex')=current_setting('smarton.session_digest',true)))
 WITH CHECK(
  (session_user IN ('snapshot_owner','session_issuer','session_revoker')
    AND tenant_id=nullif(current_setting('smarton.tenant',true),''))
  OR (session_user='session_revoker' AND nullif(current_setting('smarton.tenant',true),'') IS NULL
      AND encode(token_digest,'hex')=current_setting('smarton.session_digest',true)));
ALTER POLICY session_revoke_guard ON snapshot_v1.customer_session
 USING(revoked_at IS NULL AND (
  tenant_id=nullif(current_setting('smarton.tenant',true),'')
  OR (session_user='session_revoker' AND nullif(current_setting('smarton.tenant',true),'') IS NULL
      AND encode(token_digest,'hex')=current_setting('smarton.session_digest',true))))
 WITH CHECK(revoked_at IS NOT NULL);
CREATE FUNCTION snapshot_v1.revoke_customer_session_by_digest(d bytea)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE previous_digest text;
 BEGIN
   IF session_user<>'session_revoker' OR d IS NULL OR octet_length(d)<>32
      OR nullif(current_setting('smarton.tenant',true),'') IS NOT NULL THEN RETURN false; END IF;
   previous_digest := current_setting('smarton.session_digest',true);
   PERFORM set_config('smarton.session_digest',encode(d,'hex'),true);
   UPDATE snapshot_v1.customer_session
      SET revoked_at=greatest(clock_timestamp(),issued_at)
      WHERE token_digest=d AND revoked_at IS NULL;
   PERFORM set_config('smarton.session_digest',coalesce(previous_digest,''),true);
   -- Successful transaction acknowledges receipt of the revocation request,
   -- not row existence or whether any mutation was necessary.
   RETURN true;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.revoke_customer_session_by_digest(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.revoke_customer_session_by_digest(bytea) TO session_revoker;
COMMIT;
