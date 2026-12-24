-- Forward-only browser generation authority; canonical pin follows exact 015.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
CREATE TABLE snapshot_v1.browser_session_binding (
 binding_digest bytea PRIMARY KEY CHECK(octet_length(binding_digest)=32),
 generation bigint NOT NULL CHECK(generation>=0),
 session_digest bytea REFERENCES snapshot_v1.customer_session(token_digest) CHECK(session_digest IS NULL OR octet_length(session_digest)=32),
 expires_at timestamptz NOT NULL,
 CHECK(generation>0 OR session_digest IS NULL)
);
ALTER TABLE snapshot_v1.browser_session_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.browser_session_binding FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.browser_session_binding TO snapshot_owner
 USING(session_user='browser_session_runtime') WITH CHECK(session_user='browser_session_runtime');
REVOKE ALL ON snapshot_v1.browser_session_binding FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO browser_session_runtime;

CREATE FUNCTION snapshot_v1.browser_session_apply(op text,binding bytea,expected bigint,target_session bytea)
 RETURNS TABLE(generation bigint,session_digest bytea)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 BEGIN
   IF session_user<>'browser_session_runtime' OR binding IS NULL OR octet_length(binding)<>32
      OR nullif(current_setting('smarton.tenant',true),'') IS NOT NULL
      OR nullif(current_setting('smarton.session_digest',true),'') IS NOT NULL
      OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
   IF op='ready' AND expected IS NULL AND target_session IS NULL THEN
      SELECT 0::bigint,NULL::bytea INTO generation,session_digest
       WHERE EXISTS(SELECT 1 FROM snapshot_v1.schema_migrations m WHERE m.version='016_browser_session_generation');
   ELSIF op='bootstrap' AND expected IS NULL AND target_session IS NULL THEN
      INSERT INTO snapshot_v1.browser_session_binding AS b(binding_digest,generation,expires_at)
        VALUES(binding,0,clock_timestamp()+interval '1 hour') ON CONFLICT DO NOTHING
        RETURNING b.generation,b.session_digest INTO generation,session_digest;
   ELSIF op='read' AND expected IS NULL AND target_session IS NULL THEN
      SELECT b.generation,b.session_digest INTO generation,session_digest FROM snapshot_v1.browser_session_binding b
        WHERE b.binding_digest=binding AND b.expires_at>clock_timestamp();
   ELSIF op='begin' AND expected>=0 AND target_session IS NULL THEN
      UPDATE snapshot_v1.browser_session_binding b SET generation=b.generation+1,session_digest=NULL
        WHERE b.binding_digest=binding AND b.generation=expected AND b.generation<9007199254740991
          AND b.expires_at>clock_timestamp()+interval '5 minutes'
        RETURNING b.generation,b.session_digest INTO generation,session_digest;
   ELSIF op='commit' AND expected>0 AND target_session IS NOT NULL AND octet_length(target_session)=32 THEN
      UPDATE snapshot_v1.browser_session_binding b SET session_digest=target_session
        WHERE b.binding_digest=binding AND b.generation=expected AND b.session_digest IS NULL AND b.expires_at>clock_timestamp()
        RETURNING b.generation,b.session_digest INTO generation,session_digest;
   ELSIF op='clear' AND expected>0 AND target_session IS NOT NULL AND octet_length(target_session)=32 THEN
      UPDATE snapshot_v1.browser_session_binding b SET session_digest=NULL,generation=b.generation+1
        WHERE b.binding_digest=binding AND b.generation=expected AND b.generation<9007199254740991
          AND b.session_digest=target_session AND b.expires_at>clock_timestamp()
        RETURNING b.generation,b.session_digest INTO generation,session_digest;
   ELSE RETURN;
   END IF;
   IF FOUND THEN RETURN NEXT; END IF;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.browser_session_apply(text,bytea,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.browser_session_apply(text,bytea,bigint,bytea) TO browser_session_runtime;
COMMIT;
