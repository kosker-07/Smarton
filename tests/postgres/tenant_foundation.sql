\set ON_ERROR_STOP on
-- Separate authenticated restricted role connection.
DO $$ BEGIN
 IF current_user <> 'smarton_app' OR session_user <> 'smarton_app' OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls)) THEN RAISE EXCEPTION 'unsafe runtime role'; END IF;
 IF (SELECT count(*) FROM smarton.snapshots) <> 0 THEN RAISE EXCEPTION 'missing context did not deny'; END IF;
END $$;
BEGIN;
SET LOCAL smarton.tenant_id='a'; SET LOCAL smarton.principal_id='p';
DO $$ BEGIN
 IF (SELECT array_agg(total) FROM smarton.snapshots) IS DISTINCT FROM ARRAY[111::bigint] THEN RAISE EXCEPTION 'tenant a isolation'; END IF;
 IF EXISTS (SELECT 1 FROM smarton.snapshots WHERE tenant_id='b') THEN RAISE EXCEPTION 'cross tenant'; END IF;
END $$;
COMMIT;
DO $$ BEGIN IF EXISTS (SELECT 1 FROM smarton.snapshots) THEN RAISE EXCEPTION 'context persisted after commit'; END IF; END $$;
BEGIN;
SET LOCAL smarton.tenant_id='b'; SET LOCAL smarton.principal_id='p';
DO $$ BEGIN IF (SELECT array_agg(total) FROM smarton.snapshots) IS DISTINCT FROM ARRAY[222::bigint] THEN RAISE EXCEPTION 'tenant b isolation'; END IF; END $$;
ROLLBACK;
DO $$ BEGIN IF EXISTS (SELECT 1 FROM smarton.snapshots) THEN RAISE EXCEPTION 'context persisted after rollback'; END IF; END $$;
BEGIN;
SET LOCAL smarton.tenant_id='a'; SET LOCAL smarton.principal_id='revoked';
DO $$ BEGIN IF EXISTS (SELECT 1 FROM smarton.snapshots) THEN RAISE EXCEPTION 'revoked grant allowed'; END IF; END $$;
SET LOCAL smarton.principal_id='expired';
DO $$ BEGIN IF EXISTS (SELECT 1 FROM smarton.snapshots) THEN RAISE EXCEPTION 'expired grant allowed'; END IF; END $$;
SET LOCAL smarton.principal_id='p';
DO $$ BEGIN
 BEGIN INSERT INTO smarton.snapshots VALUES ('a','src','unauthorized',1,now()+interval '1 day',1); RAISE EXCEPTION 'runtime write allowed'; EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END $$;
ROLLBACK;
SELECT 'W07 foundation: restricted role, tenant isolation, context reset, grant expiry/revoke, deny write PASS' AS result;
