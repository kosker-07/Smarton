-- Separate, initial owner-only password assurance, not a customer MFA session.
-- Apply as exact snapshot_owner, after canonical 018 and role bootstrap.
-- This is an additive operator proposal; no customer/provider grants.
BEGIN;
DO $$ BEGIN
 IF current_user <> 'snapshot_owner' OR session_user <> 'snapshot_owner' THEN
   RAISE EXCEPTION 'owner password migration authority';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='owner_password_runtime' AND rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolinherit OR rolreplication)) THEN
   RAISE EXCEPTION 'owner password runtime role missing';
 END IF;
END $$;
CREATE SCHEMA owner_password_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA owner_password_v1 FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA owner_password_v1 REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
CREATE TABLE owner_password_v1.credential(id boolean PRIMARY KEY CHECK(id),salt bytea NOT NULL CHECK(octet_length(salt)=32),verifier bytea NOT NULL CHECK(octet_length(verifier)=32));
CREATE TABLE owner_password_v1.attempt_gate(id boolean PRIMARY KEY CHECK(id),window_start timestamptz NOT NULL,attempts integer NOT NULL CHECK(attempts BETWEEN 0 AND 5));
CREATE TABLE owner_password_v1.active_session(id boolean PRIMARY KEY CHECK(id),digest bytea CHECK(digest IS NULL OR octet_length(digest)=32),expires_at timestamptz,CHECK((digest IS NULL)=(expires_at IS NULL)));
INSERT INTO owner_password_v1.attempt_gate VALUES(true,clock_timestamp(),0);
INSERT INTO owner_password_v1.active_session VALUES(true,NULL,NULL);
ALTER TABLE owner_password_v1.credential ENABLE ROW LEVEL SECURITY;
ALTER TABLE owner_password_v1.credential FORCE ROW LEVEL SECURITY;
ALTER TABLE owner_password_v1.attempt_gate ENABLE ROW LEVEL SECURITY;
ALTER TABLE owner_password_v1.attempt_gate FORCE ROW LEVEL SECURITY;
ALTER TABLE owner_password_v1.active_session ENABLE ROW LEVEL SECURITY;
ALTER TABLE owner_password_v1.active_session FORCE ROW LEVEL SECURITY;
CREATE POLICY credential_owner ON owner_password_v1.credential TO snapshot_owner USING(true) WITH CHECK(true);
CREATE POLICY attempt_owner ON owner_password_v1.attempt_gate TO snapshot_owner USING(true) WITH CHECK(true);
CREATE POLICY session_owner ON owner_password_v1.active_session TO snapshot_owner USING(true) WITH CHECK(true);
CREATE FUNCTION owner_password_v1.reserve_attempt() RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ WITH t AS MATERIALIZED(SELECT clock_timestamp() AS n), changed AS (UPDATE owner_password_v1.attempt_gate g SET window_start=CASE WHEN g.window_start<=t.n-interval '5 min' THEN t.n ELSE g.window_start END,attempts=CASE WHEN g.window_start<=t.n-interval '5 min' THEN 1 ELSE g.attempts+1 END FROM t WHERE g.id AND (g.window_start<=t.n-interval '5 min' OR g.attempts<5) RETURNING 1) SELECT EXISTS(SELECT 1 FROM changed) $$;
CREATE FUNCTION owner_password_v1.enroll(s bytea,v bytea) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ WITH added AS (INSERT INTO owner_password_v1.credential SELECT true,s,v WHERE octet_length(s)=32 AND octet_length(v)=32 ON CONFLICT DO NOTHING RETURNING 1) SELECT EXISTS(SELECT 1 FROM added) $$;
CREATE FUNCTION owner_password_v1.read_verifier() RETURNS TABLE(salt bytea,verifier bytea) LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ SELECT c.salt,c.verifier FROM owner_password_v1.credential c WHERE c.id $$;
CREATE FUNCTION owner_password_v1.issue_session(d bytea) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ WITH changed AS (UPDATE owner_password_v1.active_session SET digest=d,expires_at=clock_timestamp()+interval '15 min' WHERE id AND octet_length(d)=32 AND EXISTS(SELECT 1 FROM owner_password_v1.credential WHERE id) RETURNING 1) SELECT EXISTS(SELECT 1 FROM changed) $$;
CREATE FUNCTION owner_password_v1.resolve_session(d bytea) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ SELECT EXISTS(SELECT 1 FROM owner_password_v1.active_session a WHERE a.id AND octet_length(d)=32 AND a.digest=d AND a.expires_at>clock_timestamp()) $$;
CREATE FUNCTION owner_password_v1.revoke_session(d bytea) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ WITH changed AS (UPDATE owner_password_v1.active_session a SET digest=NULL,expires_at=NULL WHERE a.id AND octet_length(d)=32 AND a.digest=d RETURNING 1) SELECT octet_length(d)=32 AND (SELECT count(*) FROM changed)>=0 $$;
REVOKE ALL ON ALL TABLES IN SCHEMA owner_password_v1 FROM PUBLIC,owner_password_runtime;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA owner_password_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA owner_password_v1 TO owner_password_runtime;
GRANT EXECUTE ON FUNCTION owner_password_v1.reserve_attempt(),owner_password_v1.enroll(bytea,bytea),owner_password_v1.read_verifier(),owner_password_v1.issue_session(bytea),owner_password_v1.resolve_session(bytea),owner_password_v1.revoke_session(bytea) TO owner_password_runtime;
COMMIT;
