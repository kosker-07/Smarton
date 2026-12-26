-- STANDALONE SYNTHETIC DATABASE TEST ONLY. Do not run against application data.
-- Requires new database smarton_enrollment_fixture_only and a test superuser.
-- All objects/roles rollback. No snapshot_v1 schema, provider, transport or credentials.
\set ON_ERROR_STOP on
BEGIN;
DO $$
BEGIN
 IF current_database() <> 'smarton_enrollment_fixture_only'
 OR EXISTS(SELECT 1 FROM pg_namespace WHERE nspname IN ('snapshot_v1','a01_enrollment_fixture'))
 OR EXISTS(SELECT 1 FROM pg_roles WHERE rolname IN ('a01_fixture_owner','a01_fixture_verifier','a01_fixture_enroller'))
 THEN RAISE EXCEPTION 'isolated fixture database required'; END IF;
END $$;
CREATE ROLE a01_fixture_owner NOLOGIN NOINHERIT;
CREATE ROLE a01_fixture_verifier NOLOGIN NOINHERIT;
CREATE ROLE a01_fixture_enroller NOLOGIN NOINHERIT;
CREATE SCHEMA a01_enrollment_fixture AUTHORIZATION a01_fixture_owner;
SET LOCAL ROLE a01_fixture_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE a01_enrollment_fixture.current_attempt(
 fixture_id text PRIMARY KEY CHECK(fixture_id='synthetic-current-A01'),
 manifest_sha text NOT NULL, launch_sha text NOT NULL, state text NOT NULL,
 held boolean NOT NULL, revoked boolean NOT NULL, lease_until timestamptz NOT NULL,
 owner_actor text NOT NULL, worker_actor text NOT NULL, reviewer_actor text NOT NULL,
 CHECK(owner_actor<>worker_actor AND owner_actor<>reviewer_actor AND worker_actor<>reviewer_actor)
);
CREATE TABLE a01_enrollment_fixture.accepted_decision(
 decision_sha text PRIMARY KEY CHECK(decision_sha ~ '^[0-9a-f]{64}$'),
 fixture_id text UNIQUE NOT NULL REFERENCES a01_enrollment_fixture.current_attempt(fixture_id),
 manifest_sha text NOT NULL, launch_sha text NOT NULL, authorizer_actor text NOT NULL,
 broker_actor text NOT NULL, expires_at timestamptz NOT NULL,
 CHECK(authorizer_actor<>broker_actor)
);
CREATE TABLE a01_enrollment_fixture.used_decision(
 decision_sha text PRIMARY KEY REFERENCES a01_enrollment_fixture.accepted_decision(decision_sha),
 fixture_id text UNIQUE NOT NULL REFERENCES a01_enrollment_fixture.current_attempt(fixture_id)
);
CREATE TABLE a01_enrollment_fixture.binding(
 fixture_id text PRIMARY KEY REFERENCES a01_enrollment_fixture.current_attempt(fixture_id),
 stage text NOT NULL CHECK(stage='A01'), epoch bigint NOT NULL CHECK(epoch=1), broker_actor text NOT NULL
);
CREATE TABLE a01_enrollment_fixture.send_enable(
 fixture_id text PRIMARY KEY REFERENCES a01_enrollment_fixture.binding(fixture_id),
 stage text NOT NULL CHECK(stage='A01'), epoch bigint NOT NULL CHECK(epoch=1), launch_sha text NOT NULL,
 expires_at timestamptz NOT NULL
);
REVOKE ALL ON ALL TABLES IN SCHEMA a01_enrollment_fixture FROM PUBLIC;
REVOKE ALL ON SCHEMA a01_enrollment_fixture FROM PUBLIC;
GRANT USAGE ON SCHEMA a01_enrollment_fixture TO a01_fixture_verifier,a01_fixture_enroller;
-- This append-only privilege models a separately authenticated verifier; actual
-- Ed25519 verification and trust root are deliberately NOT part of this DB stub.
GRANT INSERT ON a01_enrollment_fixture.accepted_decision TO a01_fixture_verifier;
CREATE FUNCTION a01_enrollment_fixture.enroll() RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE a a01_enrollment_fixture.current_attempt%ROWTYPE;
 d a01_enrollment_fixture.accepted_decision%ROWTYPE;
BEGIN
 IF session_user<>'a01_fixture_enroller' OR current_database()<>'smarton_enrollment_fixture_only' THEN RETURN false; END IF;
 SELECT * INTO a FROM a01_enrollment_fixture.current_attempt WHERE fixture_id='synthetic-current-A01' FOR UPDATE;
 IF NOT FOUND OR a.state<>'PRESEND' OR NOT a.held OR a.revoked OR a.lease_until<=clock_timestamp() THEN RETURN false; END IF;
 SELECT * INTO d FROM a01_enrollment_fixture.accepted_decision WHERE fixture_id=a.fixture_id FOR UPDATE;
 IF NOT FOUND OR d.expires_at<=clock_timestamp() OR d.expires_at>a.lease_until
 OR (d.manifest_sha,d.launch_sha) IS DISTINCT FROM (a.manifest_sha,a.launch_sha)
 OR d.authorizer_actor IN (a.owner_actor,a.worker_actor,a.reviewer_actor)
 OR d.broker_actor IN (a.owner_actor,a.worker_actor,a.reviewer_actor)
 OR EXISTS(SELECT FROM a01_enrollment_fixture.used_decision WHERE fixture_id=a.fixture_id)
 OR EXISTS(SELECT FROM a01_enrollment_fixture.binding WHERE fixture_id=a.fixture_id)
 OR EXISTS(SELECT FROM a01_enrollment_fixture.send_enable WHERE fixture_id=a.fixture_id)
 THEN RETURN false; END IF;
 INSERT INTO a01_enrollment_fixture.used_decision VALUES(d.decision_sha,a.fixture_id);
 INSERT INTO a01_enrollment_fixture.binding VALUES(a.fixture_id,'A01',1,d.broker_actor);
 INSERT INTO a01_enrollment_fixture.send_enable VALUES(a.fixture_id,'A01',1,d.launch_sha,d.expires_at);
 RETURN true;
END $$;
REVOKE ALL ON FUNCTION a01_enrollment_fixture.enroll() FROM PUBLIC;
-- Test-only catalog measurement: excludes production tables; not a production pin.
CREATE FUNCTION a01_enrollment_fixture.policy_fp() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
 WITH rel AS (SELECT c.oid,c.relrowsecurity,c.relforcerowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='a01_enrollment_fixture' AND c.relname='send_enable'),
 pieces AS (
 SELECT 'rel|'||relrowsecurity||'|'||relforcerowsecurity AS item FROM rel
 UNION ALL
 SELECT 'policy|'||p.polname||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||
 coalesce((SELECT string_agg(coalesce(pg_get_userbyid(x),'<public>'),',' ORDER BY coalesce(pg_get_userbyid(x),'<public>') COLLATE "C") FROM unnest(p.polroles) x),'<none>')||'|'||
 coalesce(pg_get_expr(p.polqual,p.polrelid),'<none>')||'|'||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'<none>')
 FROM pg_policy p JOIN rel r ON r.oid=p.polrelid)
 SELECT encode(sha256(convert_to(string_agg(item,E'\n' ORDER BY item COLLATE "C"),'UTF8')),'hex') FROM pieces
$$;
REVOKE ALL ON FUNCTION a01_enrollment_fixture.policy_fp() FROM PUBLIC;
SELECT a01_enrollment_fixture.policy_fp() AS before_pin \gset
ALTER TABLE a01_enrollment_fixture.send_enable ENABLE ROW LEVEL SECURITY;
ALTER TABLE a01_enrollment_fixture.send_enable FORCE ROW LEVEL SECURITY;
CREATE POLICY fixture_send_insert ON a01_enrollment_fixture.send_enable FOR INSERT TO a01_fixture_owner
 WITH CHECK(session_user='a01_fixture_enroller' AND fixture_id='synthetic-current-A01');
CREATE POLICY fixture_send_read ON a01_enrollment_fixture.send_enable FOR SELECT TO a01_fixture_owner USING(fixture_id='synthetic-current-A01');
SELECT a01_enrollment_fixture.policy_fp() AS after_pin \gset
SELECT 1 / ((:'before_pin' <> :'after_pin')::integer) AS fixture_pin_changed_asserted;
GRANT EXECUTE ON FUNCTION a01_enrollment_fixture.enroll() TO a01_fixture_enroller;
INSERT INTO a01_enrollment_fixture.current_attempt VALUES('synthetic-current-A01','manifest','launch','PRESEND',true,false,clock_timestamp()+interval '2 minutes','owner','worker','reviewer');
RESET ROLE;
SET SESSION AUTHORIZATION a01_fixture_enroller;
DO $$ BEGIN IF a01_enrollment_fixture.enroll() IS DISTINCT FROM false THEN RAISE EXCEPTION 'missing decision not denied'; END IF; END $$;
RESET SESSION AUTHORIZATION;
SET SESSION AUTHORIZATION a01_fixture_verifier;
INSERT INTO a01_enrollment_fixture.accepted_decision VALUES(repeat('a',64),'synthetic-current-A01','manifest','launch','independent','broker',clock_timestamp()+interval '1 minute');

RESET SESSION AUTHORIZATION;
-- Fixture supervisor deliberately corrupts *only* test rows to exercise denial.
UPDATE a01_enrollment_fixture.accepted_decision SET authorizer_actor='owner';
SET SESSION AUTHORIZATION a01_fixture_enroller;
DO $$ BEGIN IF a01_enrollment_fixture.enroll() IS DISTINCT FROM false THEN RAISE EXCEPTION 'wrong actor accepted'; END IF; END $$;
RESET SESSION AUTHORIZATION;
UPDATE a01_enrollment_fixture.accepted_decision SET authorizer_actor='independent', expires_at=clock_timestamp()-interval '1 second';
SET SESSION AUTHORIZATION a01_fixture_enroller;
DO $$ BEGIN IF a01_enrollment_fixture.enroll() IS DISTINCT FROM false THEN RAISE EXCEPTION 'expired decision accepted'; END IF; END $$;
RESET SESSION AUTHORIZATION;
UPDATE a01_enrollment_fixture.accepted_decision SET expires_at=clock_timestamp()+interval '30 seconds';
UPDATE a01_enrollment_fixture.current_attempt SET revoked=true;
SET SESSION AUTHORIZATION a01_fixture_enroller;
DO $$ BEGIN IF a01_enrollment_fixture.enroll() IS DISTINCT FROM false THEN RAISE EXCEPTION 'revoked attempt accepted'; END IF; END $$;
RESET SESSION AUTHORIZATION;
UPDATE a01_enrollment_fixture.current_attempt SET revoked=false;
DO $$ BEGIN
 IF EXISTS(SELECT FROM a01_enrollment_fixture.used_decision) OR EXISTS(SELECT FROM a01_enrollment_fixture.binding) OR EXISTS(SELECT FROM a01_enrollment_fixture.send_enable) THEN RAISE EXCEPTION 'denial wrote rows'; END IF;
END $$;
SET SESSION AUTHORIZATION a01_fixture_enroller;
DO $$ BEGIN
 IF a01_enrollment_fixture.enroll() IS DISTINCT FROM true THEN RAISE EXCEPTION 'accepted decision refused'; END IF;
 IF a01_enrollment_fixture.enroll() IS DISTINCT FROM false THEN RAISE EXCEPTION 'decision replay accepted'; END IF;
 IF has_table_privilege(session_user,'a01_enrollment_fixture.binding','INSERT') OR has_table_privilege(session_user,'a01_enrollment_fixture.send_enable','INSERT') OR has_table_privilege(session_user,'a01_enrollment_fixture.accepted_decision','INSERT') THEN RAISE EXCEPTION 'broad enroller privilege'; END IF;
END $$;
RESET SESSION AUTHORIZATION;
DO $$ BEGIN
 IF (SELECT count(*) FROM a01_enrollment_fixture.used_decision)<>1 OR (SELECT count(*) FROM a01_enrollment_fixture.binding)<>1 OR (SELECT count(*) FROM a01_enrollment_fixture.send_enable)<>1 THEN RAISE EXCEPTION 'atomic count mismatch'; END IF;
END $$;
\echo FIXTURE_ONLY_BEFORE_PIN :before_pin
\echo FIXTURE_ONLY_AFTER_PIN :after_pin
\echo FIXTURE_ONLY_POSITIVE_MISSING_DECISION_WRONG_ACTOR_EXPIRY_REVOKE_REPLAY_ACL_ATOMIC_ROWS_OK
ROLLBACK;
