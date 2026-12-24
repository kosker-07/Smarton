-- Proposal only, not live. Apply as snapshot_owner after owner_password_v1 and
-- every other snapshot_v1 migration (tables created later need the same trigger;
-- fenced_restore refuses a database with an ungated table).
-- In a quarantined (restored) database every write is refused, for every role,
-- directly or through a function. Explicit exceptions, and nothing else:
--   1. recovery_operator, whose only grant is quarantine_restored_database();
--   2. logout: owner active_session -> NULL, customer_session.revoked_at
--      set once; no other column may change with either of them.
-- Names, arguments and grants of the six owner functions are unchanged.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $check$ BEGIN
 IF current_user<>'snapshot_owner' OR session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'owner recovery gate authority'; END IF;
END $check$;
CREATE FUNCTION snapshot_v1.write_recovery_gate() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF session_user='recovery_operator' OR snapshot_v1.recovery_is_open() THEN
  IF TG_LEVEL='ROW' THEN RETURN NEW; END IF;
  RETURN NULL;
 END IF;
 IF TG_LEVEL='ROW' AND TG_OP='UPDATE' THEN
  IF TG_TABLE_SCHEMA='owner_password_v1' AND TG_TABLE_NAME='active_session' AND to_jsonb(NEW)=to_jsonb(OLD)||'{"digest":null,"expires_at":null}'::jsonb THEN RETURN NEW; END IF;
  IF TG_TABLE_SCHEMA='snapshot_v1' AND TG_TABLE_NAME='customer_session' AND to_jsonb(OLD)->>'revoked_at' IS NULL AND to_jsonb(NEW)->>'revoked_at' IS NOT NULL
     AND to_jsonb(NEW)-'revoked_at'=to_jsonb(OLD)-'revoked_at' THEN RETURN NEW; END IF;
 END IF;
 RAISE EXCEPTION 'recovery quarantine';
 END;
$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.write_recovery_gate() FROM PUBLIC;
DO $gate$ DECLARE t record; BEGIN
 FOR t IN SELECT n.nspname,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname IN ('snapshot_v1','owner_password_v1') AND c.relkind IN ('r','p') ORDER BY 1,2 LOOP
  IF (t.nspname,t.relname) IN (('owner_password_v1','active_session'),('snapshot_v1','customer_session')) THEN
   EXECUTE format('CREATE TRIGGER a_recovery_gate_update BEFORE UPDATE ON %I.%I FOR EACH ROW EXECUTE FUNCTION snapshot_v1.write_recovery_gate()',t.nspname,t.relname);
   EXECUTE format('CREATE TRIGGER a_recovery_gate BEFORE INSERT OR DELETE OR TRUNCATE ON %I.%I FOR EACH STATEMENT EXECUTE FUNCTION snapshot_v1.write_recovery_gate()',t.nspname,t.relname);
  ELSE
   EXECUTE format('CREATE TRIGGER a_recovery_gate BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON %I.%I FOR EACH STATEMENT EXECUTE FUNCTION snapshot_v1.write_recovery_gate()',t.nspname,t.relname);
  END IF;
 END LOOP;
END $gate$;
-- Clear answers for the owner runtime instead of a raised write error.
CREATE OR REPLACE FUNCTION owner_password_v1.enroll(s bytea,v bytea) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE done boolean; BEGIN
 IF snapshot_v1.recovery_is_open() IS DISTINCT FROM true THEN RETURN false; END IF;
 WITH added AS (INSERT INTO owner_password_v1.credential SELECT true,s,v WHERE octet_length(s)=32 AND octet_length(v)=32 ON CONFLICT DO NOTHING RETURNING 1) SELECT EXISTS(SELECT 1 FROM added) INTO done;
 RETURN done;
 END;
$fn$;
CREATE OR REPLACE FUNCTION owner_password_v1.issue_session(d bytea) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ WITH gate AS MATERIALIZED(SELECT snapshot_v1.recovery_is_open() AS ok), changed AS (UPDATE owner_password_v1.active_session a SET digest=d,expires_at=clock_timestamp()+interval '15 min' FROM gate WHERE gate.ok AND a.id AND octet_length(d)=32 AND EXISTS(SELECT 1 FROM owner_password_v1.credential WHERE id) RETURNING 1) SELECT EXISTS(SELECT 1 FROM changed) $$;
CREATE OR REPLACE FUNCTION owner_password_v1.reserve_attempt() RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE done boolean; BEGIN
 IF snapshot_v1.recovery_is_open() IS DISTINCT FROM true THEN RETURN false; END IF;
 WITH t AS MATERIALIZED(SELECT clock_timestamp() AS n), changed AS (UPDATE owner_password_v1.attempt_gate g SET window_start=CASE WHEN g.window_start<=t.n-interval '5 min' THEN t.n ELSE g.window_start END,attempts=CASE WHEN g.window_start<=t.n-interval '5 min' THEN 1 ELSE g.attempts+1 END FROM t WHERE g.id AND (g.window_start<=t.n-interval '5 min' OR g.attempts<5) RETURNING 1) SELECT EXISTS(SELECT 1 FROM changed) INTO done;
 RETURN done;
 END;
$fn$;
-- An empty result would look like "no password yet", so this one raises.
CREATE OR REPLACE FUNCTION owner_password_v1.read_verifier() RETURNS TABLE(salt bytea,verifier bytea) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF snapshot_v1.recovery_is_open() IS DISTINCT FROM true THEN RAISE EXCEPTION 'recovery quarantine'; END IF;
 RETURN QUERY SELECT c.salt,c.verifier FROM owner_password_v1.credential c WHERE c.id;
 END;
$fn$;
CREATE OR REPLACE FUNCTION owner_password_v1.resolve_session(d bytea) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ WITH gate AS MATERIALIZED(SELECT snapshot_v1.recovery_is_open() AS ok) SELECT gate.ok AND EXISTS(SELECT 1 FROM owner_password_v1.active_session a WHERE a.id AND octet_length(d)=32 AND a.digest=d AND a.expires_at>clock_timestamp()) FROM gate $$;
-- The same transaction that records quarantine ends the restored owner session.
CREATE FUNCTION snapshot_v1.end_owner_session_on_quarantine() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF NEW.state='QUARANTINED' AND OLD.state='OPEN' THEN UPDATE owner_password_v1.active_session SET digest=NULL,expires_at=NULL WHERE id; END IF;
 RETURN NEW;
 END;
$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.end_owner_session_on_quarantine() FROM PUBLIC;
CREATE TRIGGER end_owner_session_on_quarantine AFTER UPDATE ON snapshot_v1.recovery_control FOR EACH ROW EXECUTE FUNCTION snapshot_v1.end_owner_session_on_quarantine();
COMMIT;
