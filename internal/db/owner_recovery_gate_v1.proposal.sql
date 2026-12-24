-- Proposal only, not live. Apply as snapshot_owner after owner_password_v1.
-- A quarantined (restored) database must not honour or issue owner sessions and
-- must not accept provider receipts or new budget holds. Logout keeps working. Names, arguments,
-- grants and the six-function startup proof of the owner runtime are unchanged.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $check$ BEGIN
 IF current_user<>'snapshot_owner' OR session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'owner recovery gate authority'; END IF;
END $check$;
CREATE OR REPLACE FUNCTION owner_password_v1.enroll(s bytea,v bytea) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ WITH gate AS MATERIALIZED(SELECT snapshot_v1.recovery_is_open() AS ok), added AS (INSERT INTO owner_password_v1.credential SELECT true,s,v FROM gate WHERE gate.ok AND octet_length(s)=32 AND octet_length(v)=32 ON CONFLICT DO NOTHING RETURNING 1) SELECT EXISTS(SELECT 1 FROM added) $$;
CREATE OR REPLACE FUNCTION owner_password_v1.issue_session(d bytea) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$ WITH gate AS MATERIALIZED(SELECT snapshot_v1.recovery_is_open() AS ok), changed AS (UPDATE owner_password_v1.active_session a SET digest=d,expires_at=clock_timestamp()+interval '15 min' FROM gate WHERE gate.ok AND a.id AND octet_length(d)=32 AND EXISTS(SELECT 1 FROM owner_password_v1.credential WHERE id) RETURNING 1) SELECT EXISTS(SELECT 1 FROM changed) $$;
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
CREATE FUNCTION snapshot_v1.write_recovery_gate() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF snapshot_v1.recovery_is_open() IS DISTINCT FROM true THEN RAISE EXCEPTION 'recovery quarantine'; END IF;
 RETURN NEW;
 END;
$fn$;
REVOKE ALL ON FUNCTION snapshot_v1.write_recovery_gate() FROM PUBLIC;
CREATE TRIGGER write_recovery_gate BEFORE INSERT ON snapshot_v1.production_usage_receipt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.write_recovery_gate();
CREATE TRIGGER write_recovery_gate BEFORE INSERT ON snapshot_v1.reservation FOR EACH ROW EXECUTE FUNCTION snapshot_v1.write_recovery_gate();
COMMIT;
