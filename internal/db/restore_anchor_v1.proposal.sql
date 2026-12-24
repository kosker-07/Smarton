-- Proposal only. Belongs in a control database on another server than the source
-- and the restore target, with its own administrator. Run by that administrator.
-- It keeps the sequence and digest of the newest restore ledger entry. It only
-- moves forward, one step at a time; nothing here can set it back.
BEGIN;
CREATE SCHEMA restore_anchor_v1 AUTHORIZATION restore_anchor_owner;
SET LOCAL ROLE restore_anchor_owner;
REVOKE ALL ON SCHEMA restore_anchor_v1 FROM PUBLIC;
CREATE TABLE restore_anchor_v1.step (
 seq bigint PRIMARY KEY CHECK(seq>=0),
 digest text NOT NULL UNIQUE CHECK(digest ~ '^[a-f0-9]{64}$'),
 at timestamptz NOT NULL DEFAULT clock_timestamp());
INSERT INTO restore_anchor_v1.step(seq,digest) VALUES(0,repeat('0',64));
CREATE FUNCTION restore_anchor_v1.no_change() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN RAISE EXCEPTION 'restore anchor only moves forward'; END; $fn$;
CREATE TRIGGER no_change BEFORE UPDATE OR DELETE OR TRUNCATE ON restore_anchor_v1.step FOR EACH STATEMENT EXECUTE FUNCTION restore_anchor_v1.no_change();
CREATE FUNCTION restore_anchor_v1.read() RETURNS TABLE(seq bigint,digest text)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT s.seq,s.digest FROM restore_anchor_v1.step s ORDER BY s.seq DESC LIMIT 1 $fn$;
CREATE FUNCTION restore_anchor_v1.advance(old_seq bigint,old_digest text,new_digest text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE now_at restore_anchor_v1.step%ROWTYPE;
 BEGIN
 LOCK TABLE restore_anchor_v1.step IN SHARE ROW EXCLUSIVE MODE;
 SELECT * INTO now_at FROM restore_anchor_v1.step s ORDER BY s.seq DESC LIMIT 1;
 IF old_seq IS NULL OR old_digest IS NULL OR new_digest IS NULL OR new_digest !~ '^[a-f0-9]{64}$'
  OR now_at.seq IS DISTINCT FROM old_seq OR now_at.digest IS DISTINCT FROM old_digest THEN RETURN false; END IF;
 INSERT INTO restore_anchor_v1.step(seq,digest) VALUES(old_seq+1,new_digest);
 RETURN true;
 END; $fn$;
REVOKE ALL ON FUNCTION restore_anchor_v1.no_change(),restore_anchor_v1.read(),restore_anchor_v1.advance(bigint,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA restore_anchor_v1 TO restore_anchor_writer;
GRANT EXECUTE ON FUNCTION restore_anchor_v1.read(),restore_anchor_v1.advance(bigint,text,text) TO restore_anchor_writer;
COMMIT;
