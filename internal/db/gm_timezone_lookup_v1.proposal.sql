-- Proposal only, not live. Apply as snapshot_owner after 048 and before the
-- recovery gate. pg_catalog.pg_timezone_names reads every time zone file from disk
-- on each query (~23 ms); one GM job asked it 466 times. The same exact names are
-- kept in an indexed, read-only table. A PostgreSQL time zone data update needs a
-- new reviewed migration; until then an unknown new name is refused, never accepted.
-- AT TIME ZONE loads the one matching file of the running server, so a name that
-- was removed from the server's data raises an error and is refused as well.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $check$ BEGIN
 IF current_user<>'snapshot_owner' OR session_user<>'snapshot_owner' THEN RAISE EXCEPTION 'time zone lookup authority'; END IF;
END $check$;
CREATE TABLE snapshot_v1.known_time_zone(name text COLLATE "C" PRIMARY KEY);
INSERT INTO snapshot_v1.known_time_zone SELECT DISTINCT name FROM pg_catalog.pg_timezone_names;
REVOKE ALL ON snapshot_v1.known_time_zone FROM PUBLIC;
ALTER TABLE snapshot_v1.known_time_zone ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.known_time_zone FORCE ROW LEVEL SECURITY;
CREATE POLICY known_time_zone_read ON snapshot_v1.known_time_zone FOR SELECT TO snapshot_owner USING(true);
DO $swap$ DECLARE f regprocedure; body text; slow text:='SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name=b.time_zone'; found int:=0; BEGIN
 FOR f IN SELECT p.oid::regprocedure FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='snapshot_v1' AND p.proname IN ('a13_derived_source_lineage_current','a14_review_ga4_current') LOOP
  body:=pg_get_functiondef(f);
  IF (length(body)-length(replace(body,slow,'')))<>length(slow) THEN RAISE EXCEPTION 'unexpected function body'; END IF;
  EXECUTE replace(body,slow,'SELECT 1 FROM snapshot_v1.known_time_zone z WHERE z.name=b.time_zone COLLATE "C" AND (clock_timestamp() AT TIME ZONE z.name) IS NOT NULL');
  found:=found+1;
 END LOOP;
 IF found<>2 THEN RAISE EXCEPTION 'unexpected function set'; END IF;
END $swap$;
COMMIT;
