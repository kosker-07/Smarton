-- Stateless current callback reversal; existing full proof/custody state and
-- original role allowlist preserved, no role or table changes.
BEGIN;
SET LOCAL ROLE snapshot_owner;
DO $pre$ BEGIN
 PERFORM pg_advisory_xact_lock(726485108::bigint);
 PERFORM pg_advisory_xact_lock(726485109::bigint);
 IF (SELECT prosrc FROM pg_proc WHERE oid=to_regprocedure('gm_full_witness_v1.role_exact(name)')) IS DISTINCT FROM $expected$
 SELECT gm_witness_v1.role_ok(r)
 AND has_schema_privilege(r,'gm_full_witness_v1','USAGE') AND NOT has_schema_privilege(r,'gm_full_witness_v1','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='gm_full_witness_v1' AND has_function_privilege(r,p.oid,'EXECUTE')
 AND NOT(p.oid=ANY(CASE WHEN r='gm_plan_projector' THEN ARRAY[to_regprocedure('gm_full_witness_v1.publish()')::oid,to_regprocedure('gm_full_witness_v1.source_current()')::oid] ELSE ARRAY[to_regprocedure('gm_full_witness_v1.observe_begin()')::oid,to_regprocedure('gm_full_witness_v1.observe_current()')::oid,to_regprocedure('gm_full_witness_v1.observe_finish()')::oid] END)))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_projection_v1','gm_full_witness_v1') AND c.relkind IN ('r','p','v','m','f')
 AND (has_any_column_privilege(r,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 AND CASE WHEN r='gm_plan_projector' THEN has_schema_privilege(r,'gm_projection_v1','USAGE') AND NOT has_schema_privilege(r,'gm_projection_v1','CREATE')
 AND NOT has_schema_privilege(r,'snapshot_v1','USAGE') AND NOT has_schema_privilege(r,'profile_v1','USAGE') AND NOT has_schema_privilege(r,'gm_custody_v1','USAGE')
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_custody_v1','gm_projection_v1') AND has_function_privilege(r,p.oid,'EXECUTE') AND p.oid<>to_regprocedure('gm_projection_v1.source_parity()')::oid)
 ELSE gm_custody_v1.role_exact(r) AND NOT has_schema_privilege(r,'gm_projection_v1','USAGE') END
 $expected$
 THEN RAISE EXCEPTION 'current callback role boundary differs';END IF;
END;$pre$;
CREATE OR REPLACE FUNCTION gm_full_witness_v1.role_exact(r name) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT gm_witness_v1.role_ok(r)
 AND has_schema_privilege(r,'gm_full_witness_v1','USAGE') AND NOT has_schema_privilege(r,'gm_full_witness_v1','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='gm_full_witness_v1' AND has_function_privilege(r,p.oid,'EXECUTE')
 AND NOT(p.oid=ANY(CASE WHEN r='gm_plan_projector' THEN ARRAY[to_regprocedure('gm_full_witness_v1.publish()')::oid] ELSE ARRAY[to_regprocedure('gm_full_witness_v1.observe_begin()')::oid,to_regprocedure('gm_full_witness_v1.observe_finish()')::oid] END)))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_projection_v1','gm_full_witness_v1') AND c.relkind IN ('r','p','v','m','f')
 AND (has_any_column_privilege(r,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 AND CASE WHEN r='gm_plan_projector' THEN has_schema_privilege(r,'gm_projection_v1','USAGE') AND NOT has_schema_privilege(r,'gm_projection_v1','CREATE')
 AND NOT has_schema_privilege(r,'snapshot_v1','USAGE') AND NOT has_schema_privilege(r,'profile_v1','USAGE') AND NOT has_schema_privilege(r,'gm_custody_v1','USAGE')
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_custody_v1','gm_projection_v1') AND has_function_privilege(r,p.oid,'EXECUTE') AND p.oid<>to_regprocedure('gm_projection_v1.source_parity()')::oid)
 ELSE gm_custody_v1.role_exact(r) AND NOT has_schema_privilege(r,'gm_projection_v1','USAGE') END
 $f$;
DROP FUNCTION gm_full_witness_v1.source_current();
DROP FUNCTION gm_full_witness_v1.observe_current();
RESET ROLE;
COMMIT;
