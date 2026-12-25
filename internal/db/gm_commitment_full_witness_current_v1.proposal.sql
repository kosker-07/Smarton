-- Review-only same-transaction current() callbacks for actual metadata peer.
-- Source full proof row may only be locked by existing publish() after full
-- canonical checks. Re-read actual private row locker on same server tx;
-- all canonical locks remain held, absolute bounded enrollment expiry checked.
-- No raw read, output authority flags false, no caller transaction IDs.
BEGIN;
SET LOCAL ROLE snapshot_owner;
DO $pin$ BEGIN
 IF (SELECT prosrc FROM pg_proc WHERE oid=to_regprocedure('gm_full_witness_v1.role_exact(name)')) IS DISTINCT FROM $expected$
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
 $expected$
 THEN RAISE EXCEPTION 'exact full witness role boundary differs'; END IF;
END;$pin$;
CREATE OR REPLACE FUNCTION gm_full_witness_v1.role_exact(r name) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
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
 $f$;
CREATE FUNCTION gm_full_witness_v1.source_current() RETURNS TABLE(
 enrollment_sha256 text,seal_sha256 text,source_tuple_sha256 text,brand_sha256 text,goals_caps_sha256 text,expires_at bigint,
 canonical_sources_current boolean,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE;tid_value tid;r record;brand text;goals text;enrolled_sha text;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_full_witness_v1.role_exact(session_user)
 OR pg_current_xact_id_if_assigned() IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid=726485108::oid AND l.objsubid=1)
 THEN RETURN; END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR e.expiry<=extract(epoch FROM clock_timestamp()) OR NOT gm_commitment_v1.approved(e) THEN RETURN; END IF;
 enrolled_sha:=gm_commitment_v1.enrollment_sha(e);
 SELECT x.ctid INTO tid_value FROM gm_full_witness_v1.source_row x WHERE (x.enrollment_sha,x.expires_at)=(enrolled_sha,e.expiry);
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO r FROM gm_witness_ext.pgrowlocks('gm_full_witness_v1.source_row') x WHERE x.locked_row=tid_value;
 IF NOT FOUND OR r.multi IS DISTINCT FROM false OR cardinality(r.xids)<>1 OR cardinality(r.pids)<>1 OR r.modes IS DISTINCT FROM ARRAY['For Update']::text[]
 OR r.pids[1] IS DISTINCT FROM pg_backend_pid()
 OR NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='transactionid' AND l.transactionid=r.xids[1] AND l.mode='ExclusiveLock' AND l.granted)
 OR NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid=726485108::oid AND l.objsubid=1)
 OR e.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 -- These exact sealed descriptors were verified by publish() in this SAME
 -- source transaction; no raw bytes leave profile owner, no second full proof
 -- re-execution needed while its canonical locks and exact expiry remain held.
 SELECT x->>2 INTO brand FROM jsonb_array_elements(e.sources) x WHERE x->>0='versioned_brand_facts';
 SELECT x->>2 INTO goals FROM jsonb_array_elements(e.sources) x WHERE x->>0='approved_goals_caps';
 IF brand IS NULL OR goals IS NULL THEN RETURN; END IF;
 RETURN QUERY SELECT enrolled_sha,e.seal,e.source_tuple,brand,goals,e.expiry,true,false,false;
 END;$f$;
CREATE FUNCTION gm_full_witness_v1.observe_current() RETURNS TABLE(
 enrollment_sha256 text,custody_sha256 text,private_sources_sha256 text,expires_at bigint,
 canonical_sources_current boolean,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE o gm_full_witness_v1.observation%ROWTYPE;s record;w record;
 BEGIN
 IF session_user<>'customer_strategy_gm_custody_reader' OR NOT gm_full_witness_v1.role_exact(session_user) THEN RETURN; END IF;
 SELECT * INTO o FROM gm_full_witness_v1.observation x WHERE x.custody_xid=pg_current_xact_id_if_assigned() AND x.custody_pid=pg_backend_pid();
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO s FROM gm_witness_v1.custody_scope();
 IF NOT FOUND OR (s.enrollment_sha,s.custody_sha,s.private_sha,s.expiry) IS DISTINCT FROM (o.enrollment_sha,o.custody_sha,o.private_sha,o.expires_at) THEN RETURN; END IF;
 SELECT * INTO w FROM gm_full_witness_v1.live_source(s.enrollment_sha,s.expiry);
 IF NOT FOUND OR (w.source_xid,w.source_pid) IS DISTINCT FROM (o.source_xid,o.source_pid) THEN RETURN; END IF;
 RETURN QUERY SELECT s.enrollment_sha,s.custody_sha,s.private_sha,s.expiry,true,false,false;
 END;$f$;
REVOKE ALL ON FUNCTION gm_full_witness_v1.source_current(),gm_full_witness_v1.observe_current() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gm_full_witness_v1.source_current() TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_full_witness_v1.observe_current() TO customer_strategy_gm_custody_reader;
RESET ROLE;
COMMIT;
