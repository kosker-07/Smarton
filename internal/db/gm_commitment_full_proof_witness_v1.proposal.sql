-- Review-only distinct full-canonical-proof-bound live source witness.
-- Existing metadata row lock cannot satisfy this witness. No raw source or
-- storage authority; no provider/hold/claim. Reuses restricted pgrowlocks and
-- independent custody scope; separate private row, no direct LOGIN table ACL.
BEGIN;
DO $pin$ DECLARE q record; got text; BEGIN
 FOR q IN SELECT * FROM (VALUES
 ('gm_projection_v1.enrollment_expiry(text,text)','6bb53a55bd5309b17a7dfe055ba3deb106274852b490a9203e7fd2317afc24bb'),
 ('gm_projection_v1.source_parity()','e2fae28befc4ceb896c2533873eba95896c00e5f0bbe2cf000d391f20f818902'),
 ('gm_projection_v1.gm_handoff_status(text,text,text,text)','f5915403f2f8c63fefbf3de30e539bbe4b975cece85d81e215e333ebbefc3b06'),
 ('gm_projection_v1.a02a14_review_a01_source(text,text,text,bigint,text)','3eb21bf98c6b933ededc1fb6ac1d58016a3730ec6c9b6a2ceec9a8c1b727b449'),
 ('gm_projection_v1.a02_review_sources_current(text,text,text,text,bigint,text,bigint,text)','2a502bc6ae0a95c84d1b7fedae1ae1e8bddfd9d8d40156b6e56fb52ae781c6e9'),
 ('gm_projection_v1.a14_review_ga4_current(text,text,text,text,bigint,text)','81d12c6eff44988abf0f90b5855424e89e0ac46b09ff1c9e60b59adc0036c4c7'),
 ('gm_projection_v1.a14_review_aggregate_source(text,text,text,bigint)','2af385635c6461aa6d6b6ef3cc34b9ecdc9d990230aa4885da7c0a2ef5cc80c4'),
 ('gm_projection_v1.a14_review_source_rows(text,text,text,text,bigint,text,bigint,text)','9096b274a4d8ec9378ea0e260b7f640919848d3fd483f67a347355705db572ae'),
 ('gm_projection_v1.a14_review_sources_current(text,text,text,text,bigint,text,bigint,text)','8d011fcc3bc773119b0dee3639b2f8b49e7561c3b72f8181865c98ad68bea165'),
 ('gm_projection_v1.review_a02_a14_rows(text,text,text,bigint,text,text)','010ab9411d13626e52f46cf34c44773e7cbd0b31e4ae9a75b0442185e33e4d0d'),
 ('gm_projection_v1.a02_a14_accepted_current(text,text,text,bigint,text,text)','df4ae554cada22a4eb6be10ccf541b0b1a7e6a871484960b3cd7f9336936f78c'),
 ('gm_projection_v1.gm_a02_a14_handoff_current(text,text,text,text)','de843252320adfbd69d45a19a65053321a29f5431903d6c181667fcd49001ea6'),
 ('gm_projection_v1.a13_derived_source_lineage_current(text,text,text,text,bigint,text)','5fbbe6800efa33c3e863f16bb82bcb32b1dff007fa94830868dcec713ce058d2'),
 ('gm_projection_v1.a02a14_review_a01_bind(text,text)','ac3bf812a5be71ebabed5e3536279e30a1c737a0b3ce320a5490097b6c20794d'),
 ('gm_commitment_v1.profile_scope()','487aabfafce9821d100c6ab7c644d730a520e1fc161dae4bbce4e01331de6ccb'),
 ('profile_v1.gm_plan_profile_commitments()','fefb2f57433f8ae53932ac79a584106e3baf6ef69638b91877cda49a3a6b69ea'),
 ('profile_v1.gm_plan_locked_profile_payloads()','b682b3559cc7e00c66a8420e2bc5a5e1aa49521ee95ffca885113b415bcb1801'),
 ('gm_witness_v1.locked_source_enrollment()','c21548d403df575dc3c9a016f1fdc920ad89e7d0e8f3bd255e3e80c50daf6cd1'),
 ('gm_witness_v1.custody_scope()','06cc148dea9e4939c5d5829ac53474968bb473cb0cf8f333bc0e7ddc7481c902'),
 ('gm_witness_v1.role_ok(name)','2d7f392ace66adda50e81ec2e6b6b45a0734c53f8f8958fd9c1564086b9449f0')
 ) x(signature,digest) LOOP
  SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') INTO got FROM pg_proc p WHERE p.oid=to_regprocedure(q.signature)
    AND p.proowner=(CASE WHEN q.signature LIKE 'profile_v1.%' THEN 'profile_owner' ELSE 'snapshot_owner' END)::regrole
    AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp';
  IF got IS DISTINCT FROM q.digest THEN RAISE EXCEPTION 'full source proof helper differs: %',q.signature; END IF;
 END LOOP;
 IF NOT EXISTS(SELECT 1 FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pgrowlocks' AND n.nspname='gm_witness_ext') THEN RAISE EXCEPTION 'restricted witness extension required'; END IF;
END;$pin$;
CREATE SCHEMA gm_full_witness_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_full_witness_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;
CREATE TABLE gm_full_witness_v1.source_row(
 enrollment_sha text PRIMARY KEY CHECK(enrollment_sha~'^[a-f0-9]{64}$'), expires_at bigint NOT NULL
);
CREATE TABLE gm_full_witness_v1.observation(
 custody_xid xid8 PRIMARY KEY,custody_pid integer NOT NULL,
 enrollment_sha text NOT NULL,custody_sha text NOT NULL,private_sha text NOT NULL,expires_at bigint NOT NULL,
 source_xid xid NOT NULL,source_pid integer NOT NULL
);
ALTER TABLE gm_full_witness_v1.source_row ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_full_witness_v1.source_row FORCE ROW LEVEL SECURITY;
ALTER TABLE gm_full_witness_v1.observation ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_full_witness_v1.observation FORCE ROW LEVEL SECURITY;
CREATE POLICY full_source_read ON gm_full_witness_v1.source_row FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_plan_projector','customer_strategy_gm_custody_reader') AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE gm_commitment_v1.enrollment_sha(e)=source_row.enrollment_sha));
CREATE POLICY full_source_lock ON gm_full_witness_v1.source_row FOR UPDATE TO snapshot_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE gm_commitment_v1.enrollment_sha(e)=source_row.enrollment_sha)) WITH CHECK(false);
CREATE POLICY full_obs_read ON gm_full_witness_v1.observation FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_gm_custody_reader' AND custody_xid=pg_current_xact_id_if_assigned() AND custody_pid=pg_backend_pid());
CREATE POLICY full_obs_insert ON gm_full_witness_v1.observation FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='customer_strategy_gm_custody_reader' AND custody_xid=pg_current_xact_id() AND custody_pid=pg_backend_pid());
CREATE POLICY full_obs_delete ON gm_full_witness_v1.observation FOR DELETE TO snapshot_owner
 USING(session_user='customer_strategy_gm_custody_reader' AND custody_xid=pg_current_xact_id_if_assigned() AND custody_pid=pg_backend_pid());
REVOKE ALL ON ALL TABLES IN SCHEMA gm_full_witness_v1 FROM PUBLIC;
CREATE FUNCTION gm_full_witness_v1.role_exact(r name) RETURNS boolean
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
CREATE FUNCTION gm_full_witness_v1.publish() RETURNS TABLE(
 enrollment_sha256 text,seal_sha256 text,source_tuple_sha256 text,brand_sha256 text,goals_caps_sha256 text,expires_at bigint,
 canonical_sources_current boolean,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE p record; w gm_full_witness_v1.source_row%ROWTYPE;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_full_witness_v1.role_exact(session_user) THEN RETURN; END IF;
 SELECT * INTO p FROM gm_projection_v1.source_parity();
 IF NOT FOUND OR p.canonical_sources_current IS DISTINCT FROM true OR p.source_access_authorized IS DISTINCT FROM false OR p.storage_read_authorized IS DISTINCT FROM false THEN RETURN; END IF;
 -- This distinct row can only be locked AFTER the full live canonical proof.
 -- No duplicate publisher waiting indefinitely; fail closed on contention.
 -- NOWAIT error aborts and denies; no EXCEPTION subtransaction, which
 -- can obscure actual row locker XID/PID to pgrowlocks.
 SELECT * INTO w FROM gm_full_witness_v1.source_row x WHERE (x.enrollment_sha,x.expires_at)=(p.enrollment_sha256,p.expires_at) FOR UPDATE NOWAIT;
 IF NOT FOUND THEN RETURN; END IF;
 IF w.expires_at<=extract(epoch FROM clock_timestamp()) OR NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid=726485108::oid AND l.objsubid=1) THEN RETURN; END IF;
 RETURN QUERY SELECT p.enrollment_sha256,p.seal_sha256,p.source_tuple_sha256,p.brand_sha256,p.goals_caps_sha256,p.expires_at,true,false,false;
 END;$f$;
CREATE FUNCTION gm_full_witness_v1.live_source(base_sha text,expiry bigint) RETURNS TABLE(source_xid xid,source_pid integer)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE tid_value tid;r record;actual_pid integer;actual_xid xid;
 BEGIN
 IF session_user<>'customer_strategy_gm_custody_reader' OR NOT gm_full_witness_v1.role_exact('gm_plan_projector'::name) OR base_sha IS NULL OR expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 SELECT x.ctid INTO tid_value FROM gm_full_witness_v1.source_row x WHERE (x.enrollment_sha,x.expires_at)=(base_sha,expiry);
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO r FROM gm_witness_ext.pgrowlocks('gm_full_witness_v1.source_row') x WHERE x.locked_row=tid_value;
 IF NOT FOUND OR r.multi IS DISTINCT FROM false OR cardinality(r.xids)<>1 OR cardinality(r.pids)<>1 OR r.modes IS DISTINCT FROM ARRAY['For Update']::text[] THEN RETURN; END IF;
 actual_pid:=r.pids[1];actual_xid:=r.xids[1];
 IF actual_pid IS NULL OR actual_pid=pg_backend_pid() OR actual_xid IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_stat_activity a WHERE a.pid=actual_pid AND a.datname=current_database() AND a.usename='gm_plan_projector')
 OR NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=actual_pid AND l.locktype='transactionid' AND l.transactionid=actual_xid AND l.mode='ExclusiveLock' AND l.granted)
 OR NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=actual_pid AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid=726485108::oid AND l.objsubid=1)
 THEN RETURN; END IF;
 RETURN QUERY SELECT actual_xid,actual_pid;
 END;$f$;
CREATE FUNCTION gm_full_witness_v1.observe_begin() RETURNS TABLE(
 enrollment_sha256 text,custody_sha256 text,private_sources_sha256 text,expires_at bigint,
 canonical_sources_current boolean,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE s record;w record;
 BEGIN
 IF session_user<>'customer_strategy_gm_custody_reader' OR NOT gm_full_witness_v1.role_exact(session_user) THEN RETURN; END IF;
 SELECT * INTO s FROM gm_witness_v1.custody_scope();
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO w FROM gm_full_witness_v1.live_source(s.enrollment_sha,s.expiry);
 IF NOT FOUND THEN RETURN; END IF;
 INSERT INTO gm_full_witness_v1.observation(custody_xid,custody_pid,enrollment_sha,custody_sha,private_sha,expires_at,source_xid,source_pid)
 VALUES(pg_current_xact_id(),pg_backend_pid(),s.enrollment_sha,s.custody_sha,s.private_sha,s.expiry,w.source_xid,w.source_pid)
 ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT s.enrollment_sha,s.custody_sha,s.private_sha,s.expiry,true,false,false;
 END;$f$;
CREATE FUNCTION gm_full_witness_v1.observe_finish() RETURNS TABLE(
 enrollment_sha256 text,custody_sha256 text,private_sources_sha256 text,expires_at bigint,
 canonical_sources_current boolean,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE o gm_full_witness_v1.observation%ROWTYPE;s record;w record;
 BEGIN
 IF session_user<>'customer_strategy_gm_custody_reader' OR NOT gm_full_witness_v1.role_exact(session_user) THEN RETURN; END IF;
 DELETE FROM gm_full_witness_v1.observation x WHERE x.custody_xid=pg_current_xact_id_if_assigned() AND x.custody_pid=pg_backend_pid() RETURNING x.* INTO o;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO s FROM gm_witness_v1.custody_scope();
 IF NOT FOUND OR (s.enrollment_sha,s.custody_sha,s.private_sha,s.expiry) IS DISTINCT FROM (o.enrollment_sha,o.custody_sha,o.private_sha,o.expires_at) THEN RETURN; END IF;
 SELECT * INTO w FROM gm_full_witness_v1.live_source(s.enrollment_sha,s.expiry);
 IF NOT FOUND OR (w.source_xid,w.source_pid) IS DISTINCT FROM (o.source_xid,o.source_pid) THEN RETURN; END IF;
 RETURN QUERY SELECT s.enrollment_sha,s.custody_sha,s.private_sha,s.expiry,true,false,false;
 END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_full_witness_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_full_witness_v1 TO gm_plan_projector,customer_strategy_gm_custody_reader;
GRANT EXECUTE ON FUNCTION gm_full_witness_v1.publish() TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_full_witness_v1.observe_begin(),gm_full_witness_v1.observe_finish() TO customer_strategy_gm_custody_reader;
RESET ROLE;
COMMIT;
