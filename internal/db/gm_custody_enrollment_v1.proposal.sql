-- Review-only independent storage custodian enrollment and transaction-local
-- metadata witness. No raw data or filesystem authority. Requires exact
-- gm_commitment_enrollment_v1 proposal. No production identities created.
BEGIN;
DO $pre$
DECLARE n text; r record;
BEGIN
 IF to_regclass('gm_commitment_v1.enrollment') IS NULL
 OR to_regclass('gm_commitment_v1.decision') IS NULL
 OR to_regprocedure('gm_commitment_v1.enrollment_sha(gm_commitment_v1.enrollment)') IS NULL
 OR to_regprocedure('gm_commitment_v1.locked_enrollment()') IS NULL THEN
  RAISE EXCEPTION 'independent GM metadata enrollment required';
 END IF;
 FOREACH n IN ARRAY ARRAY['customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader'] LOOP
  SELECT * INTO r FROM pg_roles WHERE rolname=n;
  IF NOT FOUND OR NOT r.rolcanlogin OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication
   OR EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
   OR EXISTS(SELECT 1 FROM pg_namespace z WHERE z.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1') AND (has_schema_privilege(r.oid,z.oid,'USAGE') OR has_schema_privilege(r.oid,z.oid,'CREATE')))
   OR EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace z ON z.oid=p.pronamespace WHERE z.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1') AND has_function_privilege(r.oid,p.oid,'EXECUTE'))
   OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace z ON z.oid=c.relnamespace WHERE z.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r.oid,c.oid,'DELETE,TRUNCATE,TRIGGER')))
   THEN RAISE EXCEPTION 'independent custody role missing or unsafe'; END IF;
 END LOOP;
END;$pre$;
CREATE SCHEMA gm_custody_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_custody_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_custody_v1.enrollment(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 gm_enrollment_sha text NOT NULL CHECK(gm_enrollment_sha~'^[a-f0-9]{64}$'),
 tenant text NOT NULL CHECK(length(tenant) BETWEEN 1 AND 96),
 subject text NOT NULL CHECK(subject~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 job text NOT NULL CHECK(job~'^[A-Za-z0-9_-]{1,64}$'),
 worker text NOT NULL CHECK(worker~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 scope text NOT NULL CHECK(scope~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 planner_login name NOT NULL CHECK(planner_login='gm_plan_projector'),
 storage_approver_login name NOT NULL CHECK(storage_approver_login='customer_strategy_gm_custody_approver'),
 storage_reader_login name NOT NULL CHECK(storage_reader_login='customer_strategy_gm_custody_reader'),
 expiry bigint NOT NULL,
 private_sources jsonb NOT NULL CHECK(jsonb_typeof(private_sources)='array' AND jsonb_array_length(private_sources)=4)
);
CREATE TABLE gm_custody_v1.decision(
 custody_sha text NOT NULL CHECK(custody_sha~'^[a-f0-9]{64}$'),
 gm_enrollment_sha text NOT NULL CHECK(gm_enrollment_sha~'^[a-f0-9]{64}$'),
 custodian name NOT NULL CHECK(custodian='customer_strategy_gm_custody_approver'),
 action text NOT NULL CHECK(action IN ('approve','revoke')),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(custody_sha,gm_enrollment_sha,action)
);
ALTER TABLE gm_custody_v1.enrollment ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_custody_v1.enrollment FORCE ROW LEVEL SECURITY;
ALTER TABLE gm_custody_v1.decision ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_custody_v1.decision FORCE ROW LEVEL SECURITY;
CREATE POLICY enrollment_read ON gm_custody_v1.enrollment FOR SELECT TO snapshot_owner USING(session_user IN ('snapshot_owner','customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader'));
CREATE POLICY enrollment_lock ON gm_custody_v1.enrollment FOR UPDATE TO snapshot_owner USING(session_user IN ('customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader')) WITH CHECK(false);
CREATE POLICY enrollment_offline_insert ON gm_custody_v1.enrollment FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
CREATE POLICY decision_read ON gm_custody_v1.decision FOR SELECT TO snapshot_owner USING(session_user IN ('snapshot_owner','customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader'));
CREATE POLICY decision_insert ON gm_custody_v1.decision FOR INSERT TO snapshot_owner WITH CHECK(session_user='customer_strategy_gm_custody_approver' AND custodian=session_user AND EXISTS(SELECT 1 FROM gm_custody_v1.enrollment e WHERE e.gm_enrollment_sha=decision.gm_enrollment_sha));
REVOKE ALL ON ALL TABLES IN SCHEMA gm_custody_v1 FROM PUBLIC;
CREATE FUNCTION gm_custody_v1.record_sha(c gm_custody_v1.enrollment) RETURNS text
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT encode(sha256(convert_to(jsonb_build_array('gm-storage-custody-v1',to_jsonb(c))::text,'UTF8')),'hex')
 $f$;
CREATE FUNCTION gm_custody_v1.role_exact(r name) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT r IN ('customer_strategy_gm_custody_approver','customer_strategy_gm_custody_reader')
 AND EXISTS(SELECT 1 FROM pg_roles x WHERE x.rolname=r AND x.rolcanlogin AND NOT(x.rolsuper OR x.rolbypassrls OR x.rolcreaterole OR x.rolcreatedb OR x.rolinherit OR x.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=x.oid OR m.roleid=x.oid))
 AND NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1') AND (has_schema_privilege(r,n.oid,'USAGE') OR has_schema_privilege(r,n.oid,'CREATE')))
 AND has_schema_privilege(r,'gm_custody_v1','USAGE') AND NOT has_schema_privilege(r,'gm_custody_v1','CREATE')
 AND CASE WHEN r='customer_strategy_gm_custody_approver' THEN to_regprocedure('gm_custody_v1.decide(text,text,text)') IS NOT NULL ELSE to_regprocedure('gm_custody_v1.locked_metadata()') IS NOT NULL AND to_regprocedure('gm_custody_v1.witness_current(text,text,text,integer)') IS NOT NULL END
 AND NOT EXISTS(SELECT 1 FROM pg_proc f JOIN pg_namespace n ON n.oid=f.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1') AND has_function_privilege(r,f.oid,'EXECUTE') AND NOT(f.oid=ANY(ARRAY[
  CASE WHEN r='customer_strategy_gm_custody_approver' THEN to_regprocedure('gm_custody_v1.decide(text,text,text)')::oid ELSE to_regprocedure('gm_custody_v1.locked_metadata()')::oid END,
  CASE WHEN r='customer_strategy_gm_custody_approver' THEN to_regprocedure('gm_custody_v1.decide(text,text,text)')::oid ELSE to_regprocedure('gm_custody_v1.witness_current(text,text,text,integer)')::oid END])))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(r,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 $f$;
CREATE FUNCTION gm_custody_v1.matches(c gm_custody_v1.enrollment,e gm_commitment_v1.enrollment) RETURNS boolean
 LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE p jsonb; refs jsonb; x jsonb;
 BEGIN
 IF c.gm_enrollment_sha IS DISTINCT FROM encode(sha256(convert_to(to_jsonb(e)::text,'UTF8')),'hex')
 OR c.gm_enrollment_sha IS DISTINCT FROM gm_commitment_v1.enrollment_sha(e)
 OR (c.tenant,c.subject,c.job,c.worker,c.generation,c.scope,c.expiry) IS DISTINCT FROM (e.tenant,e.subject,e.job,e.worker,e.generation,e.scope,e.expiry)
 OR c.planner_login<>'gm_plan_projector' OR c.storage_approver_login<>'customer_strategy_gm_custody_approver' OR c.storage_reader_login<>'customer_strategy_gm_custody_reader' THEN RETURN false; END IF;
 IF (SELECT array_agg(z->>0 ORDER BY (z->>0) COLLATE "C") FROM jsonb_array_elements(e.sources) z)
 IS DISTINCT FROM ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report','approved_goals_caps','versioned_brand_facts'] THEN RETURN false; END IF;
 FOR x IN SELECT z FROM jsonb_array_elements(e.sources) z LOOP
  IF jsonb_typeof(x)<>'array' OR jsonb_array_length(x)<>6 OR coalesce(x->>1,'')!~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR coalesce(x->>2,'')!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
  IF x->>0 LIKE 'A%' THEN
   IF coalesce(x->>3,'')!~'^[A-Za-z0-9_-]{1,64}$' OR x->>3=e.job OR jsonb_typeof(x->4)<>'number' OR coalesce(x->>4,'') NOT IN ('1','2') OR coalesce(x->>5,'')!~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' THEN RETURN false;END IF;
  ELSIF x->>3 IS NOT NULL OR x->>4 IS NOT NULL OR x->>5 IS NOT NULL THEN RETURN false;END IF;
 END LOOP;
 IF (SELECT count(DISTINCT z->>1) FROM jsonb_array_elements(e.sources) z)<>6
 OR (SELECT count(DISTINCT z->>2) FROM jsonb_array_elements(e.sources) z)<>6
 OR (SELECT count(DISTINCT z->>3) FROM jsonb_array_elements(e.sources) z)<>4 THEN RETURN false;END IF;
 SELECT jsonb_agg(z ORDER BY (z->>0) COLLATE "C") FILTER (WHERE z->>0 LIKE 'A%'),
        jsonb_agg(jsonb_build_array(z->>0,z->>1,z->>2) ORDER BY (z->>0) COLLATE "C")
 INTO p,refs FROM jsonb_array_elements(e.sources) z;
 RETURN c.private_sources IS NOT DISTINCT FROM p AND encode(sha256(convert_to(refs::text,'UTF8')),'hex')=e.source_tuple;
 END;$f$;
CREATE FUNCTION gm_custody_v1.lock_pair() RETURNS void
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN
  -- Same exact independent metadata lock, then distinct custody revocation lock.
  -- Exclusive locks deliberately serialize and DO NOT bridge transactions.
  PERFORM pg_advisory_xact_lock(726485108::bigint);
  PERFORM pg_advisory_xact_lock(726485109::bigint);
 END;$f$;
CREATE FUNCTION gm_custody_v1.base_approved(e gm_commitment_v1.enrollment) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT (SELECT count(*) FROM gm_commitment_v1.decision d WHERE d.enrollment_sha=gm_commitment_v1.enrollment_sha(e) AND d.action='approve' AND d.principal IN ('gm_plan_owner_approver','gm_plan_source_approver'))=2
 AND NOT EXISTS(SELECT 1 FROM gm_commitment_v1.decision d WHERE d.enrollment_sha=gm_commitment_v1.enrollment_sha(e) AND d.action='revoke')
 $f$;
CREATE FUNCTION gm_custody_v1.decide(base_sha text,expected_sha text,action_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE c gm_custody_v1.enrollment%ROWTYPE;e gm_commitment_v1.enrollment%ROWTYPE;
 BEGIN
 IF session_user<>'customer_strategy_gm_custody_approver' OR NOT gm_custody_v1.role_exact(session_user)
 OR coalesce(base_sha,'')!~'^[a-f0-9]{64}$' OR coalesce(expected_sha,'')!~'^[a-f0-9]{64}$'
 OR action_value IS NULL OR action_value NOT IN ('approve','revoke') THEN RETURN false;END IF;
 PERFORM gm_custody_v1.lock_pair();
 SELECT * INTO c FROM gm_custody_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR c.gm_enrollment_sha<>base_sha OR gm_custody_v1.record_sha(c)<>expected_sha THEN RETURN false;END IF;
 IF action_value='approve' THEN
  SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
  IF NOT FOUND OR NOT gm_custody_v1.matches(c,e) OR NOT gm_custody_v1.base_approved(e)
   OR c.expiry<=extract(epoch FROM clock_timestamp())
   OR EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=expected_sha AND d.gm_enrollment_sha=base_sha AND d.action='revoke') THEN RETURN false;END IF;
 END IF;
 -- Revocation still works on expired/superseded exact custody record.
 INSERT INTO gm_custody_v1.decision(custody_sha,gm_enrollment_sha,custodian,action) VALUES(expected_sha,base_sha,session_user,action_value) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$f$;
CREATE FUNCTION gm_custody_v1.locked_metadata() RETURNS TABLE(
 gm_enrollment_sha256 text,custody_sha256 text,private_sources_sha256 text,expires_at bigint,
 custody_backend_pid integer,custody_transaction_id text,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE c gm_custody_v1.enrollment%ROWTYPE;e gm_commitment_v1.enrollment%ROWTYPE;cs text;
 BEGIN
 IF session_user<>'customer_strategy_gm_custody_reader' OR NOT gm_custody_v1.role_exact(session_user) THEN RETURN; END IF;
 PERFORM gm_custody_v1.lock_pair();
 SELECT * INTO c FROM gm_custody_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR NOT gm_custody_v1.matches(c,e) OR NOT gm_custody_v1.base_approved(e) OR c.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 cs:=gm_custody_v1.record_sha(c);
 IF NOT EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=cs AND d.gm_enrollment_sha=c.gm_enrollment_sha AND d.action='approve')
 OR EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=cs AND d.gm_enrollment_sha=c.gm_enrollment_sha AND d.action='revoke') THEN RETURN;END IF;
 IF (SELECT count(*) FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ExclusiveLock' AND l.granted AND l.classid=0::oid AND l.objid IN (726485108::oid,726485109::oid) AND l.objsubid=1)<>2 THEN RETURN;END IF;
 IF c.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 -- Transaction identity is a local diagnostic witness, NOT a bearer token.
 -- No canonical source proof, actual storage-owner peer, or shared source
 -- transaction is established here. Never use this result for file reads.
 RETURN QUERY SELECT c.gm_enrollment_sha,cs,encode(sha256(convert_to(c.private_sources::text,'UTF8')),'hex'),c.expiry,pg_backend_pid(),pg_current_xact_id()::text,false,false;
 END;$f$;
CREATE FUNCTION gm_custody_v1.witness_current(base_sha text,expected_sha text,expected_xid text,expected_pid integer) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN
 IF session_user<>'customer_strategy_gm_custody_reader' OR NOT gm_custody_v1.role_exact(session_user)
 OR expected_pid IS DISTINCT FROM pg_backend_pid() OR expected_xid IS DISTINCT FROM pg_current_xact_id_if_assigned()::text
 OR expected_xid IS NULL OR (SELECT count(*) FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ExclusiveLock' AND l.granted AND l.classid=0::oid AND l.objid IN (726485108::oid,726485109::oid) AND l.objsubid=1)<>2 OR coalesce(base_sha,'')!~'^[a-f0-9]{64}$' OR coalesce(expected_sha,'')!~'^[a-f0-9]{64}$' THEN RETURN false;END IF;
 RETURN EXISTS(SELECT 1 FROM gm_custody_v1.locked_metadata() x WHERE (x.gm_enrollment_sha256,x.custody_sha256,x.custody_backend_pid,x.custody_transaction_id)=(base_sha,expected_sha,expected_pid,expected_xid) AND NOT x.source_access_authorized AND NOT x.storage_read_authorized);
 END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_custody_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_custody_v1 TO customer_strategy_gm_custody_approver,customer_strategy_gm_custody_reader;
GRANT EXECUTE ON FUNCTION gm_custody_v1.decide(text,text,text) TO customer_strategy_gm_custody_approver;
GRANT EXECUTE ON FUNCTION gm_custody_v1.locked_metadata(),gm_custody_v1.witness_current(text,text,text,integer) TO customer_strategy_gm_custody_reader;
COMMIT;
