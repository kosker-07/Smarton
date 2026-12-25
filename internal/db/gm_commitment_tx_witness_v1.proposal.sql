-- Default-off review-only transaction witness. NO source or storage authority.
-- Requires exact independent GM and custody metadata proposals; existing
-- exclusive entries and revoke/approve functions are unchanged. Shared
-- internal readers preserve serialization with both exclusive revocation locks.
-- A private exact enrollment row locked FOR UPDATE by the source SQL function
-- is observed by trusted pgrowlocks, never by caller-supplied PID/txid.
BEGIN;
DO $pin$ DECLARE q record; got text; BEGIN
 FOR q IN SELECT * FROM (VALUES
 ('gm_commitment_v1.locked_enrollment()','2f8913cd5907867ee38ad8dd055e451a8857801333fdcfdadd9672d95d4327bd'),
 ('gm_commitment_v1.approved(gm_commitment_v1.enrollment)','3718a73975e2d724fd3ad59db2a6d1936f715ab19ca2ac503b25de1e2f480f09'),
 ('gm_commitment_v1.enrollment_sha(gm_commitment_v1.enrollment)','4edcebb4d089aa74fbb44178cdf3959b3e1e907847a216c21cef791df513c58c'),
 ('gm_custody_v1.role_exact(name)','07e01140b83bfc0290b62a6b089817795bbbc860d19adb196366d9635908601e'),
 ('gm_custody_v1.matches(gm_custody_v1.enrollment,gm_commitment_v1.enrollment)','c84ddaad75002774209ae937689655c14d586ca9a6058087d19bd3ab8957b201'),
 ('gm_custody_v1.base_approved(gm_commitment_v1.enrollment)','b67d0e9234a6a59a16b276b7290902120db77e71820be93c144b5e8816f3355c'),
 ('gm_custody_v1.record_sha(gm_custody_v1.enrollment)','5b0c3a20ec2238ed7e099ca1149f65f773939353102afed9db618469172d71c2'),
 ('gm_custody_v1.locked_metadata()','9aa20ffb6e43577a4b1d2541e3e04e7ca30c6d6c1e753006dbb7e3680cc2ff42')
 ) x(signature,digest) LOOP
  SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') INTO got FROM pg_proc p
   WHERE p.oid=to_regprocedure(q.signature) AND p.proowner='snapshot_owner'::regrole
   AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp';
  IF got IS DISTINCT FROM q.digest THEN RAISE EXCEPTION 'reviewed GM metadata helper differs: %',q.signature; END IF;
 END LOOP;
 IF EXISTS(SELECT 1 FROM pg_extension WHERE extname='pgrowlocks')
 OR NOT EXISTS(SELECT 1 FROM pg_available_extensions WHERE name='pgrowlocks')
 THEN RAISE EXCEPTION 'restricted disposable pgrowlocks prerequisite'; END IF;
END;$pin$;
CREATE SCHEMA gm_witness_ext AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_witness_ext FROM PUBLIC;
CREATE EXTENSION pgrowlocks WITH SCHEMA gm_witness_ext;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_witness_ext FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gm_witness_ext.pgrowlocks(text) TO snapshot_owner;
CREATE SCHEMA gm_witness_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_witness_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;
CREATE TABLE gm_witness_v1.source_row(
 enrollment_sha text PRIMARY KEY CHECK(enrollment_sha~'^[a-f0-9]{64}$'),
 expires_at bigint NOT NULL
);
CREATE TABLE gm_witness_v1.observation(
 custody_xid xid8 PRIMARY KEY, custody_pid integer NOT NULL,
 enrollment_sha text NOT NULL, custody_sha text NOT NULL, private_sha text NOT NULL, expires_at bigint NOT NULL,
 source_xid xid NOT NULL, source_pid integer NOT NULL
);
ALTER TABLE gm_witness_v1.source_row ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_witness_v1.source_row FORCE ROW LEVEL SECURITY;
ALTER TABLE gm_witness_v1.observation ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_witness_v1.observation FORCE ROW LEVEL SECURITY;
CREATE POLICY source_read ON gm_witness_v1.source_row FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_plan_projector','customer_strategy_gm_custody_reader')
 AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE gm_commitment_v1.enrollment_sha(e)=source_row.enrollment_sha));
CREATE POLICY source_lock ON gm_witness_v1.source_row FOR UPDATE TO snapshot_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE gm_commitment_v1.enrollment_sha(e)=source_row.enrollment_sha)) WITH CHECK(false);
CREATE POLICY obs_read ON gm_witness_v1.observation FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_gm_custody_reader' AND custody_xid=pg_current_xact_id_if_assigned() AND custody_pid=pg_backend_pid());
CREATE POLICY obs_insert ON gm_witness_v1.observation FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='customer_strategy_gm_custody_reader' AND custody_xid=pg_current_xact_id() AND custody_pid=pg_backend_pid());
CREATE POLICY obs_delete ON gm_witness_v1.observation FOR DELETE TO snapshot_owner
 USING(session_user='customer_strategy_gm_custody_reader' AND custody_xid=pg_current_xact_id_if_assigned() AND custody_pid=pg_backend_pid());
REVOKE ALL ON ALL TABLES IN SCHEMA gm_witness_v1 FROM PUBLIC;
-- Exact original source metadata gate clone; sole behavior change: shared
-- enrollment reader lock. Never grants raw source, leaves original untouched.
CREATE FUNCTION gm_witness_v1.locked_source_enrollment() RETURNS TABLE(
 enrollment_sha256 text,seal_sha256 text,source_tuple_sha256 text,expires_at bigint,source_access_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE; b snapshot_v1.gm_evidence_bundle%ROWTYPE;
 j snapshot_v1.queue_job%ROWTYPE; h snapshot_v1.gm_evidence_handoff%ROWTYPE;
 a snapshot_v1.artifact_receipt%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 s jsonb; expected_kind text; refs jsonb; seal_value text; a13_source jsonb;
 BEGIN
 IF session_user<>'gm_plan_projector' THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock_shared(726485108::bigint);
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR e.expiry<=extract(epoch FROM clock_timestamp()) OR NOT gm_commitment_v1.approved(e) THEN RETURN; END IF;
 -- Reject malformed enrollment before row access, including duplicate kinds,
 -- invalid identities and a source tuple hash not committed by the enrollment.
 IF (SELECT array_agg(x->>0 ORDER BY (x->>0) COLLATE "C") FROM jsonb_array_elements(e.sources) x)
 IS DISTINCT FROM ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report','approved_goals_caps','versioned_brand_facts'] THEN RETURN; END IF;
 FOR s IN SELECT x FROM jsonb_array_elements(e.sources) x LOOP
  IF jsonb_typeof(s)<>'array' OR jsonb_array_length(s)<>6 OR (s->>1) IS NULL OR (s->>1) !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR (s->>2) IS NULL OR (s->>2) !~ '^[a-f0-9]{64}$' THEN RETURN; END IF;
  IF s->>0 LIKE 'A%' THEN
   IF (s->>3) IS NULL OR (s->>3) !~ '^[A-Za-z0-9_-]{1,64}$' OR (s->>3)=e.job OR (s->>4) IS NULL OR (s->>4) NOT IN ('1','2') OR (s->>5) IS NULL OR (s->>5) !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' THEN RETURN; END IF;
  ELSIF s->>3 IS NOT NULL OR s->>4 IS NOT NULL OR s->>5 IS NOT NULL THEN RETURN; END IF;
 END LOOP;
 IF (SELECT count(DISTINCT x->>1) FROM jsonb_array_elements(e.sources) x)<>6
 OR (SELECT count(DISTINCT x->>2) FROM jsonb_array_elements(e.sources) x)<>6
 OR (SELECT count(DISTINCT x->>3) FROM jsonb_array_elements(e.sources) x)<>4 THEN RETURN; END IF;
 SELECT jsonb_agg(jsonb_build_array(x->>0,x->>1,x->>2) ORDER BY (x->>0) COLLATE "C") INTO refs FROM jsonb_array_elements(e.sources) x;
 IF encode(sha256(convert_to(refs::text,'UTF8')),'hex')<>e.source_tuple THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',e.tenant,true);
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle x WHERE (x.tenant_id,x.subject,x.job_id)=(e.tenant,e.subject,e.job) FOR SHARE;
 IF NOT FOUND OR (b.worker_actor,b.scope_grant_id) IS DISTINCT FROM (e.worker,e.scope)
 OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<to_timestamp(e.expiry) THEN RETURN; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(e.tenant,e.subject,e.job) FOR SHARE;
 IF NOT FOUND OR j.kind<>'strategy_draft' OR j.state<>'PLANNED' OR j.generation+1<>e.generation OR j.lease_owner IS NOT NULL OR j.lease_until IS NOT NULL OR j.deadline<to_timestamp(e.expiry)
 OR (j.retry_at IS NOT NULL AND j.retry_at>clock_timestamp()) THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=e.tenant AND x.subject=e.subject AND x.kind='strategy_draft' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>e.job))) THEN RETURN; END IF;
 SELECT encode(sha256(convert_to(jsonb_build_array('gm-seal-v1',b.tenant_id,b.subject,b.job_id,b.worker_actor,b.scope_grant_id,b.brand_version,b.brand_sha256,
 b.goal_version,b.goal_sha256,to_char(b.period_start,'YYYY-MM-DD'),b.owner_cap_minor,b.server_receipt_sha256,b.customer_cap_minor,extract(epoch FROM b.expires_at),
 (SELECT jsonb_agg(jsonb_build_array(x.kind,x.source_job,x.source_generation,x.receipt_id,x.output_sha256) ORDER BY x.kind) FROM snapshot_v1.gm_evidence_handoff x
 WHERE (x.tenant_id,x.subject,x.job_id)=(e.tenant,e.subject,e.job)))::text,'UTF8')),'hex') INTO seal_value;
 IF seal_value IS DISTINCT FROM e.seal OR NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_evidence_seal x WHERE (x.tenant_id,x.subject,x.job_id,x.bundle_sha256)=(e.tenant,e.subject,e.job,e.seal)) THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>0='versioned_brand_facts' AND x->>1='brand-v'||b.brand_version||'-'||b.brand_sha256 AND x->>2=b.brand_sha256) THEN RETURN; END IF;
 FOR s IN SELECT x FROM jsonb_array_elements(e.sources) x WHERE x->>0 LIKE 'A%' ORDER BY x->>0 LOOP
  SELECT * INTO h FROM snapshot_v1.gm_evidence_handoff x WHERE (x.tenant_id,x.subject,x.job_id,x.kind)=(e.tenant,e.subject,e.job,s->>0);
  IF NOT FOUND OR (h.source_job,h.source_generation,h.receipt_id,h.output_sha256) IS DISTINCT FROM (s->>3,(s->>4)::bigint,s->>1,s->>2) THEN RETURN; END IF;
  SELECT * INTO j FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(e.tenant,e.subject,h.source_job) FOR SHARE;
  IF NOT FOUND OR j.state<>'ACCEPTED' OR j.generation<>h.source_generation OR j.producer IS DISTINCT FROM s->>5 OR j.reviewer IS NULL OR j.reviewer=j.producer OR j.draft_sha256 IS DISTINCT FROM h.output_sha256 THEN RETURN; END IF;
  SELECT * INTO a FROM snapshot_v1.artifact_receipt x WHERE (x.tenant_id,x.job_subject,x.job_key,x.generation,x.receipt_id)=(e.tenant,e.subject,h.source_job,h.source_generation,h.receipt_id);
  IF NOT FOUND OR (a.kind,a.digest,a.actor_id,a.provenance) IS DISTINCT FROM (s->>0,s->>2,s->>5,'AGENT_ARTIFACT') OR a.issued_at+interval '24 hours'<to_timestamp(e.expiry) THEN RETURN; END IF;
  SELECT * INTO p FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(e.tenant,e.subject,h.source_job,h.source_generation) FOR SHARE;
  IF NOT FOUND OR NOT p.active THEN RETURN; END IF;
  IF s->>0='A13_attribution_evidence' THEN a13_source=s; END IF;
 END LOOP;
 -- Same source-provider revocation lock as canonical A13 consent revoker.
 PERFORM pg_advisory_xact_lock(hashtextextended(e.tenant||':'||e.subject||':'||(a13_source->>3),721204));
 IF EXISTS(SELECT 1 FROM snapshot_v1.a13_consent_revocation x WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(e.tenant,e.subject,a13_source->>3,(a13_source->>4)::bigint))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.a13_provider_consent x WHERE (x.tenant_id,x.subject,x.job_id,x.generation)=(e.tenant,e.subject,a13_source->>3,(a13_source->>4)::bigint))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.a13_result_consent x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.output_sha256,x.target_role,x.target_job,x.target_generation,x.model)
 =(e.tenant,e.subject,a13_source->>3,(a13_source->>4)::bigint,a13_source->>2,'GM',e.job,e.generation,e.model) AND x.consent_until>=e.expiry) THEN RETURN; END IF;
 -- This is NOT the canonical locked proof: profile payload/current GA4 and
 -- provider-selected vault/limits checks must still be attached to the new
 -- dedicated source projection via explicit reviewed helper changes.
 IF NOT gm_commitment_v1.approved(e) OR e.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN QUERY SELECT gm_commitment_v1.enrollment_sha(e),e.seal,e.source_tuple,e.expiry,false;
 END;$fn$;
CREATE FUNCTION gm_witness_v1.role_ok(r name) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT r IN ('gm_plan_projector','customer_strategy_gm_custody_reader')
 AND EXISTS(SELECT 1 FROM pg_roles x WHERE x.rolname=r AND x.rolcanlogin AND NOT(x.rolsuper OR x.rolbypassrls OR x.rolcreaterole OR x.rolcreatedb OR x.rolinherit OR x.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=x.oid OR m.roleid=x.oid))
 AND has_schema_privilege(r,'gm_witness_v1','USAGE') AND NOT has_schema_privilege(r,'gm_witness_v1','CREATE')
 AND NOT has_schema_privilege(r,'gm_witness_ext','USAGE')
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('gm_witness_v1','gm_witness_ext') AND has_function_privilege(r,p.oid,'EXECUTE')
 AND NOT (p.oid=ANY(CASE WHEN r='gm_plan_projector' THEN ARRAY[to_regprocedure('gm_witness_v1.publish_metadata()')::oid] ELSE ARRAY[to_regprocedure('gm_witness_v1.observe_begin()')::oid,to_regprocedure('gm_witness_v1.observe_finish()')::oid] END)))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('gm_witness_v1','gm_witness_ext') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(r,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 $f$;
CREATE FUNCTION gm_witness_v1.publish_metadata() RETURNS TABLE(enrollment_sha256 text,expires_at bigint,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE g record; w gm_witness_v1.source_row%ROWTYPE;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_witness_v1.role_ok(session_user) THEN RETURN; END IF;
 SELECT * INTO g FROM gm_witness_v1.locked_source_enrollment();
 IF NOT FOUND OR g.source_access_authorized IS DISTINCT FROM false THEN RETURN; END IF;
 SELECT * INTO w FROM gm_witness_v1.source_row x WHERE x.enrollment_sha=g.enrollment_sha256 AND x.expires_at=g.expires_at FOR UPDATE;
 IF NOT FOUND OR w.expires_at<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid=726485108::oid AND l.objsubid=1) THEN RETURN; END IF;
 RETURN QUERY SELECT w.enrollment_sha,w.expires_at,false,false;
 END;$f$;
-- Exact independent custody record/approvals, same match helpers as prior
-- metadata gate, but shared readers on the two keys (old exclusive entry unchanged).
CREATE FUNCTION gm_witness_v1.custody_scope() RETURNS TABLE(
 enrollment_sha text,custody_sha text,private_sha text,expiry bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE c gm_custody_v1.enrollment%ROWTYPE;e gm_commitment_v1.enrollment%ROWTYPE;cs text;
 BEGIN
 IF session_user<>'customer_strategy_gm_custody_reader' OR NOT gm_witness_v1.role_ok(session_user) OR NOT gm_custody_v1.role_exact(session_user) THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock_shared(726485108::bigint);
 PERFORM pg_advisory_xact_lock_shared(726485109::bigint);
 SELECT * INTO c FROM gm_custody_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR NOT gm_custody_v1.matches(c,e) OR NOT gm_custody_v1.base_approved(e) OR c.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 cs:=gm_custody_v1.record_sha(c);
 IF NOT EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=cs AND d.gm_enrollment_sha=c.gm_enrollment_sha AND d.action='approve')
 OR EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=cs AND d.gm_enrollment_sha=c.gm_enrollment_sha AND d.action='revoke') THEN RETURN; END IF;
 IF (SELECT count(*) FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid IN (726485108::oid,726485109::oid) AND l.objsubid=1)<>2 THEN RETURN; END IF;
 RETURN QUERY SELECT c.gm_enrollment_sha,cs,encode(sha256(convert_to(c.private_sources::text,'UTF8')),'hex'),c.expiry;
 END;$f$;
-- Actual database-owned private row lock witness, not caller IDs. Never expose
-- extension scan, locker identities or raw source to a LOGIN. If locker is
-- ambiguous, not a live exact source login, expired or absent, deny.
CREATE FUNCTION gm_witness_v1.live_source(base_sha text,expiry bigint) RETURNS TABLE(source_xid xid,source_pid integer)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE tid_value tid; r record; actual_pid integer; actual_xid xid;
 BEGIN
 IF session_user<>'customer_strategy_gm_custody_reader' OR NOT gm_witness_v1.role_ok('gm_plan_projector'::name) OR base_sha IS NULL OR expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 SELECT x.ctid INTO tid_value FROM gm_witness_v1.source_row x WHERE x.enrollment_sha=base_sha AND x.expires_at=expiry;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO r FROM gm_witness_ext.pgrowlocks('gm_witness_v1.source_row') x WHERE x.locked_row=tid_value;
 IF NOT FOUND OR r.multi IS DISTINCT FROM false OR cardinality(r.xids)<>1 OR cardinality(r.pids)<>1 OR r.modes IS DISTINCT FROM ARRAY['For Update']::text[] THEN RETURN; END IF;
 actual_pid:=r.pids[1];actual_xid:=r.xids[1];
 IF actual_pid IS NULL OR actual_pid=pg_backend_pid() OR actual_xid IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_stat_activity a WHERE a.pid=actual_pid AND a.datname=current_database() AND a.usename='gm_plan_projector')
 OR NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=actual_pid AND l.locktype='transactionid' AND l.transactionid=actual_xid AND l.mode='ExclusiveLock' AND l.granted)
 OR NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=actual_pid AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid=726485108::oid AND l.objsubid=1)
 THEN RETURN; END IF;
 RETURN QUERY SELECT actual_xid,actual_pid;
 END;$f$;
CREATE FUNCTION gm_witness_v1.observe_begin() RETURNS TABLE(enrollment_sha256 text,custody_sha256 text,expires_at bigint,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE s record; w record;
 BEGIN
 SELECT * INTO s FROM gm_witness_v1.custody_scope();
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO w FROM gm_witness_v1.live_source(s.enrollment_sha,s.expiry);
 IF NOT FOUND THEN RETURN; END IF;
 INSERT INTO gm_witness_v1.observation(custody_xid,custody_pid,enrollment_sha,custody_sha,private_sha,expires_at,source_xid,source_pid)
 VALUES(pg_current_xact_id(),pg_backend_pid(),s.enrollment_sha,s.custody_sha,s.private_sha,s.expiry,w.source_xid,w.source_pid)
 ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT s.enrollment_sha,s.custody_sha,s.expiry,false,false;
 END;$f$;
CREATE FUNCTION gm_witness_v1.observe_finish() RETURNS TABLE(enrollment_sha256 text,custody_sha256 text,expires_at bigint,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE o gm_witness_v1.observation%ROWTYPE;s record; w record;
 BEGIN
 IF session_user<>'customer_strategy_gm_custody_reader' OR NOT gm_witness_v1.role_ok(session_user) THEN RETURN; END IF;
 -- Same actual custody transaction, no caller bearer token. Consume once.
 DELETE FROM gm_witness_v1.observation x WHERE x.custody_xid=pg_current_xact_id_if_assigned() AND x.custody_pid=pg_backend_pid() RETURNING x.* INTO o;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO s FROM gm_witness_v1.custody_scope();
 IF NOT FOUND OR (s.enrollment_sha,s.custody_sha,s.private_sha,s.expiry) IS DISTINCT FROM (o.enrollment_sha,o.custody_sha,o.private_sha,o.expires_at) THEN RETURN; END IF;
 SELECT * INTO w FROM gm_witness_v1.live_source(s.enrollment_sha,s.expiry);
 IF NOT FOUND OR (w.source_xid,w.source_pid) IS DISTINCT FROM (o.source_xid,o.source_pid) THEN RETURN; END IF;
 RETURN QUERY SELECT s.enrollment_sha,s.custody_sha,s.expiry,false,false;
 END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_witness_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_witness_v1 TO gm_plan_projector,customer_strategy_gm_custody_reader;
GRANT EXECUTE ON FUNCTION gm_witness_v1.publish_metadata() TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_witness_v1.observe_begin(),gm_witness_v1.observe_finish() TO customer_strategy_gm_custody_reader;
RESET ROLE;
COMMIT;
