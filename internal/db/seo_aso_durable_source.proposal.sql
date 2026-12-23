-- Review-only source receipt + fixture attempt pin. NOT a migration or dispatch grant.
-- Apply ONLY to an isolated disposable database after pre-provisioning three
-- NOINHERIT/NOBYPASSRLS service roles; no role creation or canonical ledger edits.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
-- Review overlay only: track membership lifecycle without modifying canonical membership columns.
CREATE TABLE snapshot_v1.seo_aso_membership_epoch(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 epoch bigint NOT NULL CHECK(epoch>0), PRIMARY KEY(tenant_id,subject)
);
ALTER TABLE snapshot_v1.seo_aso_membership_epoch ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.seo_aso_membership_epoch FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE snapshot_v1.seo_aso_membership_epoch FROM PUBLIC,seo_aso_source_approver,seo_aso_source_importer,seo_aso_review_reader;
-- Only the private trigger (which executes as owner) has write access.
CREATE POLICY seo_aso_epoch_select ON snapshot_v1.seo_aso_membership_epoch FOR SELECT TO snapshot_owner USING(
 pg_trigger_depth()>0 OR (session_user IN ('seo_aso_source_approver','seo_aso_source_importer','seo_aso_review_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.seo_aso_subject',true),''))
);
CREATE POLICY seo_aso_epoch_insert ON snapshot_v1.seo_aso_membership_epoch FOR INSERT TO snapshot_owner WITH CHECK(pg_trigger_depth()>0);
CREATE POLICY seo_aso_epoch_update ON snapshot_v1.seo_aso_membership_epoch FOR UPDATE TO snapshot_owner USING(pg_trigger_depth()>0) WITH CHECK(pg_trigger_depth()>0);
CREATE FUNCTION snapshot_v1.seo_aso_member_epoch_trigger() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF TG_RELID IS DISTINCT FROM 'snapshot_v1.membership'::regclass::oid OR pg_trigger_depth()<=0 THEN RAISE EXCEPTION 'membership epoch trigger only'; END IF;
 IF TG_OP NOT IN ('INSERT','UPDATE','DELETE') THEN RAISE EXCEPTION 'unexpected membership lifecycle'; END IF;
 IF TG_OP='UPDATE' THEN
  IF (OLD.tenant_id,OLD.subject,OLD.member_role,OLD.active) IS NOT DISTINCT FROM (NEW.tenant_id,NEW.subject,NEW.member_role,NEW.active) THEN RETURN NULL; END IF;
 END IF;
 -- Membership mutation already owns the row lock; epochs are never deleted.
 IF TG_OP IN ('DELETE','UPDATE') THEN
  INSERT INTO snapshot_v1.seo_aso_membership_epoch AS e(tenant_id,subject,epoch) VALUES(OLD.tenant_id,OLD.subject,1)
  ON CONFLICT(tenant_id,subject) DO UPDATE SET epoch=e.epoch+1;
 END IF;
 IF TG_OP='INSERT' THEN
  INSERT INTO snapshot_v1.seo_aso_membership_epoch AS e(tenant_id,subject,epoch) VALUES(NEW.tenant_id,NEW.subject,1)
  ON CONFLICT(tenant_id,subject) DO UPDATE SET epoch=e.epoch+1;
 ELSIF TG_OP='UPDATE' THEN
  IF (OLD.tenant_id,OLD.subject) IS DISTINCT FROM (NEW.tenant_id,NEW.subject) THEN
   INSERT INTO snapshot_v1.seo_aso_membership_epoch AS e(tenant_id,subject,epoch) VALUES(NEW.tenant_id,NEW.subject,1)
   ON CONFLICT(tenant_id,subject) DO UPDATE SET epoch=e.epoch+1;
  END IF;
 END IF;
 RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_member_epoch_trigger() FROM PUBLIC;
CREATE TRIGGER seo_aso_member_epoch AFTER INSERT OR UPDATE OR DELETE ON snapshot_v1.membership
 FOR EACH ROW EXECUTE FUNCTION snapshot_v1.seo_aso_member_epoch_trigger();
-- Caller holds the existing exact membership SHARE lock; pre-overlay rows are epoch 0.
-- No source receipts predate this revised fresh disposable overlay.
CREATE FUNCTION snapshot_v1.seo_aso_member_epoch(t text,s text) RETURNS bigint
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT coalesce((SELECT e.epoch FROM snapshot_v1.seo_aso_membership_epoch e WHERE (e.tenant_id,e.subject)=($1,$2)),0)
$$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_member_epoch(text,text) FROM PUBLIC;
CREATE TABLE snapshot_v1.seo_aso_source_revision(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 role_value text NOT NULL CHECK(role_value IN ('A07','A08')),
 revision bigint NOT NULL CHECK(revision>0), membership_epoch bigint NOT NULL CHECK(membership_epoch>=0), active boolean NOT NULL,
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)), approval_sha text NOT NULL CHECK(approval_sha ~ '^[0-9a-f]{64}$'),
 approved_descriptors_sha text NOT NULL CHECK(approved_descriptors_sha ~ '^[0-9a-f]{64}$'),
 provider text NOT NULL CHECK(provider='openai'), purpose text NOT NULL CHECK(purpose='model_inference'),
 approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,role_value,revision),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.seo_aso_source_snapshot(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL, role_value text NOT NULL, revision bigint NOT NULL,
 kind text NOT NULL CHECK((role_value='A07' AND kind IN ('public_marketing_page_snapshot','authorized_aggregate_search_evidence')) OR (role_value='A08' AND kind IN ('public_apple_google_listing_snapshot','authorized_app_store_aggregate','approved_product_facts'))),
 source_id text NOT NULL CHECK(source_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'), origin_sha text NOT NULL CHECK(origin_sha ~ '^[0-9a-f]{64}$'),
 origin_revision bigint NOT NULL CHECK(origin_revision>0),
 content bytea NOT NULL CHECK(octet_length(content) BETWEEN 1 AND 16384),
 content_sha text NOT NULL CHECK(content_sha=encode(sha256(content),'hex')),
 PRIMARY KEY(tenant_id,subject,role_value,revision,kind),
 UNIQUE(tenant_id,subject,role_value,revision,source_id),
 FOREIGN KEY(tenant_id,subject,role_value,revision) REFERENCES snapshot_v1.seo_aso_source_revision(tenant_id,subject,role_value,revision)
);
-- Append-only revocations: prior proof remains in audit, never current again.
CREATE TABLE snapshot_v1.seo_aso_source_revocation(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,role_value text NOT NULL,revision bigint NOT NULL,
 revoke_sha text NOT NULL CHECK(revoke_sha ~ '^[0-9a-f]{64}$'),revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,role_value,revision),
 FOREIGN KEY(tenant_id,subject,role_value,revision) REFERENCES snapshot_v1.seo_aso_source_revision(tenant_id,subject,role_value,revision)
);
-- An attempt pin is review-only and does NOT claim a queue job or reserve funds.
CREATE TABLE snapshot_v1.seo_aso_review_attempt_pin(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,role_value text NOT NULL,revision bigint NOT NULL,
 job_id text NOT NULL,worker_actor text NOT NULL,lease_generation bigint NOT NULL CHECK(lease_generation>0),
 scope_id text NOT NULL,scope_generation bigint NOT NULL CHECK(scope_generation>0),
 job_sha text NOT NULL CHECK(job_sha ~ '^[0-9a-f]{64}$'),request_sha text NOT NULL CHECK(request_sha ~ '^[0-9a-f]{64}$'),
 source_set_sha text NOT NULL CHECK(source_set_sha ~ '^[0-9a-f]{64}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,role_value,revision) REFERENCES snapshot_v1.seo_aso_source_revision(tenant_id,subject,role_value,revision)
);
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['seo_aso_source_revision','seo_aso_source_snapshot','seo_aso_source_revocation','seo_aso_review_attempt_pin'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON TABLE snapshot_v1.%I FROM PUBLIC,seo_aso_source_approver,seo_aso_source_importer,seo_aso_review_reader',tab);
  EXECUTE format($q$CREATE POLICY seo_aso_current_scope ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('seo_aso_source_approver','seo_aso_source_importer','seo_aso_review_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.seo_aso_subject',true),''))$q$,tab);
 END LOOP;
 EXECUTE $q$CREATE POLICY seo_aso_approval_insert ON snapshot_v1.seo_aso_source_revision FOR INSERT TO snapshot_owner WITH CHECK(session_user='seo_aso_source_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.seo_aso_subject',true),''))$q$;
 EXECUTE $q$CREATE POLICY seo_aso_snapshot_insert ON snapshot_v1.seo_aso_source_snapshot FOR INSERT TO snapshot_owner WITH CHECK(session_user='seo_aso_source_importer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.seo_aso_subject',true),''))$q$;
 EXECUTE $q$CREATE POLICY seo_aso_revocation_insert ON snapshot_v1.seo_aso_source_revocation FOR INSERT TO snapshot_owner WITH CHECK(session_user='seo_aso_source_approver' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.seo_aso_subject',true),''))$q$;
 EXECUTE $q$CREATE POLICY seo_aso_pin_insert ON snapshot_v1.seo_aso_review_attempt_pin FOR INSERT TO snapshot_owner WITH CHECK(session_user='seo_aso_review_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.seo_aso_subject',true),''))$q$;
END $pol$;
-- Existing subject membership current check: only narrow scope read and row lock.
CREATE POLICY seo_aso_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user IN ('seo_aso_source_approver','seo_aso_source_importer','seo_aso_review_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.seo_aso_subject',true),''));
CREATE POLICY seo_aso_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user IN ('seo_aso_source_approver','seo_aso_source_importer','seo_aso_review_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.seo_aso_subject',true),'')) WITH CHECK(false);
-- Exact service roles may resolve schema-qualified approved functions; no CREATE or table access.
GRANT USAGE ON SCHEMA snapshot_v1 TO seo_aso_source_approver,seo_aso_source_importer,seo_aso_review_reader;
-- Role credentials are dedicated trusted service boundaries. GUC alone is NOT auth.
-- One stable lock for source approval, import, revoke, pin/read. Caller may not
-- switch to an arbitrary tenant via an external request: trusted adapter required.
CREATE FUNCTION snapshot_v1.seo_aso_scope_lock(t text,s text,r text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user NOT IN ('seo_aso_source_approver','seo_aso_source_importer','seo_aso_review_reader') OR t IS NULL OR s IS NULL OR r IS NULL OR r NOT IN ('A07','A08') OR octet_length(t) NOT BETWEEN 1 AND 256 OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.seo_aso_subject',true),'') OR snapshot_v1.recovery_is_open() IS NOT TRUE THEN RETURN false; END IF;
 -- Share lock serializes concurrent subject deactivation with this receipt action.
 PERFORM 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=s AND m.active AND m.member_role='viewer' FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(t,s,r)::text,790711));
 RETURN snapshot_v1.recovery_is_open() IS TRUE;
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_scope_lock(text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.seo_aso_approve_revision(t text,s text,r text,rev bigint,approval text,descriptor_sha text,expiry timestamptz) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE latest bigint; BEGIN
 IF session_user<>'seo_aso_source_approver' OR NOT snapshot_v1.seo_aso_scope_lock(t,s,r) OR rev IS NULL OR rev<1 OR approval IS NULL OR approval !~ '^[0-9a-f]{64}$' OR descriptor_sha IS NULL OR descriptor_sha !~ '^[0-9a-f]{64}$' OR expiry IS NULL OR NOT isfinite(expiry) OR expiry<=clock_timestamp() THEN RETURN false; END IF;
 SELECT coalesce(max(revision),0) INTO latest FROM snapshot_v1.seo_aso_source_revision WHERE (tenant_id,subject,role_value)=(t,s,r);
 IF latest=9223372036854775807 OR rev<>latest+1 THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.seo_aso_source_revision(tenant_id,subject,role_value,revision,membership_epoch,active,expires_at,approval_sha,approved_descriptors_sha,provider,purpose) VALUES(t,s,r,rev,snapshot_v1.seo_aso_member_epoch(t,s),true,expiry,approval,descriptor_sha,'openai','model_inference');
 IF expiry<=clock_timestamp() OR snapshot_v1.recovery_is_open() IS NOT TRUE THEN RAISE SQLSTATE 'P7901' USING MESSAGE='seo_aso_expired'; END IF; RETURN true;
 EXCEPTION WHEN SQLSTATE 'P7901' THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_approve_revision(text,text,text,bigint,text,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.seo_aso_approve_revision(text,text,text,bigint,text,text,timestamptz) TO seo_aso_source_approver;
CREATE FUNCTION snapshot_v1.seo_aso_revision_current(t text,s text,r text,rev bigint) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM snapshot_v1.seo_aso_source_revision x WHERE (x.tenant_id,x.subject,x.role_value,x.revision)=($1,$2,$3,$4) AND x.membership_epoch=snapshot_v1.seo_aso_member_epoch($1,$2) AND x.active AND isfinite(x.expires_at) AND x.expires_at>clock_timestamp() AND NOT EXISTS(SELECT 1 FROM snapshot_v1.seo_aso_source_revision y WHERE (y.tenant_id,y.subject,y.role_value)=($1,$2,$3) AND y.revision>$4) AND NOT EXISTS(SELECT 1 FROM snapshot_v1.seo_aso_source_revocation v WHERE (v.tenant_id,v.subject,v.role_value,v.revision)=($1,$2,$3,$4)))
$$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_revision_current(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.seo_aso_append_source(t text,s text,r text,rev bigint,k text,i text,o text,orev bigint,data bytea,digest_value text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'seo_aso_source_importer' OR NOT snapshot_v1.seo_aso_scope_lock(t,s,r) OR NOT snapshot_v1.seo_aso_revision_current(t,s,r,rev) OR k IS NULL OR i IS NULL OR o IS NULL OR orev IS NULL OR data IS NULL OR digest_value IS NULL OR octet_length(data) NOT BETWEEN 1 AND 16384 OR encode(sha256(data),'hex')<>digest_value THEN RETURN false; END IF;
 -- This gate checks immutable receipt and exact digest, not semantic truth of bytes.
 INSERT INTO snapshot_v1.seo_aso_source_snapshot VALUES(t,s,r,rev,k,i,o,orev,data,digest_value);
 IF snapshot_v1.recovery_is_open() IS NOT TRUE OR NOT snapshot_v1.seo_aso_revision_current(t,s,r,rev) THEN RAISE SQLSTATE 'P7901' USING MESSAGE='seo_aso_expired'; END IF; RETURN true;
 EXCEPTION WHEN unique_violation OR check_violation OR SQLSTATE 'P7901' THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_append_source(text,text,text,bigint,text,text,text,bigint,bytea,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.seo_aso_append_source(text,text,text,bigint,text,text,text,bigint,bytea,text) TO seo_aso_source_importer;
CREATE FUNCTION snapshot_v1.seo_aso_revoke_revision(t text,s text,r text,rev bigint,d text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'seo_aso_source_approver' OR NOT snapshot_v1.seo_aso_scope_lock(t,s,r) OR NOT snapshot_v1.seo_aso_revision_current(t,s,r,rev) OR d IS NULL OR d !~ '^[0-9a-f]{64}$' THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.seo_aso_source_revocation(tenant_id,subject,role_value,revision,revoke_sha) VALUES(t,s,r,rev,d); RETURN true;
 EXCEPTION WHEN unique_violation THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_revoke_revision(text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.seo_aso_revoke_revision(text,text,text,bigint,text) TO seo_aso_source_approver;
CREATE FUNCTION snapshot_v1.seo_aso_source_set_sha(t text,s text,r text,rev bigint) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE result text; n int; kinds text[]; proof text; descriptors text; actual_descriptors text; expiry timestamptz; BEGIN
 IF NOT snapshot_v1.seo_aso_revision_current(t,s,r,rev) THEN RETURN NULL; END IF;
 SELECT approval_sha,approved_descriptors_sha,expires_at INTO proof,descriptors,expiry FROM snapshot_v1.seo_aso_source_revision WHERE (tenant_id,subject,role_value,revision)=(t,s,r,rev);
 SELECT count(*),array_agg(kind ORDER BY kind),encode(sha256(convert_to(jsonb_agg(jsonb_build_array(kind,source_id,origin_sha,origin_revision,content_sha) ORDER BY kind)::text,'UTF8')),'hex'),encode(sha256(convert_to(jsonb_build_array('seo-aso-source-set-v2',t,s,r,rev,snapshot_v1.seo_aso_member_epoch(t,s),proof,extract(epoch FROM expiry),'openai','model_inference',jsonb_agg(jsonb_build_array(kind,source_id,origin_sha,origin_revision,content_sha) ORDER BY kind))::text,'UTF8')),'hex') INTO n,kinds,actual_descriptors,result FROM snapshot_v1.seo_aso_source_snapshot WHERE (tenant_id,subject,role_value,revision)=(t,s,r,rev);
 IF actual_descriptors IS DISTINCT FROM descriptors OR (r='A07' AND (n NOT IN (1,2) OR NOT 'public_marketing_page_snapshot'=ANY(kinds))) OR (r='A08' AND n<>3) OR NOT snapshot_v1.seo_aso_revision_current(t,s,r,rev) THEN RETURN NULL; END IF;
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_source_set_sha(text,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.seo_aso_review_current(t text,s text,r text,rev bigint) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN IF session_user<>'seo_aso_review_reader' OR NOT snapshot_v1.seo_aso_scope_lock(t,s,r) THEN RETURN NULL; END IF; RETURN CASE WHEN snapshot_v1.recovery_is_open() IS TRUE THEN snapshot_v1.seo_aso_source_set_sha(t,s,r,rev) ELSE NULL END; END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_review_current(text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.seo_aso_review_current(text,text,text,bigint) TO seo_aso_review_reader;
CREATE FUNCTION snapshot_v1.seo_aso_pin_review_attempt(t text,s text,r text,rev bigint,j text,w text,g bigint,p_scope_id text,scope_gen bigint,p_job_sha text,p_request_sha text,p_source_sha text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'seo_aso_review_reader' OR NOT snapshot_v1.seo_aso_scope_lock(t,s,r) OR p_source_sha IS NULL OR snapshot_v1.seo_aso_source_set_sha(t,s,r,rev) IS DISTINCT FROM p_source_sha OR j IS NULL OR j !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR g IS NULL OR g<1 OR p_scope_id IS NULL OR p_scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR scope_gen IS NULL OR scope_gen<1 OR p_job_sha IS NULL OR p_job_sha !~ '^[0-9a-f]{64}$' OR p_request_sha IS NULL OR p_request_sha !~ '^[0-9a-f]{64}$' THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.seo_aso_review_attempt_pin(tenant_id,subject,role_value,revision,job_id,worker_actor,lease_generation,scope_id,scope_generation,job_sha,request_sha,source_set_sha) VALUES(t,s,r,rev,j,w,g,p_scope_id,scope_gen,p_job_sha,p_request_sha,p_source_sha);
 IF snapshot_v1.recovery_is_open() IS NOT TRUE OR snapshot_v1.seo_aso_source_set_sha(t,s,r,rev) IS DISTINCT FROM p_source_sha THEN RAISE SQLSTATE 'P7901' USING MESSAGE='seo_aso_expired'; END IF; RETURN true;
 EXCEPTION WHEN unique_violation OR check_violation OR SQLSTATE 'P7901' THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_pin_review_attempt(text,text,text,bigint,text,text,bigint,text,bigint,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.seo_aso_pin_review_attempt(text,text,text,bigint,text,text,bigint,text,bigint,text,text,text) TO seo_aso_review_reader;
CREATE FUNCTION snapshot_v1.seo_aso_review_pin_current(t text,s text,r text,rev bigint,j text,w text,g bigint,p_scope_id text,scope_gen bigint,p_job_sha text,p_request_sha text,p_source_sha text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'seo_aso_review_reader' OR NOT snapshot_v1.seo_aso_scope_lock(t,s,r) OR p_source_sha IS NULL OR snapshot_v1.seo_aso_source_set_sha(t,s,r,rev) IS DISTINCT FROM p_source_sha THEN RETURN false; END IF;
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.seo_aso_review_attempt_pin x WHERE (x.tenant_id,x.subject,x.role_value,x.revision,x.job_id,x.worker_actor,x.lease_generation,x.scope_id,x.scope_generation,x.job_sha,x.request_sha,x.source_set_sha)=(t,s,r,rev,j,w,g,p_scope_id,scope_gen,p_job_sha,p_request_sha,p_source_sha)) AND snapshot_v1.recovery_is_open() IS TRUE AND snapshot_v1.seo_aso_revision_current(t,s,r,rev);
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_review_pin_current(text,text,text,bigint,text,text,bigint,text,bigint,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.seo_aso_review_pin_current(text,text,text,bigint,text,text,bigint,text,bigint,text,text,text) TO seo_aso_review_reader;
COMMIT;
