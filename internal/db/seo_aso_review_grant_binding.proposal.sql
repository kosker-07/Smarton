-- Review-only adjunct to exact disposable 088 source overlay. NOT dispatch, claim,
-- production policy activation, or canonical migration. Requires canonical fixture grant.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.seo_aso_review_grant_binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
 job_id snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL,
 role_value text NOT NULL CHECK(role_value IN ('A07','A08')),revision bigint NOT NULL CHECK(revision>0),
 worker_actor snapshot_v1.label NOT NULL,viewer_epoch bigint NOT NULL CHECK(viewer_epoch>=0),
 worker_epoch bigint NOT NULL CHECK(worker_epoch>=0),grant_sha text NOT NULL CHECK(grant_sha~'^[0-9a-f]{64}$'),
 source_set_sha text NOT NULL CHECK(source_set_sha~'^[0-9a-f]{64}$'),
 base_request_sha text NOT NULL CHECK(base_request_sha~'^[0-9a-f]{64}$'),
 binding_sha text NOT NULL CHECK(binding_sha~'^[0-9a-f]{64}$'),bound_request_sha text NOT NULL CHECK(bound_request_sha~'^[0-9a-f]{64}$'),
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.role_attempt_grant(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.seo_aso_review_attempt_pin(tenant_id,subject,job_id,lease_generation)
);
ALTER TABLE snapshot_v1.seo_aso_review_grant_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.seo_aso_review_grant_binding FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE snapshot_v1.seo_aso_review_grant_binding FROM PUBLIC,seo_aso_source_approver,seo_aso_source_importer,seo_aso_review_reader;
CREATE POLICY seo_aso_bind_read ON snapshot_v1.seo_aso_review_grant_binding FOR SELECT TO snapshot_owner USING(
 session_user='seo_aso_review_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.seo_aso_subject',true),''));
CREATE POLICY seo_aso_bind_insert ON snapshot_v1.seo_aso_review_grant_binding FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='seo_aso_review_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.seo_aso_subject',true),''));
-- Existing scoped RLS permits only this subject. Temporarily bind the exact
-- second actor in this private helper. Use the existing transaction-local
-- GUC mechanism, not a CREATE FUNCTION SET declaration (which requires a
-- separate parameter privilege). Explicitly restore caller scope on every
-- normal return; an uncaught exception aborts/rolls back this transaction
-- or the catching caller's subtransaction. Never suppress such errors.
CREATE FUNCTION snapshot_v1.seo_aso_review_member_lock(t text,s text,required_role text)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE caller_subject text; locked_epoch bigint;
BEGIN
 caller_subject:=nullif(current_setting('smarton.seo_aso_subject',true),'');
 IF session_user<>'seo_aso_review_reader' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR caller_subject IS NULL
 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR required_role IS NULL OR required_role NOT IN ('viewer','artifact_producer_A07','artifact_producer_A08') THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.seo_aso_subject',s,true);
 PERFORM 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=s AND m.active AND m.member_role=required_role FOR SHARE;
 IF FOUND THEN locked_epoch:=snapshot_v1.seo_aso_member_epoch(t,s); END IF;
 PERFORM set_config('smarton.seo_aso_subject',caller_subject,true);
 RETURN locked_epoch;
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_review_member_lock(text,text,text) FROM PUBLIC;
-- Derived exact binding, never caller-provided authority metadata.
CREATE FUNCTION snapshot_v1.seo_aso_review_grant_candidate(t text,s text,r text,rev bigint,j text,w text,g bigint)
RETURNS SETOF snapshot_v1.seo_aso_review_grant_binding LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_epoch bigint; w_epoch bigint; x snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.seo_aso_review_attempt_pin%ROWTYPE;
 grant_hash text; bind_hash text; request_hash text; instant numeric;
BEGIN
 IF session_user<>'seo_aso_review_reader' OR t IS NULL OR s IS NULL OR r IS NULL OR r NOT IN ('A07','A08') OR rev IS NULL OR rev<1 OR
 j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR w=s OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR
 t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.seo_aso_subject',true),'') OR snapshot_v1.recovery_is_open() IS NOT TRUE THEN RETURN; END IF;
 -- Lock both existing membership rows in deterministic byte order before
 -- existing source and job advisory locks; no lock policy or table grants added.
 IF s COLLATE "C" < w COLLATE "C" THEN
   v_epoch:=snapshot_v1.seo_aso_review_member_lock(t,s,'viewer'); w_epoch:=snapshot_v1.seo_aso_review_member_lock(t,w,'artifact_producer_'||r);
 ELSE
   w_epoch:=snapshot_v1.seo_aso_review_member_lock(t,w,'artifact_producer_'||r); v_epoch:=snapshot_v1.seo_aso_review_member_lock(t,s,'viewer');
 END IF;
 IF v_epoch IS NULL OR w_epoch IS NULL OR NOT snapshot_v1.seo_aso_scope_lock(t,s,r) THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204));
 SELECT * INTO x FROM snapshot_v1.role_attempt_grant a WHERE (a.tenant_id,a.subject,a.job_id,a.lease_generation,a.worker_actor,a.role)=(t,s,j,g,w,r) FOR SHARE;
 IF NOT FOUND OR NOT x.fixture_only OR x.model<>'gpt-fixture-only' OR NOT x.active OR NOT x.kill_switch_clear OR NOT x.inputs_reviewed
 OR x.version<>'w10-v1' OR x.policy_version<>'seo-aso-review-v1' OR x.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
 OR (r='A07' AND (x.skill,x.skill_sha256,x.envelope_sha256) IS DISTINCT FROM ('marketing-seo-audit','5ec0893f676e98ae4e877236d53b858b4bc385e5a65d01c7cfaafdb8b5521fba','b7274628a81a59a7d4b499880f0660a65e77c1260b82aa616445e229215bea40'))
 OR (r='A08' AND (x.skill,x.skill_sha256,x.envelope_sha256) IS DISTINCT FROM ('marketing-aso','78862870da726c04bd5df37c1aa05c18c76ca62c2077f41489dad493ad65454d','47a6874adb84a5d42b42a1379ce131fdb290ece8c636b2309be777275b726053')) THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.seo_aso_review_attempt_pin z WHERE (z.tenant_id,z.subject,z.job_id,z.lease_generation,z.role_value,z.revision,z.worker_actor,z.scope_id,z.scope_generation,z.job_sha)=(t,s,j,g,r,rev,w,x.scope_grant_id,x.scope_generation,x.role_job_sha256);
 IF NOT FOUND OR snapshot_v1.seo_aso_source_set_sha(t,s,r,rev) IS DISTINCT FROM p.source_set_sha THEN RETURN; END IF;
 instant:=extract(epoch FROM clock_timestamp());
 IF instant>=least(x.deadline,x.lease_until,x.grant_expires_at,x.reservation_expires_at) OR snapshot_v1.recovery_is_open() IS NOT TRUE THEN RETURN; END IF;
 -- Hash exact full grant row (including scope, lease, reservation, authority,
 -- policy, skills, model, flags, limits). Only independent source digest and
 -- request base digest admitted from immutable existing review pin.
 grant_hash:=encode(sha256(convert_to(to_jsonb(x)::text,'UTF8')),'hex');
 bind_hash:=encode(sha256(convert_to(jsonb_build_array('seo-aso-review-grant-binding-v1',t,s,j,g,r,rev,w,v_epoch,w_epoch,grant_hash,p.source_set_sha,p.request_sha)::text,'UTF8')),'hex');
 request_hash:=encode(sha256(convert_to(jsonb_build_array('seo-aso-bound-review-request-v1',p.request_sha,bind_hash)::text,'UTF8')),'hex');
 RETURN NEXT ROW(t,s,j,g,r,rev,w,v_epoch,w_epoch,grant_hash,p.source_set_sha,p.request_sha,bind_hash,request_hash)::snapshot_v1.seo_aso_review_grant_binding;
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_review_grant_candidate(text,text,text,bigint,text,text,bigint) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.seo_aso_bind_review_grant(t text,s text,r text,rev bigint,j text,w text,g bigint)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE x snapshot_v1.seo_aso_review_grant_binding%ROWTYPE;
BEGIN
 SELECT * INTO x FROM snapshot_v1.seo_aso_review_grant_candidate(t,s,r,rev,j,w,g);
 IF NOT FOUND THEN RETURN NULL; END IF;
 INSERT INTO snapshot_v1.seo_aso_review_grant_binding VALUES(x.tenant_id,x.subject,x.job_id,x.lease_generation,x.role_value,x.revision,x.worker_actor,x.viewer_epoch,x.worker_epoch,x.grant_sha,x.source_set_sha,x.base_request_sha,x.binding_sha,x.bound_request_sha);
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.seo_aso_review_grant_candidate(t,s,r,rev,j,w,g) c WHERE c.binding_sha=x.binding_sha AND c.bound_request_sha=x.bound_request_sha)
 THEN RAISE SQLSTATE 'P7901' USING MESSAGE='seo_aso_grant_expired'; END IF;
 RETURN x.bound_request_sha;
 EXCEPTION WHEN unique_violation OR check_violation OR SQLSTATE 'P7901' THEN RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_bind_review_grant(text,text,text,bigint,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.seo_aso_bind_review_grant(text,text,text,bigint,text,text,bigint) TO seo_aso_review_reader;
CREATE FUNCTION snapshot_v1.seo_aso_review_grant_current(t text,s text,r text,rev bigint,j text,w text,g bigint,expected_request text)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE x snapshot_v1.seo_aso_review_grant_binding%ROWTYPE;
BEGIN
 IF expected_request IS NULL OR expected_request !~ '^[0-9a-f]{64}$' THEN RETURN false; END IF;
 SELECT * INTO x FROM snapshot_v1.seo_aso_review_grant_candidate(t,s,r,rev,j,w,g);
 IF NOT FOUND OR x.bound_request_sha IS DISTINCT FROM expected_request THEN RETURN false; END IF;
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.seo_aso_review_grant_binding b WHERE (b.tenant_id,b.subject,b.job_id,b.lease_generation)=(t,s,j,g) AND to_jsonb(b)=to_jsonb(x));
END $$;
REVOKE ALL ON FUNCTION snapshot_v1.seo_aso_review_grant_current(text,text,text,bigint,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.seo_aso_review_grant_current(text,text,text,bigint,text,text,bigint,text) TO seo_aso_review_reader;
COMMIT;
