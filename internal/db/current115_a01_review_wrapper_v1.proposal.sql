-- Review-only corrected115 A01 callback bridge, dormant and owner-only.
-- No grants, no historical function/ACL replacement, no GM path, no key bytes.
BEGIN;
DO $pre$
BEGIN
 IF current_database()<>'smarton' OR to_regnamespace('current115_a01_review_v1') IS NOT NULL
 OR NOT snapshot_v1.manifest_launch_prerequisites() OR NOT snapshot_v1.broker_metadata_prerequisites()
 OR NOT snapshot_v1.broker_wire_prereqs() OR NOT snapshot_v1.managed_a01_response_prereqs()
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.broker_consume_launch(text,text,text,text,bigint,bigint,bytea)','9b6a683ff47a3c490d97ab735531e46b5a3380a16f999e144c3865c5ceee2357'),
 ('snapshot_v1.broker_consumed_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','99a92206d8f1e7703959b4a4a05d78312c4b6496346030d527788c527fcf05fb'),
 ('snapshot_v1.broker_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','8b699006fe2ed743a3bec91af4aec570a334b00bff9587b956dae349d2935a8d'),
 ('snapshot_v1.broker_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)','ec0d0ece9bcf70ba59c4cb5e0420d49c648116231f0ac33a311679a02fe0d449'),
 ('snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','688f1196379c29e77e2f100e7a97d57b5b4eddd008b7b7b9322f1aad9e3'),
 ('snapshot_v1.broker_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)','92374d82c0e77c15137aa1abd382aa35ccfa3c09a60d9ee4190ab79771b61f75'),
 ('snapshot_v1.broker_observe_openai_a01_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)','13c4817e83ea68a87c7b99cb7f801a68987230bfbdad9680409be96284fcd89c'),
 ('snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)','88efba1b54e5b0be6d5787c0f6fee6e790bf86dcf4acd2abb4907a7a565bea1f')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))<>8
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.manifest_transport_identity(text,text,text)','e8b6f8f83124612d1d674f3d5cb78fe6d09aab115dd9f4fb74a8937c68d98511'),
 ('snapshot_v1.manifest_transport_catalog()','e5b02e670dae09f91cb1c271e3c763e93400b9489b2107fc322d8f60451b3524'),
 ('snapshot_v1.manifest_launch_prerequisites()','09b553d4af5a71afae9106a5b66eedac2bfc37e8a658faab237319763f5296fd'),
 ('snapshot_v1.broker_metadata_prerequisites()','2f4f8619f9bc6ff7dffb7692438aecb2f9056e1ae82254a85ea47c8e69efe51e'),
 ('snapshot_v1.broker_wire_prereqs()','79fd68ab8c2189a030084c5ab84ed81e565ef6c299faeeded23e03ca48759b2d'),
 ('snapshot_v1.managed_a01_response_prereqs()','538cf650c2cbf4d593c1829ae6f8b6c06535f66f5b21a09e0d72a1ff74649d13')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner))<>6
 THEN RAISE EXCEPTION 'exact corrected115 A01 private callback profile unavailable';END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE SCHEMA current115_a01_review_v1;
REVOKE ALL ON SCHEMA current115_a01_review_v1 FROM PUBLIC;
CREATE TABLE current115_a01_review_v1.binding(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,request_key snapshot_v1.label NOT NULL,
 job_id snapshot_v1.label NOT NULL,worker_actor snapshot_v1.label NOT NULL,
 generation bigint NOT NULL CHECK(generation=1),epoch bigint NOT NULL CHECK(epoch=1),
 request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),fixture_only boolean NOT NULL CHECK(fixture_only),
 PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,request_key) REFERENCES snapshot_v1.customer_strategy_manifest(tenant_id,subject,request_key),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key),
 CHECK(request_key~'^[a-f0-9]{48}$' AND job_id=snapshot_v1.customer_strategy_stage_key(request_key,'A01'))
);
CREATE TABLE current115_a01_review_v1.revoked(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES current115_a01_review_v1.binding(tenant_id,subject,job_id)
);
DO $p$ DECLARE rel text;scope text:='tenant_id=nullif(current_setting(''smarton.current115_a01_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.current115_a01_subject'',true),'''') AND job_id=nullif(current_setting(''smarton.current115_a01_job'',true),'''')';BEGIN
 FOR rel IN SELECT unnest(ARRAY['binding','revoked']) LOOP
  EXECUTE format('ALTER TABLE current115_a01_review_v1.%I ENABLE ROW LEVEL SECURITY',rel);
  EXECUTE format('ALTER TABLE current115_a01_review_v1.%I FORCE ROW LEVEL SECURITY',rel);
  EXECUTE format('REVOKE ALL ON current115_a01_review_v1.%I FROM PUBLIC',rel);
  EXECUTE format('CREATE POLICY exact_read ON current115_a01_review_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''snapshot_owner'',''role_attempt_runtime'',''production_usage_reviewer'') AND %s)',rel,scope);
  EXECUTE format('CREATE POLICY offline_insert ON current115_a01_review_v1.%I FOR INSERT TO snapshot_owner WITH CHECK(session_user=''snapshot_owner'' AND %s)',rel,scope);
 END LOOP;
 CREATE POLICY binding_lock ON current115_a01_review_v1.binding FOR UPDATE TO snapshot_owner USING(session_user IN ('snapshot_owner','role_attempt_runtime','production_usage_reviewer') AND tenant_id=nullif(current_setting('smarton.current115_a01_tenant',true),'') AND subject=nullif(current_setting('smarton.current115_a01_subject',true),'') AND job_id=nullif(current_setting('smarton.current115_a01_job',true),'')) WITH CHECK(false);
END $p$;
CREATE FUNCTION current115_a01_review_v1.immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $f$
BEGIN RAISE EXCEPTION 'corrected115 A01 review binding immutable';END $f$;
CREATE TRIGGER binding_immutable BEFORE UPDATE OR DELETE ON current115_a01_review_v1.binding FOR EACH ROW EXECUTE FUNCTION current115_a01_review_v1.immutable();
CREATE TRIGGER revoked_immutable BEFORE UPDATE OR DELETE ON current115_a01_review_v1.revoked FOR EACH ROW EXECUTE FUNCTION current115_a01_review_v1.immutable();
CREATE FUNCTION current115_a01_review_v1.lock_revocation() RETURNS trigger LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM FROM current115_a01_review_v1.binding b WHERE (b.tenant_id,b.subject,b.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id) FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'corrected115 A01 review scope unavailable';END IF;RETURN NEW;
END $f$;
CREATE TRIGGER revoked_scope_lock BEFORE INSERT ON current115_a01_review_v1.revoked FOR EACH ROW EXECUTE FUNCTION current115_a01_review_v1.lock_revocation();

-- Called only as snapshot_owner inside a wrapper; original role remains
-- session_user. No authority is established merely by offline marker.
CREATE FUNCTION current115_a01_review_v1.worker_scope(t text,s text,j text,w text,g bigint,ep bigint,r text,p text,m text,terminal_only boolean)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b current115_a01_review_v1.binding%ROWTYPE;plan jsonb;
BEGIN
 IF current_database()<>'smarton' OR session_user<>'role_attempt_runtime' OR t IS NULL OR s IS NULL OR j IS NULL OR w IS NULL
 OR g IS DISTINCT FROM 1::bigint OR ep IS DISTINCT FROM 1::bigint OR m IS DISTINCT FROM 'gpt-approved-test'
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR w IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
 OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0'
 OR (r~'^[a-f0-9]{64}$' AND p~'^[a-f0-9]{64}$') IS DISTINCT FROM true OR terminal_only IS NULL THEN RETURN false;END IF;
 PERFORM set_config('smarton.current115_a01_tenant',t,true);PERFORM set_config('smarton.current115_a01_subject',s,true);PERFORM set_config('smarton.current115_a01_job',j,true);
 SELECT * INTO b FROM current115_a01_review_v1.binding x WHERE (x.tenant_id,x.subject,x.job_id,x.worker_actor,x.generation,x.epoch,x.request_sha,x.payload_sha,x.fixture_only)=(t,s,j,w,g,ep,r,p,true) FOR SHARE;
 IF NOT FOUND THEN RETURN false;END IF;
 IF terminal_only THEN RETURN true;END IF; -- unknown only: original durable MAY_HAVE_SENT guard remains mandatory.
 IF b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM current115_a01_review_v1.revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR snapshot_v1.manifest_transport_identity(t,s,j) IS DISTINCT FROM 'A01_PREPARED' THEN RETURN false;END IF;
 plan:=snapshot_v1.manifest_launch_plan(t,s,j,'A01');
 IF plan IS NULL OR (plan->>'request_key',plan->>'worker_actor',plan->>'request_sha',plan->>'payload_sha',plan->>'configuration_sha',plan->>'model',plan->>'provider') IS DISTINCT FROM (b.request_key::text,w,r,p,b.configuration_sha,'gpt-approved-test','openai')
 OR (plan->>'generation')::bigint<>g OR b.expires_at>to_timestamp((plan->>'lease_until')::bigint) THEN RETURN false;END IF;
 PERFORM set_config('smarton.broker_job',j,true);
 IF NOT EXISTS(SELECT FROM snapshot_v1.manifest_launch_approval a WHERE (a.tenant_id,a.subject,a.job_id,a.stage,a.request_sha,a.payload_sha,a.configuration_sha,a.provider,a.model)=(t,s,j,'A01',r,p,b.configuration_sha,'openai','gpt-approved-test')
  AND a.reviewer_actor NOT IN (s,w,plan->>'owner_actor',plan->>'operator_actor') AND a.expires_at>=b.expires_at
  AND encode(sha256(convert_to(to_jsonb(a)::text,'UTF8')),'hex')=b.launch_sha)
 OR EXISTS(SELECT FROM snapshot_v1.manifest_launch_revoked a WHERE (a.tenant_id,a.subject,a.job_id)=(t,s,j)) THEN RETURN false;END IF;
 RETURN true;
END;$f$;
CREATE FUNCTION current115_a01_review_v1.wire_step(op text,t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF op IS NULL OR op NOT IN ('consume','consumed_current','arm','admit','current','unknown') OR octet_length(challenge) IS DISTINCT FROM 32
 OR current115_a01_review_v1.worker_scope(t,s,j,w,g,ep,r,p,m,op='unknown') IS DISTINCT FROM true THEN RETURN false;END IF;
 CASE op
 WHEN 'consume' THEN RETURN snapshot_v1.broker_consume_launch(t,s,j,w,g,ep,challenge);
 WHEN 'consumed_current' THEN RETURN snapshot_v1.broker_consumed_current(t,s,j,w,g,ep,challenge,r,p,m);
 WHEN 'arm' THEN RETURN snapshot_v1.broker_arm_dispatch(t,s,j,w,g,ep,challenge,r,p,m);
 WHEN 'admit' THEN RETURN snapshot_v1.broker_admit_wire(t,s,j,w,g,ep,challenge,r,p,m);
 WHEN 'current' THEN RETURN snapshot_v1.broker_committed_wire_current(t,s,j,w,g,ep,challenge,r,p,m);
 WHEN 'unknown' THEN RETURN snapshot_v1.broker_finish_wire_unknown(t,s,j,w,g,ep,challenge,r,p,m);
 ELSE RETURN false;
 END CASE;
END;$f$;
CREATE FUNCTION current115_a01_review_v1.observe(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text,rid text,rawhash text,replyhash text,outdigest text,inp bigint,outp bigint,cost bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF octet_length(challenge) IS DISTINCT FROM 32 OR current115_a01_review_v1.worker_scope(t,s,j,w,g,ep,r,p,m,false) IS DISTINCT FROM true THEN RETURN false;END IF;
 RETURN snapshot_v1.broker_observe_openai_a01_response(t,s,j,w,g,ep,challenge,r,p,m,rid,rawhash,replyhash,outdigest,inp,outp,cost);
END;$f$;
CREATE FUNCTION current115_a01_review_v1.confirm(t text,s text,j text,r text,p text,cfg text,rid text,rawhash text,replyhash text,outdigest text,inp bigint,outp bigint,cost bigint)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b current115_a01_review_v1.binding%ROWTYPE;
BEGIN
 IF current_database()<>'smarton' OR session_user<>'production_usage_reviewer' OR t IS NULL OR s IS NULL OR j IS NULL
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0'
 OR (r~'^[a-f0-9]{64}$' AND p~'^[a-f0-9]{64}$' AND cfg~'^[a-f0-9]{64}$') IS DISTINCT FROM true THEN RETURN false;END IF;
 PERFORM set_config('smarton.current115_a01_tenant',t,true);PERFORM set_config('smarton.current115_a01_subject',s,true);PERFORM set_config('smarton.current115_a01_job',j,true);
 SELECT * INTO b FROM current115_a01_review_v1.binding x WHERE (x.tenant_id,x.subject,x.job_id,x.request_sha,x.payload_sha,x.configuration_sha,x.fixture_only)=(t,s,j,r,p,cfg,true) FOR SHARE;
 IF NOT FOUND OR b.expires_at<=clock_timestamp() OR EXISTS(SELECT FROM current115_a01_review_v1.revoked x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j)) THEN RETURN false;END IF;
 -- Original exact independent observed-response confirmation and its existing
 -- usage/output fences decide; this wrapper cannot insert or fabricate receipt.
 RETURN snapshot_v1.confirm_managed_a01_response(t,s,j,r,p,cfg,rid,rawhash,replyhash,outdigest,inp,outp,cost);
END;$f$;
REVOKE ALL ON FUNCTION current115_a01_review_v1.immutable(),current115_a01_review_v1.lock_revocation(),current115_a01_review_v1.worker_scope(text,text,text,text,bigint,bigint,text,text,text,boolean),
 current115_a01_review_v1.wire_step(text,text,text,text,text,bigint,bigint,bytea,text,text,text),
 current115_a01_review_v1.observe(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint),
 current115_a01_review_v1.confirm(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;
-- Intentionally no EXECUTE or schema access grant. Positive scratch activation
-- must separately review the exact new profile, process custody and role ACLs.
COMMIT;
