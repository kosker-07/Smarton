-- Review-only composed managed A02 response/receipt/output profile.
-- Requires exact already-reviewed A01, stage metadata and A02 stage-wire draft.
-- No provider network, credential, dispatch, charge or default executable grants.
-- Original A01 profile source, tables and wire fingerprint are untouched.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ BEGIN
 IF snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.stage_broker_prereqs() IS DISTINCT FROM true OR snapshot_v1.stage_a02_wire_prereqs() IS DISTINCT FROM true
 OR snapshot_v1.stage_broker_catalog_fingerprint() IS DISTINCT FROM 'f789a2e91995daff5d61518c29ef4322793f1ec799958a55ae91d234e60e6b82'
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.managed_a01_response_prereqs()','043c4973acecee7be4ab77d799cefd0a101e667bd1070d830bc5b62aae7cac32'),
 ('snapshot_v1.stage_broker_prereqs()','dbfe0f3e709f1d4049fc0c4dc63e0dbd08e2de46f16e6befe6a36e3fe5123a13'),
 ('snapshot_v1.stage_a02_wire_prereqs()','0b838abf330060bfbbf2c5919ed8f5cfbd5c5ba194ab09749496929b57f35d7a')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>3
 THEN RAISE EXCEPTION 'exact prior managed stage wire profile required';END IF;
END $p$;
-- Exact composed stage UNKNOWN visibility; no direct access to the table.
CREATE POLICY stage_a02_response_reviewer_unknown_read ON snapshot_v1.manifest_stage_broker_unknown FOR SELECT TO snapshot_owner
 USING(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_id=current_setting('smarton.receipt_job',true));
CREATE POLICY stage_a02_response_metadata_terminal_read ON snapshot_v1.role_attempt FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_stage_transport_broker' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.stage_broker_job',true));
CREATE FUNCTION snapshot_v1.stage_a02_response_unknown_after_output_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='customer_strategy_stage_transport_broker' AND EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE (a.tenant_id,a.subject,a.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id) AND a.state='REVIEW_PENDING' AND a.output_sha256 IS NOT NULL)
 THEN RAISE EXCEPTION 'managed A02 output already independently finalized' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a02_response_unknown_after_output_fence() FROM PUBLIC;
CREATE TRIGGER zz_stage_a02_response_unknown_after_output_fence BEFORE INSERT ON snapshot_v1.manifest_stage_broker_unknown FOR EACH ROW EXECUTE FUNCTION snapshot_v1.stage_a02_response_unknown_after_output_fence();
CREATE TABLE snapshot_v1.manifest_stage_a02_response_observed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 epoch bigint NOT NULL CHECK(epoch>0),worker_actor snapshot_v1.label NOT NULL,generation bigint NOT NULL CHECK(generation>0),
 attempt_id text NOT NULL,request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),model text NOT NULL,
 response_id_sha text NOT NULL CHECK(response_id_sha~'^[a-f0-9]{64}$'),response_sha text NOT NULL CHECK(response_sha~'^[a-f0-9]{64}$'),
 reply_sha text NOT NULL CHECK(reply_sha~'^[a-f0-9]{64}$'),normalized_output_sha text NOT NULL CHECK(normalized_output_sha~'^[a-f0-9]{64}$'),
 input_tokens bigint NOT NULL CHECK(input_tokens BETWEEN 1 AND 100000),output_tokens bigint NOT NULL CHECK(output_tokens BETWEEN 1 AND 100000),
 cost_microusd bigint NOT NULL CHECK(cost_microusd BETWEEN 1 AND 1000000000000),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),transaction_id xid8 NOT NULL DEFAULT pg_current_xact_id(),PRIMARY KEY(tenant_id,subject,job_id), UNIQUE(response_id_sha),
 -- FK to existing canonical dispatch, not to the fingerprint-pinned wire
 -- table. The private witness independently checks the actual wire row.
 FOREIGN KEY(tenant_id,subject,job_id,request_sha,payload_sha,configuration_sha) REFERENCES snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
);
ALTER TABLE snapshot_v1.manifest_stage_a02_response_observed ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.manifest_stage_a02_response_observed FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.manifest_stage_a02_response_observed FROM PUBLIC;
CREATE POLICY stage_a02_response_runtime_read ON snapshot_v1.manifest_stage_a02_response_observed FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.stage_a02_response_job',true));
CREATE POLICY stage_a02_response_runtime_insert ON snapshot_v1.manifest_stage_a02_response_observed FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.stage_a02_response_job',true));
CREATE POLICY stage_a02_response_receipt_read ON snapshot_v1.manifest_stage_a02_response_observed FOR SELECT TO snapshot_owner
 USING(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_id=current_setting('smarton.receipt_job',true));

-- Independent reviewer commits the exact independently normalized digest
-- before the ordinary production_usage_receipt INSERT. Separate principal,
-- immutable witness, no raw response bytes and no alternate receipt API.
CREATE TABLE snapshot_v1.manifest_stage_a02_response_reviewed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 normalized_output_sha text NOT NULL CHECK(normalized_output_sha~'^[a-f0-9]{64}$'),
 response_sha text NOT NULL CHECK(response_sha~'^[a-f0-9]{64}$'),
 reviewer_login name NOT NULL CHECK(reviewer_login='production_usage_reviewer'),
 reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),transaction_id xid8 NOT NULL DEFAULT pg_current_xact_id(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_stage_a02_response_observed(tenant_id,subject,job_id)
);
ALTER TABLE snapshot_v1.manifest_stage_a02_response_reviewed ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.manifest_stage_a02_response_reviewed FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.manifest_stage_a02_response_reviewed FROM PUBLIC;
CREATE POLICY stage_a02_response_reviewed_receipt_read ON snapshot_v1.manifest_stage_a02_response_reviewed FOR SELECT TO snapshot_owner
 USING(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_id=current_setting('smarton.receipt_job',true));
CREATE POLICY stage_a02_response_reviewed_receipt_insert ON snapshot_v1.manifest_stage_a02_response_reviewed FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_id=current_setting('smarton.receipt_job',true));
CREATE POLICY stage_a02_response_reviewed_runtime_read ON snapshot_v1.manifest_stage_a02_response_reviewed FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.stage_a02_response_job',true));

CREATE FUNCTION snapshot_v1.stage_a02_response_catalog_fingerprint() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
WITH rel AS(SELECT c.oid,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ('manifest_stage_a02_response_observed','manifest_stage_a02_response_reviewed') AND c.relkind='r'),
pieces AS(
 SELECT 'rel|'||r.relname||'|'||c.relrowsecurity||'|'||c.relforcerowsecurity||'|'||pg_get_userbyid(c.relowner)||'|'||coalesce(c.relacl::text,'<default>') AS item FROM rel r JOIN pg_class c ON c.oid=r.oid
 UNION ALL SELECT 'col|'||r.relname||'|'||a.attnum||'|'||a.attname||'|'||format_type(a.atttypid,a.atttypmod)||'|'||a.attnotnull||'|'||coalesce(a.attacl::text,'<none>')||'|'||coalesce(pg_get_expr(d.adbin,d.adrelid),'<none>') FROM rel r JOIN pg_attribute a ON a.attrelid=r.oid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'constraint|'||r.relname||'|'||c.conname||'|'||c.convalidated||'|'||c.condeferrable||'|'||c.condeferred||'|'||pg_get_constraintdef(c.oid) FROM rel r JOIN pg_constraint c ON c.conrelid=r.oid
 UNION ALL SELECT 'policy|'||c.relname||'|'||p.polname||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||coalesce((SELECT string_agg(coalesce(pg_get_userbyid(x),'<public>'),',' ORDER BY coalesce(pg_get_userbyid(x),'<public>') COLLATE "C") FROM unnest(p.polroles) x),'<none>')||'|'||coalesce(pg_get_expr(p.polqual,p.polrelid),'<none>')||'|'||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'<none>') FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND (p.polrelid IN (SELECT oid FROM rel) OR p.polname LIKE 'stage_a02_response_%')
 UNION ALL SELECT 'trigger|'||r.relname||'|'||t.tgname||'|'||t.tgenabled::text||'|'||pg_get_triggerdef(t.oid) FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
 ) SELECT encode(sha256(convert_to(string_agg(item,E'\n' ORDER BY item COLLATE "C"),'UTF8')),'hex') FROM pieces;
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a02_response_catalog_fingerprint() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.broker_observe_openai_a02_response(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text,rid text,rawhash text,replyhash text,outdigest text,inp bigint,outp bigint,cost bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE z snapshot_v1.manifest_stage_a02_wire_admission%ROWTYPE;d snapshot_v1.production_dispatch%ROWTYPE;v snapshot_v1.production_provider_approval%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' THEN RETURN false;END IF;
 PERFORM set_config('smarton.stage_a02_response_job',j,true);
 IF rid IS NULL OR rid!~'^[a-f0-9]{64}$' OR rawhash IS NULL OR rawhash!~'^[a-f0-9]{64}$' OR replyhash IS NULL OR replyhash!~'^[a-f0-9]{64}$' OR outdigest IS NULL OR outdigest!~'^[a-f0-9]{64}$' OR inp IS NULL OR inp NOT BETWEEN 1 AND 100000 OR outp IS NULL OR outp NOT BETWEEN 1 AND 100000 OR cost IS NULL OR cost NOT BETWEEN 1 AND 1000000000000 THEN RETURN false;END IF;
 IF snapshot_v1.managed_a02_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.stage_a02_committed_wire_current(t,s,j,w,g,ep,challenge,r,p,m) IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO z FROM snapshot_v1.manifest_stage_a02_wire_admission x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.worker_actor,x.generation,x.request_sha,x.payload_sha,x.model)=(t,s,j,ep,w,g,r,p,m) AND x.state='MAY_HAVE_SENT' AND x.transaction_id<>pg_current_xact_id();
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO d FROM snapshot_v1.production_dispatch x WHERE (x.tenant_id,x.subject,x.job_id,x.request_sha256,x.payload_sha256,x.configuration_sha256)=(t,s,j,r,p,z.configuration_sha);
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO v FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.request_sha256,x.payload_sha256,x.configuration_sha256,x.model,x.provider)=(t,s,j,g,r,p,z.configuration_sha,m,'openai');
 IF NOT FOUND OR inp>d.approved_input_tokens OR outp>d.max_output_tokens OR cost>least(d.quoted_ceiling_microusd,d.owner_cap_microusd,d.reserved_microusd)
 OR cost::numeric IS DISTINCT FROM ceil((inp::numeric*v.input_rate_microusd_per_million+outp::numeric*v.output_rate_microusd_per_million)/1000000) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_stage_a02_response_observed(tenant_id,subject,job_id,epoch,worker_actor,generation,attempt_id,request_sha,payload_sha,configuration_sha,model,response_id_sha,response_sha,reply_sha,normalized_output_sha,input_tokens,output_tokens,cost_microusd)
 VALUES(t,s,j,ep,w,g,z.attempt_id,r,p,z.configuration_sha,m,rid,rawhash,replyhash,outdigest,inp,outp,cost) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_observe_openai_a02_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.confirm_managed_a02_response(t text,s text,j text,r text,p text,cfg text,rid text,rawhash text,replyhash text,outdigest text,inp bigint,outp bigint,cost bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'production_usage_reviewer' OR snapshot_v1.managed_a02_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_receipt_identity(t,s,j) IS DISTINCT FROM true
 OR NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204))
 OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_stage_broker:'||t||':'||j,0))
 OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_a02_response_observed z JOIN snapshot_v1.role_attempt a USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.normalized_output_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 =(t,s,j,r,p,cfg,rid,rawhash,replyhash,outdigest,inp,outp,cost)
 AND z.transaction_id<>pg_current_xact_id() AND (a.attempt_id,a.worker_actor,a.lease_generation,a.request_sha256,a.state)=(z.attempt_id,z.worker_actor,z.generation,z.request_sha,'PRESEND'))
 THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_stage_a02_response_reviewed(tenant_id,subject,job_id,normalized_output_sha,response_sha,reviewer_login) VALUES(t,s,j,outdigest,rawhash,session_user) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.confirm_managed_a02_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.stage_a02_receipt_exact(n snapshot_v1.production_usage_receipt) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF snapshot_v1.managed_receipt_identity(n.tenant_id,n.subject,n.job_id) IS DISTINCT FROM true THEN RETURN false;END IF;
 IF snapshot_v1.managed_a02_response_prereqs() IS DISTINCT FROM true OR n.provider IS DISTINCT FROM 'openai' OR NOT pg_try_advisory_xact_lock(hashtextextended(n.tenant_id||':'||n.subject||':'||n.job_id,721204))
 OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_stage_broker:'||n.tenant_id||':'||n.job_id,0))
 OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(n.tenant_id,n.subject,n.job_id))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_a02_response_observed z JOIN snapshot_v1.manifest_stage_a02_response_reviewed v USING(tenant_id,subject,job_id) JOIN snapshot_v1.role_attempt a USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 =(n.tenant_id,n.subject,n.job_id,n.request_sha256,n.payload_sha256,n.configuration_sha256,n.response_id_sha256,n.response_sha256,n.reply_sha256,n.input_tokens,n.output_tokens,n.cost_microusd)
 AND z.transaction_id<>pg_current_xact_id() AND v.transaction_id<>pg_current_xact_id()
 AND (v.normalized_output_sha,v.response_sha,v.reviewer_login)=(z.normalized_output_sha,z.response_sha,'production_usage_reviewer')
 AND (a.attempt_id,a.worker_actor,a.lease_generation,a.request_sha256,a.state)=(z.attempt_id,z.worker_actor,z.generation,z.request_sha,'PRESEND'))
 THEN RETURN false;END IF;
 RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a02_receipt_exact(snapshot_v1.production_usage_receipt) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.stage_a02_output_exact(oldrow snapshot_v1.role_attempt,n snapshot_v1.role_attempt) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE admitted boolean;ep bigint;
BEGIN
 IF session_user<>'role_attempt_runtime' THEN RETURN false;END IF;
 PERFORM set_config('smarton.stage_a02_response_job',n.job_id,true);PERFORM set_config('smarton.stage_launch_job',n.job_id,true);PERFORM set_config('smarton.stage_broker_job',n.job_id,true);
 SELECT x.epoch INTO ep FROM snapshot_v1.manifest_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id)=(n.tenant_id,n.subject,n.job_id);
 IF FOUND THEN PERFORM set_config('smarton.stage_broker_epoch',ep::text,true);END IF;
 IF n.state='UNKNOWN_EXTERNAL' THEN RETURN true;END IF;
 IF snapshot_v1.managed_a02_response_prereqs() IS DISTINCT FROM true THEN RETURN false;END IF;
 -- A durable MAY_HAVE_SENT admission means charge is possibly incurred. A
 -- direct NOT_SENT or other unverified terminal cannot overwrite that fact.
 admitted:=EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_a02_wire_admission z WHERE (z.tenant_id,z.subject,z.job_id)=(n.tenant_id,n.subject,n.job_id));
 IF EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(n.tenant_id,n.subject,n.job_id)) THEN RETURN false;END IF;
 IF NOT admitted AND n.state NOT IN ('REVIEW_PENDING','BLOCKED') THEN RETURN true;END IF;
 IF NOT admitted OR n.state IS DISTINCT FROM 'REVIEW_PENDING' OR oldrow.state IS DISTINCT FROM 'PRESEND'
 OR NOT pg_try_advisory_xact_lock(hashtextextended(n.tenant_id||':'||n.subject||':'||n.job_id,721204))
 OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_stage_broker:'||n.tenant_id||':'||n.job_id,0))
 OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(n.tenant_id,n.subject,n.job_id))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_a02_response_observed z JOIN snapshot_v1.manifest_stage_a02_response_reviewed v USING(tenant_id,subject,job_id) JOIN snapshot_v1.production_usage_receipt u USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.worker_actor,z.generation,z.attempt_id,z.request_sha,z.reply_sha,z.normalized_output_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 =(n.tenant_id,n.subject,n.job_id,n.worker_actor,n.lease_generation,n.attempt_id,n.request_sha256,n.raw_reply_sha256,n.output_sha256,n.input_tokens,n.output_tokens,n.cost_microusd)
 AND z.transaction_id<>pg_current_xact_id() AND v.transaction_id<>pg_current_xact_id()
 AND (v.normalized_output_sha,v.response_sha,v.reviewer_login)=(z.normalized_output_sha,z.response_sha,'production_usage_reviewer')
 AND (u.request_sha256,u.payload_sha256,u.configuration_sha256,u.response_id_sha256,u.response_sha256,u.reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd,u.provider)
 =(z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.input_tokens,z.output_tokens,z.cost_microusd,'openai'))
 OR snapshot_v1.manifest_a02_runtime_current(n.tenant_id,n.subject,n.job_id,n.worker_actor,n.lease_generation,n.request_sha256) IS DISTINCT FROM true
 THEN RETURN false;END IF;
 RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a02_output_exact(snapshot_v1.role_attempt,snapshot_v1.role_attempt) FROM PUBLIC;
CREATE OR REPLACE FUNCTION snapshot_v1.managed_openai_receipt_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NOT snapshot_v1.managed_receipt_identity(NEW.tenant_id,NEW.subject,NEW.job_id) THEN RETURN NEW;END IF;
 -- Exact A02 route only. Existing A01 logic remains unchanged for all other managed identities.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id)) THEN
  IF snapshot_v1.stage_a02_receipt_exact(NEW) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed A02 response receipt unavailable' USING ERRCODE='42501';END IF;RETURN NEW;
 END IF;
 IF snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR NEW.provider IS DISTINCT FROM 'openai' OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||NEW.tenant_id||':'||NEW.job_id,0))
 OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_response_observed z JOIN snapshot_v1.manifest_broker_response_reviewed v USING(tenant_id,subject,job_id) JOIN snapshot_v1.role_attempt a USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 =(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.request_sha256,NEW.payload_sha256,NEW.configuration_sha256,NEW.response_id_sha256,NEW.response_sha256,NEW.reply_sha256,NEW.input_tokens,NEW.output_tokens,NEW.cost_microusd)
 AND (v.normalized_output_sha,v.response_sha,v.reviewer_login)=(z.normalized_output_sha,z.response_sha,'production_usage_reviewer')
 AND (a.attempt_id,a.worker_actor,a.lease_generation,a.request_sha256,a.state)=(z.attempt_id,z.worker_actor,z.generation,z.request_sha,'PRESEND'))
 THEN RAISE EXCEPTION 'managed response receipt unavailable' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.managed_openai_output_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ident text;admitted boolean;
BEGIN
 IF NEW.state IN ('CLAIMED','PRESEND') OR session_user<>'role_attempt_runtime' THEN RETURN NEW;END IF;
 ident:=snapshot_v1.manifest_transport_identity(NEW.tenant_id,NEW.subject,NEW.job_id);
 PERFORM set_config('smarton.stage_launch_job',NEW.job_id,true);
 IF ident='A02_PLAN' OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_launch_binding b WHERE (b.tenant_id,b.subject,b.job_id,b.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A02'))
 OR (ident IN ('MAPPED','MANIFEST_STAGE_KEY') AND EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject)=(NEW.tenant_id,NEW.subject) AND snapshot_v1.customer_strategy_stage_key(m.request_key,'A02')=NEW.job_id)) THEN
  IF snapshot_v1.stage_a02_output_exact(OLD,NEW) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed A02 output exact response/receipt unavailable' USING ERRCODE='42501';END IF;RETURN NEW;
 END IF;
 IF ident IS NULL THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.broker_job',NEW.job_id,true);
 IF NEW.state='UNKNOWN_EXTERNAL' THEN RETURN NEW;END IF;
 -- A durable MAY_HAVE_SENT admission means charge is possibly incurred. A
 -- direct NOT_SENT or other unverified terminal cannot overwrite that fact.
 admitted:=EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_wire_admission z WHERE (z.tenant_id,z.subject,z.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id));
 IF NOT admitted AND NEW.state NOT IN ('REVIEW_PENDING','BLOCKED') THEN RETURN NEW;END IF;
 IF snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR NOT admitted OR ident IS DISTINCT FROM 'A01_PREPARED' OR NEW.state IS DISTINCT FROM 'REVIEW_PENDING' OR OLD.state IS DISTINCT FROM 'PRESEND'
 OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||NEW.tenant_id||':'||NEW.job_id,0))
 OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_response_observed z JOIN snapshot_v1.manifest_broker_response_reviewed v USING(tenant_id,subject,job_id) JOIN snapshot_v1.production_usage_receipt u USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.worker_actor,z.generation,z.attempt_id,z.request_sha,z.reply_sha,z.normalized_output_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 =(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.attempt_id,NEW.request_sha256,NEW.raw_reply_sha256,NEW.output_sha256,NEW.input_tokens,NEW.output_tokens,NEW.cost_microusd)
 AND (v.normalized_output_sha,v.response_sha,v.reviewer_login)=(z.normalized_output_sha,z.response_sha,'production_usage_reviewer')
 AND (u.request_sha256,u.payload_sha256,u.configuration_sha256,u.response_id_sha256,u.response_sha256,u.reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd,u.provider)
 =(z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.input_tokens,z.output_tokens,z.cost_microusd,'openai'))
 OR snapshot_v1.manifest_a01_runtime_current(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.worker_actor,NEW.lease_generation,NEW.request_sha256) IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'managed output exact response/receipt unavailable' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.managed_a01_response_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.broker_wire_prereqs() IS TRUE
 AND (SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grantable AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=CASE WHEN v.sig LIKE 'snapshot_v1.confirm_managed_a01_response(%' THEN 'production_usage_reviewer' ELSE 'role_attempt_runtime' END) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.broker_observe_openai_a01_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)','13c4817e83ea68a87c7b99cb7f801a68987230bfbdad9680409be96284fcd89c',true,true),
 ('snapshot_v1.managed_receipt_identity(text,text,text)','c9aa7fc6fd2b74b97a7fc8ecbc6372d4506ed02183715611c7dcf8e67a752355',false,false),
 ('snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)','88efba1b54e5b0be6d5787c0f6fee6e790bf86dcf4acd2abb4907a7a565bea1f',true,true),
 ('snapshot_v1.managed_openai_receipt_fence()','7d041d4700a27a7349872ffcd3cf4da0e91aca264211903b4f4717acf0724fa5',true,false),
 ('snapshot_v1.managed_openai_output_fence()','f22e7e2bda21e88a9183d5f82865e74c1e7ffe09aed4948b008cd6a41c3ca798',true,false),
 ('snapshot_v1.managed_openai_unknown_after_output_fence()','855855917e26acc1a47248f88ef4948eb4bd71065d9123006a75e373e85e3d93',true,false)
 ) v(sig,digest,definer,grantable) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=3 FROM (VALUES
 ('snapshot_v1.production_usage_receipt','zz_managed_openai_receipt_fence','snapshot_v1.managed_openai_receipt_fence()',7,false),
 ('snapshot_v1.role_attempt','zz_managed_openai_output_fence','snapshot_v1.managed_openai_output_fence()',19,true),
 ('snapshot_v1.manifest_broker_unknown','zz_managed_openai_unknown_after_output_fence','snapshot_v1.managed_openai_unknown_after_output_fence()',7,false)
 ) v(rel,n,sig,typ,has_state)
 JOIN pg_trigger x ON x.tgrelid=to_regclass(v.rel) AND x.tgname=v.n AND x.tgfoid=to_regprocedure(v.sig) AND x.tgtype=v.typ
 WHERE x.tgenabled='O' AND NOT x.tgisinternal AND x.tgqual IS NULL AND x.tgnargs=0 AND x.tgattr::text=CASE WHEN v.has_state THEN (SELECT a.attnum::text FROM pg_attribute a WHERE a.attrelid=x.tgrelid AND a.attname='state' AND NOT a.attisdropped) ELSE '' END)
 AND (SELECT count(*)=2 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_broker_response_observed'::regclass,'snapshot_v1.manifest_broker_response_reviewed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner));
$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.stage_broker_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.stage_launch_prereqs() IS TRUE AND snapshot_v1.broker_metadata_prerequisites() IS TRUE AND snapshot_v1.broker_wire_prereqs() IS TRUE AND snapshot_v1.managed_a01_response_prereqs() IS TRUE AND snapshot_v1.manifest_transport_catalog() IS TRUE
 AND (SELECT count(*)=7 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grant_role<>'none' AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=v.grant_role) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))
 AND (v.grant_role<>'customer_strategy_stage_transport_broker' OR has_function_privilege('customer_strategy_stage_transport_broker',p.oid,'EXECUTE'))),false)
 FROM (VALUES
 ('snapshot_v1.stage_broker_disable_lock()','c4ecd4daaecb0922f3216fc325570f0f1af9865586c880725bd942172d980795',true,'v','none'),
 ('snapshot_v1.stage_broker_acl()','37b74e0b0c87811fd8891e964285d40a155fc2e042f5da20e86095bb8c48c69e',false,'s','none'),
 ('snapshot_v1.stage_broker_metadata_authority(text,text,text,bigint)','949abc85e4e245bce538c1a3d32df2071db344cb2613b033d72fb695456179c2',false,'v','none'),
 ('snapshot_v1.request_stage_a02_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)','42b4e426a709dab81de1f0c82f1c5a3c67fa6d7029beb4101abe4a1a003088e6',true,'v','customer_strategy_stage_transport_broker'),
 ('snapshot_v1.consume_stage_a02_broker(text,text,text,text,bigint,bigint,bytea)','31705c2f9f5da2459c7dea5da977eeb42373b92e358f62a2257836b19303cc56',true,'v','role_attempt_runtime'),
 ('snapshot_v1.mark_stage_a02_broker_unknown(text,text,text,bigint,text)','3a0ddc8839de27713f27450c51cfcce59047751ce98bdc5f8a2e2e497e211d9b',true,'v','customer_strategy_stage_transport_broker'),
 ('snapshot_v1.stage_broker_catalog_fingerprint()','3b05827ec5e14be2b796c1b31637fba13e03b3f2d2507f9f56c8fec409d1e65d',false,'s','none')
 ) v(sig,digest,definer,volatility,grant_role) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=5 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_stage_broker_binding'::regclass,'snapshot_v1.manifest_stage_broker_disabled'::regclass,'snapshot_v1.manifest_stage_broker_request'::regclass,'snapshot_v1.manifest_stage_broker_consumed'::regclass,'snapshot_v1.manifest_stage_broker_unknown'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND (SELECT count(*)=5 FROM pg_constraint c WHERE c.contype='p' AND c.conrelid IN ('snapshot_v1.manifest_stage_broker_binding'::regclass,'snapshot_v1.manifest_stage_broker_disabled'::regclass,'snapshot_v1.manifest_stage_broker_request'::regclass,'snapshot_v1.manifest_stage_broker_consumed'::regclass,'snapshot_v1.manifest_stage_broker_unknown'::regclass) AND pg_get_constraintdef(c.oid)='PRIMARY KEY (tenant_id, subject, job_id, epoch)')
 AND EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='snapshot_v1.manifest_stage_broker_disabled'::regclass AND t.tgname='stage_broker_disable_lock' AND t.tgfoid=to_regprocedure('snapshot_v1.stage_broker_disable_lock()') AND t.tgenabled='O' AND t.tgtype=7 AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0)
 AND snapshot_v1.stage_broker_catalog_fingerprint() IS NOT DISTINCT FROM 'd09eaf50115ee67f8a19fab8c457414c871bb8dc0ba2173bb704bd5e8b2c5ac1';
$f$;
CREATE OR REPLACE FUNCTION snapshot_v1.stage_a02_wire_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.stage_broker_prereqs() IS TRUE
 AND EXISTS(SELECT FROM pg_roles r WHERE r.rolname='customer_strategy_stage_transport_broker' AND r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication) AND NOT EXISTS(SELECT FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND has_function_privilege('customer_strategy_stage_transport_broker',p.oid,'EXECUTE') AND p.oid NOT IN (to_regprocedure('snapshot_v1.request_stage_a02_broker(text,text,text,bigint,text,text,text,text,text,text,timestamptz)'),to_regprocedure('snapshot_v1.mark_stage_a02_broker_unknown(text,text,text,bigint,text)')))
 AND NOT EXISTS(SELECT FROM pg_class p JOIN pg_namespace n ON n.oid=p.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_witness_v1','gm_witness_ext','gm_projection_v1','gm_full_witness_v1') AND p.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege('customer_strategy_stage_transport_broker',p.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege('customer_strategy_stage_transport_broker',p.oid,'DELETE,TRUNCATE,TRIGGER')))
 AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.stage_broker_prereqs()') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='e62904bd45920427a2855140daa1ddf68de9781f26fe6373f4365cb55e0310fe')
 AND (SELECT count(*)=7 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grantable AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.stage_a02_wire_authority(text,text,text,text,bigint,bigint,bytea,text,text,text)','746dc570ccc14eb39ae369b74d652f2ee9506cd2a1b93e704cb824e0526557ca',false,'v',false),
 ('snapshot_v1.stage_a02_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text)','dc16946583149268e0e3bd40978c917bc42c6052bfb05822cddc041c3f174f95',true,'v',false),
 ('snapshot_v1.stage_a02_dispatch_scope_current(text,text,text,text,bigint,text,text,text)','6ba19d5654fb763f3b8c32dbadae0fa7e598b07ba50211db8f4de8ccf197a880',false,'v',false),
 ('snapshot_v1.stage_a02_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text)','1cc3c6e3a0a6d72802905f59826d0af97022e7cd7c1d52e256db6a28f59638cc',true,'v',false),
 ('snapshot_v1.stage_a02_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)','b51a1e0a59677434a75237213491bf8eb2ef11c256d0cfcda5102d064c070a81',true,'v',false),
 ('snapshot_v1.stage_a02_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text)','39c02b6095bd9f2c4dec1138040e7e9ebb1078ca7de068df9948232ed8d595ed',true,'v',false),
 ('snapshot_v1.stage_a02_wire_catalog_fingerprint()','ef004a44d63c9902165919eaf9ba225405843d67072f1ec2e5d6abfa2377d805',false,'s',false)
 ) v(sig,digest,definer,volatility,grantable) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=3 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_stage_a02_send_enable'::regclass,'snapshot_v1.manifest_stage_a02_dispatch_scope'::regclass,'snapshot_v1.manifest_stage_a02_wire_admission'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner' AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND snapshot_v1.stage_a02_wire_catalog_fingerprint() IS NOT DISTINCT FROM 'f15b3984fb8ba7e517ec4a37d7c6e605eb91bdd029799467c709fe228ae10f1f';
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a02_wire_authority(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.stage_a02_arm_dispatch(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.stage_a02_dispatch_scope_current(text,text,text,text,bigint,text,text,text),snapshot_v1.stage_a02_admit_wire(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.stage_a02_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.stage_a02_finish_wire_unknown(text,text,text,text,bigint,bigint,bytea,text,text,text),snapshot_v1.stage_a02_wire_catalog_fingerprint(),snapshot_v1.stage_a02_wire_prereqs() FROM PUBLIC;
-- No execution grants; no canonical transport changes. Fingerprint probe only.
DO $post$ BEGIN IF snapshot_v1.stage_a02_wire_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'exact internal stage-wire prerequisites';END IF;END $post$;
COMMIT;CREATE FUNCTION snapshot_v1.managed_a02_response_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.stage_a02_wire_prereqs() IS TRUE AND snapshot_v1.stage_broker_prereqs() IS TRUE AND snapshot_v1.managed_a01_response_prereqs() IS TRUE
 AND snapshot_v1.stage_broker_catalog_fingerprint()='d09eaf50115ee67f8a19fab8c457414c871bb8dc0ba2173bb704bd5e8b2c5ac1'
 AND snapshot_v1.stage_a02_response_catalog_fingerprint()='3459200318a014836e14969b4ef7169770d2e477d23c3b2d63b9ed3a1a350da4'
 AND (SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grant_role<>'none' AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=v.grant_role) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.broker_observe_openai_a02_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)','ec4ac037c68aaf1327df9e25141dcf11e079e1c06bee2654e444b1cbace21c2f',true,'v','role_attempt_runtime'),
 ('snapshot_v1.confirm_managed_a02_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)','6a378321657c276f5a8cd8d5b02fb05adf67d2e69c22e8f7aa71af33289f4709',true,'v','production_usage_reviewer'),
 ('snapshot_v1.stage_a02_receipt_exact(snapshot_v1.production_usage_receipt)','90ed46bdf36d1e1b1245b5efcfdbc220923225a9de1385fc3a736e2b6b2c15e2',true,'v','none'),
 ('snapshot_v1.stage_a02_output_exact(snapshot_v1.role_attempt,snapshot_v1.role_attempt)','a27c6d68d87483733c53d488f03388836da2f03443f92fe03379c65ba478f6df',true,'v','none'),
 ('snapshot_v1.stage_a02_response_unknown_after_output_fence()','ce48c43670962ae40c5ab1686b0e9b0d66f578752646d399c0f6e90eb90ad2f9',true,'v','none'),
 ('snapshot_v1.stage_a02_response_catalog_fingerprint()','28d4c38d1ec30c116a2f58074d08fabca3a2e349f3aa1c4bd5fca737f9cc8632',false,'s','none')
 ) v(sig,digest,definer,volatility,grant_role) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=2 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_stage_a02_response_observed'::regclass,'snapshot_v1.manifest_stage_a02_response_reviewed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner))
 AND EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='snapshot_v1.manifest_stage_broker_unknown'::regclass AND t.tgname='zz_stage_a02_response_unknown_after_output_fence' AND t.tgfoid=to_regprocedure('snapshot_v1.stage_a02_response_unknown_after_output_fence()') AND t.tgenabled='O' AND t.tgtype=7 AND NOT t.tgisinternal AND t.tgqual IS NULL AND t.tgnargs=0);
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.managed_a02_response_prereqs() FROM PUBLIC;
DO $p$ BEGIN
 IF snapshot_v1.managed_a02_response_prereqs() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'managed A02 composed response profile mismatch metadata=% response=% A01=% stage=% wire=%',snapshot_v1.stage_broker_catalog_fingerprint(),snapshot_v1.stage_a02_response_catalog_fingerprint(),snapshot_v1.managed_a01_response_prereqs(),snapshot_v1.stage_broker_prereqs(),snapshot_v1.stage_a02_wire_prereqs();
 END IF;
END $p$;
COMMIT;
