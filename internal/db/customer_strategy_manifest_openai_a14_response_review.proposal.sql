-- A14 response/receipt review, default-off; no wire or provider authority.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ BEGIN
 IF snapshot_v1.managed_a13_response_prereqs() IS DISTINCT FROM true
 OR snapshot_v1.stage_a14_wire_prereqs() IS DISTINCT FROM true
 OR snapshot_v1.a14_stage_broker_prereqs() IS DISTINCT FROM true
 OR (SELECT count(*) FROM (VALUES
 ('snapshot_v1.a14_stage_broker_prereqs()','03fee87ca81dcc3c2ceda00f073dd4a85fdeaf0f0a87f4265b96217b21a3016e'),
 ('snapshot_v1.managed_openai_receipt_fence()','22d2c85551bc75beb2b648a2017e3452e2fd865eb498f8a3090827125a416315'),
 ('snapshot_v1.managed_openai_output_fence()','cacbef392ef563a090520f844ddd19cc41d96712b1926aec8b06bb54b045cbe2'),
 ('snapshot_v1.managed_a13_response_prereqs()','9ad0dacc6fb07c6f9d5e255ab8ca974b25a5e01c267da94706c49ab0bde44fd4')
 ) v(sig,digest) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig) WHERE encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND pg_get_userbyid(p.proowner)='snapshot_owner')<>4
 THEN RAISE EXCEPTION 'exact prior A01/A02/A13 response and A14 wire required';END IF;
END $p$;
CREATE TABLE snapshot_v1.manifest_stage_a14_response_observed(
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
ALTER TABLE snapshot_v1.manifest_stage_a14_response_observed ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.manifest_stage_a14_response_observed FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.manifest_stage_a14_response_observed FROM PUBLIC;
CREATE POLICY a14_stage_response_runtime_read ON snapshot_v1.manifest_stage_a14_response_observed FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_response_job',true));
CREATE POLICY a14_stage_response_runtime_insert ON snapshot_v1.manifest_stage_a14_response_observed FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_response_job',true));
CREATE POLICY a14_stage_response_receipt_read ON snapshot_v1.manifest_stage_a14_response_observed FOR SELECT TO snapshot_owner
 USING(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_id=current_setting('smarton.receipt_job',true));

-- Independent reviewer commits the exact independently normalized digest
-- before the ordinary production_usage_receipt INSERT. Separate principal,
-- immutable witness, no raw response bytes and no alternate receipt API.
CREATE TABLE snapshot_v1.manifest_stage_a14_response_reviewed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 normalized_output_sha text NOT NULL CHECK(normalized_output_sha~'^[a-f0-9]{64}$'),
 response_sha text NOT NULL CHECK(response_sha~'^[a-f0-9]{64}$'),
 reviewer_login name NOT NULL CHECK(reviewer_login='production_usage_reviewer'),
 reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),transaction_id xid8 NOT NULL DEFAULT pg_current_xact_id(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_stage_a14_response_observed(tenant_id,subject,job_id)
);
ALTER TABLE snapshot_v1.manifest_stage_a14_response_reviewed ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.manifest_stage_a14_response_reviewed FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.manifest_stage_a14_response_reviewed FROM PUBLIC;
CREATE POLICY a14_stage_response_reviewed_receipt_read ON snapshot_v1.manifest_stage_a14_response_reviewed FOR SELECT TO snapshot_owner
 USING(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_id=current_setting('smarton.receipt_job',true));
CREATE POLICY a14_stage_response_reviewed_receipt_insert ON snapshot_v1.manifest_stage_a14_response_reviewed FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_id=current_setting('smarton.receipt_job',true));
CREATE POLICY a14_stage_response_reviewed_runtime_read ON snapshot_v1.manifest_stage_a14_response_reviewed FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.a14_stage_response_job',true));

CREATE FUNCTION snapshot_v1.stage_a14_response_catalog_fingerprint() RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
WITH rel AS(SELECT c.oid,c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ('manifest_stage_a14_response_observed','manifest_stage_a14_response_reviewed') AND c.relkind='r'),
pieces AS(
 SELECT 'rel|'||r.relname||'|'||c.relrowsecurity||'|'||c.relforcerowsecurity||'|'||pg_get_userbyid(c.relowner)||'|'||coalesce(c.relacl::text,'<default>') AS item FROM rel r JOIN pg_class c ON c.oid=r.oid
 UNION ALL SELECT 'col|'||r.relname||'|'||a.attnum||'|'||a.attname||'|'||format_type(a.atttypid,a.atttypmod)||'|'||a.attnotnull||'|'||coalesce(a.attacl::text,'<none>')||'|'||coalesce(pg_get_expr(d.adbin,d.adrelid),'<none>') FROM rel r JOIN pg_attribute a ON a.attrelid=r.oid LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped
 UNION ALL SELECT 'constraint|'||r.relname||'|'||c.conname||'|'||c.convalidated||'|'||c.condeferrable||'|'||c.condeferred||'|'||pg_get_constraintdef(c.oid) FROM rel r JOIN pg_constraint c ON c.conrelid=r.oid
 UNION ALL SELECT 'policy|'||c.relname||'|'||p.polname||'|'||p.polcmd::text||'|'||p.polpermissive||'|'||coalesce((SELECT string_agg(coalesce(pg_get_userbyid(x),'<public>'),',' ORDER BY coalesce(pg_get_userbyid(x),'<public>') COLLATE "C") FROM unnest(p.polroles) x),'<none>')||'|'||coalesce(pg_get_expr(p.polqual,p.polrelid),'<none>')||'|'||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'<none>') FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND (p.polrelid IN (SELECT oid FROM rel) OR p.polname LIKE 'a14_stage_response_%')
 UNION ALL SELECT 'trigger|'||r.relname||'|'||t.tgname||'|'||t.tgenabled::text||'|'||pg_get_triggerdef(t.oid) FROM rel r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
 ) SELECT encode(sha256(convert_to(string_agg(item,E'\n' ORDER BY item COLLATE "C"),'UTF8')),'hex') FROM pieces;
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a14_response_catalog_fingerprint() FROM PUBLIC;
CREATE FUNCTION snapshot_v1.broker_observe_openai_a14_response(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text,rid text,rawhash text,replyhash text,outdigest text,inp bigint,outp bigint,cost bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE z snapshot_v1.manifest_stage_a14_wire_admission%ROWTYPE;d snapshot_v1.production_dispatch%ROWTYPE;v snapshot_v1.production_provider_approval%ROWTYPE;
BEGIN
 IF session_user<>'role_attempt_runtime' THEN RETURN false;END IF;
 PERFORM set_config('smarton.a14_stage_response_job',j,true);
 IF rid IS NULL OR rid!~'^[a-f0-9]{64}$' OR rawhash IS NULL OR rawhash!~'^[a-f0-9]{64}$' OR replyhash IS NULL OR replyhash!~'^[a-f0-9]{64}$' OR outdigest IS NULL OR outdigest!~'^[a-f0-9]{64}$' OR inp IS NULL OR inp NOT BETWEEN 1 AND 100000 OR outp IS NULL OR outp NOT BETWEEN 1 AND 100000 OR cost IS NULL OR cost NOT BETWEEN 1 AND 1000000000000 THEN RETURN false;END IF;
 IF snapshot_v1.managed_a14_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.stage_a14_committed_wire_current(t,s,j,w,g,ep,challenge,r,p,m) IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO z FROM snapshot_v1.manifest_stage_a14_wire_admission x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.worker_actor,x.generation,x.request_sha,x.payload_sha,x.model)=(t,s,j,ep,w,g,r,p,m) AND x.state='MAY_HAVE_SENT' AND x.transaction_id<>pg_current_xact_id();
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO d FROM snapshot_v1.production_dispatch x WHERE (x.tenant_id,x.subject,x.job_id,x.request_sha256,x.payload_sha256,x.configuration_sha256)=(t,s,j,r,p,z.configuration_sha);
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO v FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.request_sha256,x.payload_sha256,x.configuration_sha256,x.model,x.provider)=(t,s,j,g,r,p,z.configuration_sha,m,'openai');
 IF NOT FOUND OR inp>d.approved_input_tokens OR outp>d.max_output_tokens OR cost>least(d.quoted_ceiling_microusd,d.owner_cap_microusd,d.reserved_microusd)
 OR cost::numeric IS DISTINCT FROM ceil((inp::numeric*v.input_rate_microusd_per_million+outp::numeric*v.output_rate_microusd_per_million)/1000000) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_stage_a14_response_observed(tenant_id,subject,job_id,epoch,worker_actor,generation,attempt_id,request_sha,payload_sha,configuration_sha,model,response_id_sha,response_sha,reply_sha,normalized_output_sha,input_tokens,output_tokens,cost_microusd)
 VALUES(t,s,j,ep,w,g,z.attempt_id,r,p,z.configuration_sha,m,rid,rawhash,replyhash,outdigest,inp,outp,cost) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_observe_openai_a14_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.confirm_managed_a14_response(t text,s text,j text,r text,p text,cfg text,rid text,rawhash text,replyhash text,outdigest text,inp bigint,outp bigint,cost bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'production_usage_reviewer' OR snapshot_v1.managed_a14_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_receipt_identity(t,s,j) IS DISTINCT FROM true
 OR NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204))
 OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||t||':'||j,0))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_a14_response_observed z JOIN snapshot_v1.role_attempt a USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.normalized_output_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 =(t,s,j,r,p,cfg,rid,rawhash,replyhash,outdigest,inp,outp,cost)
 AND z.transaction_id<>pg_current_xact_id() AND (a.attempt_id,a.worker_actor,a.lease_generation,a.request_sha256,a.state)=(z.attempt_id,z.worker_actor,z.generation,z.request_sha,'PRESEND'))
 THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_stage_a14_response_reviewed(tenant_id,subject,job_id,normalized_output_sha,response_sha,reviewer_login) VALUES(t,s,j,outdigest,rawhash,session_user) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.confirm_managed_a14_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.stage_a14_receipt_exact(n snapshot_v1.production_usage_receipt) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF snapshot_v1.managed_receipt_identity(n.tenant_id,n.subject,n.job_id) IS DISTINCT FROM true THEN RETURN false;END IF;
 IF snapshot_v1.managed_a14_response_prereqs() IS DISTINCT FROM true OR n.provider IS DISTINCT FROM 'openai' OR NOT pg_try_advisory_xact_lock(hashtextextended(n.tenant_id||':'||n.subject||':'||n.job_id,721204))
 OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||n.tenant_id||':'||n.job_id,0))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_a14_response_observed z JOIN snapshot_v1.manifest_stage_a14_response_reviewed v USING(tenant_id,subject,job_id) JOIN snapshot_v1.role_attempt a USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 =(n.tenant_id,n.subject,n.job_id,n.request_sha256,n.payload_sha256,n.configuration_sha256,n.response_id_sha256,n.response_sha256,n.reply_sha256,n.input_tokens,n.output_tokens,n.cost_microusd)
 AND z.transaction_id<>pg_current_xact_id() AND v.transaction_id<>pg_current_xact_id()
 AND (v.normalized_output_sha,v.response_sha,v.reviewer_login)=(z.normalized_output_sha,z.response_sha,'production_usage_reviewer')
 AND (a.attempt_id,a.worker_actor,a.lease_generation,a.request_sha256,a.state)=(z.attempt_id,z.worker_actor,z.generation,z.request_sha,'PRESEND'))
 THEN RETURN false;END IF;
 RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a14_receipt_exact(snapshot_v1.production_usage_receipt) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.stage_a14_output_exact(oldrow snapshot_v1.role_attempt,n snapshot_v1.role_attempt) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE admitted boolean;ep bigint;
BEGIN
 IF session_user<>'role_attempt_runtime' THEN RETURN false;END IF;
 PERFORM set_config('smarton.a14_stage_response_job',n.job_id,true);PERFORM set_config('smarton.a14_stage_launch_job',n.job_id,true);PERFORM set_config('smarton.a14_stage_broker_job',n.job_id,true);
 SELECT x.epoch INTO ep FROM snapshot_v1.manifest_a14_stage_launch_binding x WHERE (x.tenant_id,x.subject,x.job_id)=(n.tenant_id,n.subject,n.job_id);
 IF FOUND THEN PERFORM set_config('smarton.a14_stage_broker_epoch',ep::text,true);END IF;
 IF n.state='UNKNOWN_EXTERNAL' THEN RETURN true;END IF;
 IF snapshot_v1.managed_a14_response_prereqs() IS DISTINCT FROM true THEN RETURN false;END IF;
 -- A durable MAY_HAVE_SENT admission means charge is possibly incurred. A
 -- direct NOT_SENT or other unverified terminal cannot overwrite that fact.
 admitted:=EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_a14_wire_admission z WHERE (z.tenant_id,z.subject,z.job_id)=(n.tenant_id,n.subject,n.job_id));
 IF NOT admitted AND n.state NOT IN ('REVIEW_PENDING','BLOCKED') THEN RETURN true;END IF;
 IF NOT admitted OR n.state IS DISTINCT FROM 'REVIEW_PENDING' OR oldrow.state IS DISTINCT FROM 'PRESEND'
 OR NOT pg_try_advisory_xact_lock(hashtextextended(n.tenant_id||':'||n.subject||':'||n.job_id,721204))
 OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_a14_stage_broker:'||n.tenant_id||':'||n.job_id,0))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_stage_a14_response_observed z JOIN snapshot_v1.manifest_stage_a14_response_reviewed v USING(tenant_id,subject,job_id) JOIN snapshot_v1.production_usage_receipt u USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.worker_actor,z.generation,z.attempt_id,z.request_sha,z.reply_sha,z.normalized_output_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 =(n.tenant_id,n.subject,n.job_id,n.worker_actor,n.lease_generation,n.attempt_id,n.request_sha256,n.raw_reply_sha256,n.output_sha256,n.input_tokens,n.output_tokens,n.cost_microusd)
 AND z.transaction_id<>pg_current_xact_id() AND v.transaction_id<>pg_current_xact_id()
 AND (v.normalized_output_sha,v.response_sha,v.reviewer_login)=(z.normalized_output_sha,z.response_sha,'production_usage_reviewer')
 AND (u.request_sha256,u.payload_sha256,u.configuration_sha256,u.response_id_sha256,u.response_sha256,u.reply_sha256,u.input_tokens,u.output_tokens,u.cost_microusd,u.provider)
 =(z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.input_tokens,z.output_tokens,z.cost_microusd,'openai'))
 OR snapshot_v1.manifest_a14_runtime_current(n.tenant_id,n.subject,n.job_id,n.worker_actor,n.lease_generation,n.request_sha256) IS DISTINCT FROM true
 THEN RETURN false;END IF;
 RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.stage_a14_output_exact(snapshot_v1.role_attempt,snapshot_v1.role_attempt) FROM PUBLIC;
CREATE OR REPLACE FUNCTION snapshot_v1.managed_openai_receipt_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NOT snapshot_v1.managed_receipt_identity(NEW.tenant_id,NEW.subject,NEW.job_id) THEN RETURN NEW;END IF;
 -- Exact A14 mapped or deterministic manifest job; not a generic route.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.job_key,x.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A14'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject)=(NEW.tenant_id,NEW.subject) AND snapshot_v1.customer_strategy_stage_key(x.request_key,'A14')=NEW.job_id) THEN
  IF snapshot_v1.stage_a14_receipt_exact(NEW) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed A14 response receipt unavailable' USING ERRCODE='42501';END IF;RETURN NEW;
 END IF;
 -- Exact A13 route only; prior A02 and A01 branches remain unchanged.
 IF EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id)) THEN
  IF snapshot_v1.stage_a13_receipt_exact(NEW) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed A13 response receipt unavailable' USING ERRCODE='42501';END IF;RETURN NEW;
 END IF;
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
 PERFORM set_config('smarton.a14_stage_launch_job',NEW.job_id,true);
 IF ident='A14_PLAN' OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_a14_stage_launch_binding b WHERE (b.tenant_id,b.subject,b.job_id,b.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A14'))
 OR (ident IN ('MAPPED','MANIFEST_STAGE_KEY') AND EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject)=(NEW.tenant_id,NEW.subject) AND snapshot_v1.customer_strategy_stage_key(m.request_key,'A14')=NEW.job_id)) THEN
  IF snapshot_v1.stage_a14_output_exact(OLD,NEW) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed A14 output exact response/receipt unavailable' USING ERRCODE='42501';END IF;RETURN NEW;
 END IF;
 PERFORM set_config('smarton.a13_stage_launch_job',NEW.job_id,true);
 IF ident='A13_PLAN' OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_a13_stage_launch_binding b WHERE (b.tenant_id,b.subject,b.job_id,b.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'A13'))
 OR (ident IN ('MAPPED','MANIFEST_STAGE_KEY') AND EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject)=(NEW.tenant_id,NEW.subject) AND snapshot_v1.customer_strategy_stage_key(m.request_key,'A13')=NEW.job_id)) THEN
  IF snapshot_v1.stage_a13_output_exact(OLD,NEW) IS DISTINCT FROM true THEN RAISE EXCEPTION 'managed A13 output exact response/receipt unavailable' USING ERRCODE='42501';END IF;RETURN NEW;
 END IF;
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
 ('snapshot_v1.managed_openai_receipt_fence()','1a97c4b4e9e3c73d8654a1d4f24aac8e46fcd3d2d894555376be63db080844c4',true,false),
 ('snapshot_v1.managed_openai_output_fence()','ce65b1b22e6ffafdda37595c272c0bd7173bd36fbb7cfb331ce66d07100401da',true,false),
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
CREATE FUNCTION snapshot_v1.managed_a14_response_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.managed_a13_response_prereqs() IS TRUE AND snapshot_v1.stage_a14_wire_prereqs() IS TRUE AND snapshot_v1.a14_stage_broker_prereqs() IS TRUE AND snapshot_v1.managed_a02_response_prereqs() IS TRUE AND snapshot_v1.managed_a01_response_prereqs() IS TRUE
 AND snapshot_v1.a14_stage_broker_catalog_fingerprint()='b5bb395d134aa1097c9c456bb5f179a18764620b757b0ff511e835fca28b2a8c'
 AND snapshot_v1.stage_a14_response_catalog_fingerprint()='5c97d4bde3d58abc38b9ae9b5196a0a8b99903ed502b6866330bc703f0585d72'
 AND (SELECT count(*)=5 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile::text=v.volatility AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grant_role<>'none' AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=v.grant_role) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.broker_observe_openai_a14_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)','cffaeaccb1903eda9f431a96760f850df2ea3d48da6083725d166e34aa698da3',true,'v','role_attempt_runtime'),
 ('snapshot_v1.confirm_managed_a14_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)','0bc6be5769e914ded5254cf974b64d52aa0f3e44c83db921e62b58a02817034a',true,'v','production_usage_reviewer'),
 ('snapshot_v1.stage_a14_receipt_exact(snapshot_v1.production_usage_receipt)','4c19998443303fc8de4d7fce48bb3d4cd15b0880966468fd5666184d8e1cb481',true,'v','none'),
 ('snapshot_v1.stage_a14_output_exact(snapshot_v1.role_attempt,snapshot_v1.role_attempt)','8f23c846396ae28f09aec3081431984cde8e512bfa3325f978a2462a7697cfd9',true,'v','none'),
 ('snapshot_v1.stage_a14_response_catalog_fingerprint()','2399bbeb018997474a9ffdf431f85c7c500fdb3d441b819d7ef49d1eb3d37cc3',false,'s','none')
 ) v(sig,digest,definer,volatility,grant_role) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 AND (SELECT count(*)=2 FROM pg_class c WHERE c.oid IN ('snapshot_v1.manifest_stage_a14_response_observed'::regclass,'snapshot_v1.manifest_stage_a14_response_reviewed'::regclass) AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner));
$f$;
REVOKE ALL ON FUNCTION snapshot_v1.managed_a14_response_prereqs() FROM PUBLIC;
DO $p$ BEGIN
 IF snapshot_v1.managed_a14_response_prereqs() IS DISTINCT FROM true THEN
 RAISE EXCEPTION 'managed A14 response profile mismatch response=% broker=% prior=% wire=%',snapshot_v1.stage_a14_response_catalog_fingerprint(),snapshot_v1.a14_stage_broker_catalog_fingerprint(),snapshot_v1.managed_a13_response_prereqs(),snapshot_v1.stage_a14_wire_prereqs();
 END IF;
END $p$;
COMMIT;
