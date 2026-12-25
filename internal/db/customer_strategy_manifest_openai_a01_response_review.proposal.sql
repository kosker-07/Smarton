-- Additive managed A01 response/output boundary. No provider route, key or
-- production activation; private broker witness has NO default grant.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ BEGIN IF to_regprocedure('snapshot_v1.broker_committed_wire_current(text,text,text,text,bigint,bigint,bytea,text,text,text)') IS NULL OR snapshot_v1.broker_wire_prereqs() IS DISTINCT FROM true THEN RAISE EXCEPTION 'exact wire admission profile required'; END IF;END $p$;

CREATE TABLE snapshot_v1.manifest_broker_response_observed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 epoch bigint NOT NULL CHECK(epoch>0),worker_actor snapshot_v1.label NOT NULL,generation bigint NOT NULL CHECK(generation>0),
 attempt_id text NOT NULL,request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 configuration_sha text NOT NULL CHECK(configuration_sha~'^[a-f0-9]{64}$'),model text NOT NULL,
 response_id_sha text NOT NULL CHECK(response_id_sha~'^[a-f0-9]{64}$'),response_sha text NOT NULL CHECK(response_sha~'^[a-f0-9]{64}$'),
 reply_sha text NOT NULL CHECK(reply_sha~'^[a-f0-9]{64}$'),normalized_output_sha text NOT NULL CHECK(normalized_output_sha~'^[a-f0-9]{64}$'),
 input_tokens bigint NOT NULL CHECK(input_tokens BETWEEN 1 AND 100000),output_tokens bigint NOT NULL CHECK(output_tokens BETWEEN 1 AND 100000),
 cost_microusd bigint NOT NULL CHECK(cost_microusd BETWEEN 1 AND 1000000000000),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id), UNIQUE(response_id_sha),
 -- FK to existing canonical dispatch, not to the fingerprint-pinned wire
 -- table. The private witness independently checks the actual wire row.
 FOREIGN KEY(tenant_id,subject,job_id,request_sha,payload_sha,configuration_sha) REFERENCES snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
);
ALTER TABLE snapshot_v1.manifest_broker_response_observed ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.manifest_broker_response_observed FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.manifest_broker_response_observed FROM PUBLIC;
CREATE POLICY broker_response_runtime_read ON snapshot_v1.manifest_broker_response_observed FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true));
CREATE POLICY broker_response_runtime_insert ON snapshot_v1.manifest_broker_response_observed FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true));
CREATE POLICY broker_response_receipt_read ON snapshot_v1.manifest_broker_response_observed FOR SELECT TO snapshot_owner
 USING(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_id=current_setting('smarton.receipt_job',true));

-- Independent reviewer commits the exact independently normalized digest
-- before the ordinary production_usage_receipt INSERT. Separate principal,
-- immutable witness, no raw response bytes and no alternate receipt API.
CREATE TABLE snapshot_v1.manifest_broker_response_reviewed(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 normalized_output_sha text NOT NULL CHECK(normalized_output_sha~'^[a-f0-9]{64}$'),
 response_sha text NOT NULL CHECK(response_sha~'^[a-f0-9]{64}$'),
 reviewer_login name NOT NULL CHECK(reviewer_login='production_usage_reviewer'),
 reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_broker_response_observed(tenant_id,subject,job_id)
);
ALTER TABLE snapshot_v1.manifest_broker_response_reviewed ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.manifest_broker_response_reviewed FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.manifest_broker_response_reviewed FROM PUBLIC;
CREATE POLICY broker_response_reviewed_receipt_read ON snapshot_v1.manifest_broker_response_reviewed FOR SELECT TO snapshot_owner
 USING(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_id=current_setting('smarton.receipt_job',true));
CREATE POLICY broker_response_reviewed_receipt_insert ON snapshot_v1.manifest_broker_response_reviewed FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_id=current_setting('smarton.receipt_job',true));
CREATE POLICY broker_response_reviewed_runtime_read ON snapshot_v1.manifest_broker_response_reviewed FOR SELECT TO snapshot_owner
 USING(session_user='role_attempt_runtime' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true));

-- Restrict SELECT policies to exact definer-owned receipt trigger scope. No
-- direct SELECT or new executable reviewer capability is granted.
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest_a01_prepared','customer_strategy_manifest_a02_plan','customer_strategy_manifest_a13_plan','manifest_broker_unknown','role_attempt'] LOOP
 EXECUTE format('CREATE POLICY managed_receipt_exact_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''production_usage_reviewer'' AND tenant_id=current_setting(''smarton.tenant'',true) AND subject=current_setting(''smarton.receipt_subject'',true) AND job_id=current_setting(''smarton.receipt_job'',true))',tab);
 END LOOP;
 CREATE POLICY managed_receipt_manifest_read ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner
 USING(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true));
 CREATE POLICY managed_receipt_map_read ON snapshot_v1.customer_strategy_run_job FOR SELECT TO snapshot_owner
 USING(session_user='production_usage_reviewer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.receipt_subject',true) AND job_key=current_setting('smarton.receipt_job',true));
 -- Broker metadata UNKNOWN must not supersede already independently finalized
 -- positive result. The metadata role itself has no table privileges.
 CREATE POLICY managed_response_metadata_terminal_read ON snapshot_v1.role_attempt FOR SELECT TO snapshot_owner
 USING(session_user='customer_strategy_transport_broker' AND tenant_id=current_setting('smarton.run_tenant',true) AND subject=current_setting('smarton.request_subject',true) AND job_id=current_setting('smarton.broker_job',true));
END $p$;

CREATE FUNCTION snapshot_v1.broker_observe_openai_a01_response(t text,s text,j text,w text,g bigint,ep bigint,challenge bytea,r text,p text,m text,rid text,rawhash text,replyhash text,outdigest text,inp bigint,outp bigint,cost bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE z snapshot_v1.manifest_broker_wire_admission%ROWTYPE;d snapshot_v1.production_dispatch%ROWTYPE;v snapshot_v1.production_provider_approval%ROWTYPE;
BEGIN
 IF rid IS NULL OR rid!~'^[a-f0-9]{64}$' OR rawhash IS NULL OR rawhash!~'^[a-f0-9]{64}$' OR replyhash IS NULL OR replyhash!~'^[a-f0-9]{64}$' OR outdigest IS NULL OR outdigest!~'^[a-f0-9]{64}$' OR inp IS NULL OR inp NOT BETWEEN 1 AND 100000 OR outp IS NULL OR outp NOT BETWEEN 1 AND 100000 OR cost IS NULL OR cost NOT BETWEEN 1 AND 1000000000000 THEN RETURN false;END IF;
 IF snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.broker_committed_wire_current(t,s,j,w,g,ep,challenge,r,p,m) IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO z FROM snapshot_v1.manifest_broker_wire_admission x WHERE (x.tenant_id,x.subject,x.job_id,x.epoch,x.worker_actor,x.generation,x.request_sha,x.payload_sha,x.model)=(t,s,j,ep,w,g,r,p,m) AND x.state='MAY_HAVE_SENT' AND x.transaction_id<>pg_current_xact_id();
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO d FROM snapshot_v1.production_dispatch x WHERE (x.tenant_id,x.subject,x.job_id,x.request_sha256,x.payload_sha256,x.configuration_sha256)=(t,s,j,r,p,z.configuration_sha);
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO v FROM snapshot_v1.production_provider_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.request_sha256,x.payload_sha256,x.configuration_sha256,x.model,x.provider)=(t,s,j,g,r,p,z.configuration_sha,m,'openai');
 IF NOT FOUND OR inp>d.approved_input_tokens OR outp>d.max_output_tokens OR cost>least(d.quoted_ceiling_microusd,d.owner_cap_microusd,d.reserved_microusd)
 OR cost::numeric IS DISTINCT FROM ceil((inp::numeric*v.input_rate_microusd_per_million+outp::numeric*v.output_rate_microusd_per_million)/1000000) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_broker_response_observed(tenant_id,subject,job_id,epoch,worker_actor,generation,attempt_id,request_sha,payload_sha,configuration_sha,model,response_id_sha,response_sha,reply_sha,normalized_output_sha,input_tokens,output_tokens,cost_microusd)
 VALUES(t,s,j,ep,w,g,z.attempt_id,r,p,z.configuration_sha,m,rid,rawhash,replyhash,outdigest,inp,outp,cost) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.broker_observe_openai_a01_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.managed_receipt_identity(t text,s text,j text) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'production_usage_reviewer' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS NULL OR j IS NULL THEN RAISE EXCEPTION 'managed receipt identity unavailable' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.receipt_subject',s,true);PERFORM set_config('smarton.receipt_job',j,true);
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a01_prepared x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a02_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a13_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.job_key)=(t,s,j) AND x.stage IN ('A01','A02','A13','A14','GM'))
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest x CROSS JOIN (VALUES('A01'),('A02'),('A13'),('A14'),('GM')) v(stage) WHERE (x.tenant_id,x.subject)=(t,s) AND snapshot_v1.customer_strategy_stage_key(x.request_key,v.stage)=j);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.managed_receipt_identity(text,text,text) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.confirm_managed_a01_response(t text,s text,j text,r text,p text,cfg text,rid text,rawhash text,replyhash text,outdigest text,inp bigint,outp bigint,cost bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'production_usage_reviewer' OR snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true OR snapshot_v1.managed_receipt_identity(t,s,j) IS DISTINCT FROM true
 OR NOT pg_try_advisory_xact_lock(hashtextextended('manifest_broker:'||t||':'||j,0))
 OR EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_unknown x WHERE (x.tenant_id,x.subject,x.job_id)=(t,s,j))
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.manifest_broker_response_observed z JOIN snapshot_v1.role_attempt a USING(tenant_id,subject,job_id)
 WHERE (z.tenant_id,z.subject,z.job_id,z.request_sha,z.payload_sha,z.configuration_sha,z.response_id_sha,z.response_sha,z.reply_sha,z.normalized_output_sha,z.input_tokens,z.output_tokens,z.cost_microusd)
 =(t,s,j,r,p,cfg,rid,rawhash,replyhash,outdigest,inp,outp,cost)
 AND (a.attempt_id,a.worker_actor,a.lease_generation,a.request_sha256,a.state)=(z.attempt_id,z.worker_actor,z.generation,z.request_sha,'PRESEND'))
 THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.manifest_broker_response_reviewed VALUES(t,s,j,outdigest,rawhash,session_user,clock_timestamp()) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.managed_openai_receipt_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF NOT snapshot_v1.managed_receipt_identity(NEW.tenant_id,NEW.subject,NEW.job_id) THEN RETURN NEW;END IF;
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
REVOKE ALL ON FUNCTION snapshot_v1.managed_openai_receipt_fence() FROM PUBLIC;
CREATE TRIGGER zz_managed_openai_receipt_fence BEFORE INSERT ON snapshot_v1.production_usage_receipt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.managed_openai_receipt_fence();

CREATE FUNCTION snapshot_v1.managed_openai_output_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ident text;admitted boolean;
BEGIN
 IF NEW.state IN ('CLAIMED','PRESEND') OR session_user<>'role_attempt_runtime' THEN RETURN NEW;END IF;
 ident:=snapshot_v1.manifest_transport_identity(NEW.tenant_id,NEW.subject,NEW.job_id);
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
REVOKE ALL ON FUNCTION snapshot_v1.managed_openai_output_fence() FROM PUBLIC;
CREATE TRIGGER zz_managed_openai_output_fence BEFORE UPDATE OF state ON snapshot_v1.role_attempt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.managed_openai_output_fence();

CREATE FUNCTION snapshot_v1.managed_openai_unknown_after_output_fence() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user='customer_strategy_transport_broker' AND EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE (a.tenant_id,a.subject,a.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id) AND a.state='REVIEW_PENDING' AND a.output_sha256 IS NOT NULL)
 THEN RAISE EXCEPTION 'managed output already independently finalized' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.managed_openai_unknown_after_output_fence() FROM PUBLIC;
CREATE TRIGGER zz_managed_openai_unknown_after_output_fence BEFORE INSERT ON snapshot_v1.manifest_broker_unknown FOR EACH ROW EXECUTE FUNCTION snapshot_v1.managed_openai_unknown_after_output_fence();
CREATE FUNCTION snapshot_v1.managed_a01_response_prereqs() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT snapshot_v1.broker_wire_prereqs() IS TRUE
 AND (SELECT count(*)=6 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND p.prosecdef=v.definer AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.grantable AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname=CASE WHEN v.sig LIKE 'snapshot_v1.confirm_managed_a01_response(%' THEN 'production_usage_reviewer' ELSE 'role_attempt_runtime' END) AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('snapshot_v1.broker_observe_openai_a01_response(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)','13c4817e83ea68a87c7b99cb7f801a68987230bfbdad9680409be96284fcd89c',true,true),
 ('snapshot_v1.managed_receipt_identity(text,text,text)','c9aa7fc6fd2b74b97a7fc8ecbc6372d4506ed02183715611c7dcf8e67a752355',false,false),
 ('snapshot_v1.confirm_managed_a01_response(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)','88efba1b54e5b0be6d5787c0f6fee6e790bf86dcf4acd2abb4907a7a565bea1f',true,true),
 ('snapshot_v1.managed_openai_receipt_fence()','e57409ea151e5d43f7ce5d89b40f52fcdb5663396d81ef50bcc8c2c69a462f18',true,false),
 ('snapshot_v1.managed_openai_output_fence()','57325018698dd2dfd4137111c050c20a38471cffb6e5aa7c4c6daf8ad0ea4078',true,false),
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
REVOKE ALL ON FUNCTION snapshot_v1.managed_a01_response_prereqs() FROM PUBLIC;
DO $p$ DECLARE fn jsonb;tr jsonb;rel jsonb;BEGIN
 IF snapshot_v1.managed_a01_response_prereqs() IS DISTINCT FROM true THEN
 SELECT jsonb_agg(jsonb_build_array(p.proname,encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.prosecdef,p.provolatile,pg_get_userbyid(p.proowner),p.proconfig,p.proacl::text)) INTO fn FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='snapshot_v1' AND p.proname IN ('broker_observe_openai_a01_response','managed_receipt_identity','confirm_managed_a01_response','managed_openai_receipt_fence','managed_openai_output_fence','managed_openai_unknown_after_output_fence');
 SELECT jsonb_agg(jsonb_build_array(x.tgname,x.tgtype,x.tgenabled,x.tgisinternal,x.tgnargs,x.tgattr::text,pg_get_triggerdef(x.oid))) INTO tr FROM pg_trigger x WHERE x.tgname IN ('zz_managed_openai_receipt_fence','zz_managed_openai_output_fence','zz_managed_openai_unknown_after_output_fence');
 SELECT jsonb_build_array(c.relrowsecurity,c.relforcerowsecurity,pg_get_userbyid(c.relowner),c.relacl::text) INTO rel FROM pg_class c WHERE c.oid='snapshot_v1.manifest_broker_response_observed'::regclass;
 RAISE EXCEPTION 'managed A01 response prerequisites root=% fingerprint=% functions=% triggers=% relation=%',snapshot_v1.broker_wire_prereqs(),snapshot_v1.broker_wire_catalog_fingerprint(),fn,tr,rel;
 END IF;END $p$;
COMMIT;
