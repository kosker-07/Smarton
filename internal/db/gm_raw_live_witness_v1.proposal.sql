-- Review-only concrete live raw-purpose witness layer. It supplies *metadata*
-- tying a completed current form2 proof to the exact source and independent
-- custody transactions. No raw profile/store endpoint, provider, or role
-- provisioning. The separate custody LOGIN is provisioned offline.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$ BEGIN
 IF to_regprocedure('gm_raw_purpose_v1.scope_matches(gm_raw_purpose_v1.enrollment)') IS NULL
 OR to_regprocedure('gm_full_witness_v1.source_current()') IS NULL
 OR to_regprocedure('gm_form2_v1.current()') IS NULL
 OR to_regprocedure('gm_witness_ext.pgrowlocks(text)') IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname='gm_raw_storage_witness' AND r.rolcanlogin
 AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 THEN RAISE EXCEPTION 'exact GM raw live witness prerequisites';END IF;
END;$pre$;
DO $pins$ DECLARE p record;got text;BEGIN
 FOR p IN SELECT * FROM (VALUES
 ('gm_full_witness_v1.publish()','704c5296224d3685f88192831088ea0f31d27f1d431bc9690f2221e17b106ce6',true),
 ('gm_full_witness_v1.source_current()','875b239d1abd49eca02e665c448866655730ff9cde66ee48c8fa7f9addd6f1cb',true),
 ('gm_full_witness_v1.role_exact(name)','9df1aa9d4649755ca687c68415cb1d8b16c06e640df920f629075232b8a5e4e4',false),
 ('gm_form2_v1.current()','04d2434e2d1882fc8dcb74399fb5ba24e14e10546923e209095d8ed81ceeafa7',true),
 ('gm_raw_purpose_v1.scope_matches(gm_raw_purpose_v1.enrollment)','988bc50f074bf65515aa13a9ebab0b01fbd6e894eb9749f28e18f3d2df766b14',false),
 ('gm_raw_purpose_v1.record_approved(gm_raw_purpose_v1.enrollment)','a21112b71c13024a088a0f18cefbda6e7979d494a4289b4e76eb3b580f07ed79',false),
 ('gm_raw_purpose_v1.record_sha(gm_raw_purpose_v1.enrollment)','9e40ef8b2effe5160d0e0e2c24cc6c0c57e982a78c360568ac8d69e0671ffdfb',false)
 ) v(sig,digest,definer) LOOP
 SELECT encode(sha256(convert_to(x.prosrc,'UTF8')),'hex') INTO got FROM pg_proc x
 WHERE x.oid=to_regprocedure(p.sig) AND x.proowner='snapshot_owner'::regrole AND x.prosecdef=p.definer
 AND EXISTS(SELECT 1 FROM unnest(x.proconfig) z WHERE replace(z,' ','')='search_path=pg_catalog,pg_temp')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(x.proacl,acldefault('f',x.proowner))) z WHERE z.grantee=0);
 IF got IS DISTINCT FROM p.digest THEN RAISE EXCEPTION 'GM raw live witness helper drift: %',p.sig;END IF;
 END LOOP;
END;$pins$;
SET LOCAL ROLE snapshot_owner;
CREATE SCHEMA gm_raw_live_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_raw_live_v1 FROM PUBLIC;
-- Immutable offline marker. Nothing passed by a runtime can select an
-- arbitrary account/file; the exact existing enrollment is re-derived.
CREATE TABLE gm_raw_live_v1.source_row(
 scope_sha text PRIMARY KEY CHECK(scope_sha~'^[a-f0-9]{64}$'),
 base_sha text NOT NULL CHECK(base_sha~'^[a-f0-9]{64}$'),
 tenant text NOT NULL,subject text NOT NULL,account text NOT NULL,
 grant_generation bigint NOT NULL,binding_generation bigint NOT NULL,
 receipt_sha bytea NOT NULL CHECK(octet_length(receipt_sha)=32),
 credential_generation bigint NOT NULL,credential_sha bytea NOT NULL CHECK(octet_length(credential_sha)=32),
 base_expiry bigint NOT NULL,expiry bigint NOT NULL CHECK(expiry<=base_expiry)
);
-- Committed registration (not an uncommitted observation): custody binds
-- the actual independently observed source transaction. No replacement or
-- retry with a new source XID after registration. Do not add a FK here: its
-- implicit KEY SHARE lock would block against the intentionally locked source
-- marker in the independent transaction. Fixed definer insertion explicitly
-- validates the immutable marker, and no runtime can delete either row.
-- A successful finish marks
-- the metadata witness consumed. Raw read would need a durable presend-style
-- burn before any actual bytes; this proposal intentionally has no raw read.
CREATE TABLE gm_raw_live_v1.registration(
 scope_sha text PRIMARY KEY CHECK(scope_sha~'^[a-f0-9]{64}$'),
 source_xid xid NOT NULL,source_pid integer NOT NULL CHECK(source_pid>0),
 source_virtual text NOT NULL CHECK(source_virtual~'^[0-9]+/[0-9]+$'),
 expiry bigint NOT NULL,registered_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 finished_at timestamptz
);
ALTER TABLE gm_raw_live_v1.source_row ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_raw_live_v1.source_row FORCE ROW LEVEL SECURITY;
ALTER TABLE gm_raw_live_v1.registration ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_raw_live_v1.registration FORCE ROW LEVEL SECURITY;
CREATE POLICY source_read ON gm_raw_live_v1.source_row FOR SELECT TO snapshot_owner
 USING(session_user IN ('snapshot_owner','gm_plan_projector','gm_raw_storage_witness'));
CREATE POLICY source_insert ON gm_raw_live_v1.source_row FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
CREATE POLICY source_lock ON gm_raw_live_v1.source_row FOR UPDATE TO snapshot_owner USING(session_user='gm_plan_projector') WITH CHECK(false);
CREATE POLICY registration_read ON gm_raw_live_v1.registration FOR SELECT TO snapshot_owner
 USING(session_user IN ('snapshot_owner','gm_raw_storage_witness') OR (session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_raw_live_v1.source_row x WHERE x.scope_sha=registration.scope_sha)));
CREATE POLICY registration_insert ON gm_raw_live_v1.registration FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='gm_raw_storage_witness' AND finished_at IS NULL);
CREATE POLICY registration_lock ON gm_raw_live_v1.registration FOR UPDATE TO snapshot_owner
 USING(session_user='gm_raw_storage_witness' AND finished_at IS NULL)
 WITH CHECK(session_user='gm_raw_storage_witness' AND finished_at IS NOT NULL);
REVOKE ALL ON ALL TABLES IN SCHEMA gm_raw_live_v1 FROM PUBLIC;
-- Exact existing raw-purpose metadata only, no LOGIN table grants. The
-- underlying raw enrollment remains independently approved and append-only.
CREATE POLICY live_read ON gm_raw_purpose_v1.enrollment FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_plan_projector','gm_raw_storage_witness'));
CREATE POLICY live_lock ON gm_raw_purpose_v1.enrollment FOR UPDATE TO snapshot_owner
 USING(session_user IN ('gm_plan_projector','gm_raw_storage_witness')) WITH CHECK(false);
CREATE POLICY live_read ON gm_raw_purpose_v1.decision FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_plan_projector','gm_raw_storage_witness')
 AND EXISTS(SELECT 1 FROM gm_raw_purpose_v1.enrollment e WHERE gm_raw_purpose_v1.record_sha(e)=decision.scope_sha));
CREATE POLICY gm_raw_live_manifest_read ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_raw_purpose_v1.enrollment e WHERE (e.tenant,e.subject,e.run_key)=(customer_strategy_manifest.tenant_id,customer_strategy_manifest.subject,customer_strategy_manifest.request_key)));
CREATE POLICY gm_raw_live_manifest_lock ON snapshot_v1.customer_strategy_manifest FOR UPDATE TO snapshot_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_raw_purpose_v1.enrollment e WHERE (e.tenant,e.subject,e.run_key)=(customer_strategy_manifest.tenant_id,customer_strategy_manifest.subject,customer_strategy_manifest.request_key))) WITH CHECK(false);
CREATE POLICY gm_raw_live_manifest_revoke_read ON snapshot_v1.customer_strategy_manifest_revoked FOR SELECT TO snapshot_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_raw_purpose_v1.enrollment e WHERE (e.tenant,e.subject,e.run_key)=(customer_strategy_manifest_revoked.tenant_id,customer_strategy_manifest_revoked.subject,customer_strategy_manifest_revoked.request_key)));
CREATE POLICY gm_raw_live_custody_read ON gm_custody_v1.enrollment FOR SELECT TO snapshot_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_raw_purpose_v1.enrollment e WHERE e.base_sha=gm_custody_v1.enrollment.gm_enrollment_sha));
CREATE POLICY gm_raw_live_custody_decision_read ON gm_custody_v1.decision FOR SELECT TO snapshot_owner
 USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_raw_purpose_v1.enrollment e WHERE e.base_sha=gm_custody_v1.decision.gm_enrollment_sha AND e.custody_sha=gm_custody_v1.decision.custody_sha));
DO $pol$ DECLARE tab text;pred text;BEGIN
 FOR tab,pred IN SELECT * FROM (VALUES
 ('customer_strategy_principal','e.tenant=customer_strategy_principal.tenant_id AND ((customer_strategy_principal.duty=''POLICY'' AND customer_strategy_principal.actor=e.owner_actor) OR (customer_strategy_principal.duty=''START'' AND customer_strategy_principal.actor=e.operator_actor))'),
 ('membership','e.tenant=membership.tenant_id AND membership.subject IN (e.owner_actor,e.operator_actor,e.subject,e.worker)'),
 ('queue_grant','(e.tenant,e.subject)=(queue_grant.tenant_id,queue_grant.subject)'),
 ('queue_job','(e.tenant,e.subject)=(queue_job.tenant_id,queue_job.subject) AND (queue_job.request_key=e.job OR EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>3=queue_job.request_key))'),
 ('customer_strategy_limit','e.tenant=customer_strategy_limit.tenant_id'),
 ('customer_strategy_run_policy','e.tenant=customer_strategy_run_policy.tenant_id'),
 ('customer_strategy_run','(e.tenant,e.subject,e.run_key)=(customer_strategy_run.tenant_id,customer_strategy_run.subject,customer_strategy_run.request_key)'),
 ('customer_strategy_run_job','(e.tenant,e.subject,e.run_key)=(customer_strategy_run_job.tenant_id,customer_strategy_run_job.subject,customer_strategy_run_job.request_key)'),
 ('deepseek_vault','e.tenant=deepseek_vault.tenant_id AND deepseek_vault.key_ref=e.gm_descriptor->>''credential_ref'' AND deepseek_vault.generation=(e.gm_descriptor->>''credential_generation'')::bigint'),
 ('deepseek_execution_configuration','e.tenant=deepseek_execution_configuration.tenant_id AND deepseek_execution_configuration.configuration_sha256=e.gm_descriptor->>''config_sha''')) v(t,p) LOOP
 EXECUTE format('CREATE POLICY gm_raw_live_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''gm_plan_projector'' AND EXISTS(SELECT 1 FROM gm_raw_purpose_v1.enrollment e WHERE %s))',tab,pred);
 EXECUTE format('CREATE POLICY gm_raw_live_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user=''gm_plan_projector'' AND EXISTS(SELECT 1 FROM gm_raw_purpose_v1.enrollment e WHERE %s)) WITH CHECK(false)',tab,pred);
 END LOOP;
END;$pol$;
-- Custody may independently inspect ONLY current credential metadata of the
-- immutable enrolled binding and the exact old full source row. No raw bytes.
CREATE POLICY gm_raw_live_credential_read ON snapshot_v1.ga4_live_credential FOR SELECT TO snapshot_owner
 USING(session_user='gm_raw_storage_witness' AND EXISTS(SELECT 1 FROM gm_raw_live_v1.source_row r
 WHERE (r.tenant,r.subject,r.account,r.grant_generation,r.binding_generation)
 =(ga4_live_credential.tenant_id,ga4_live_credential.subject,ga4_live_credential.account,ga4_live_credential.grant_generation,ga4_live_credential.binding_generation)));
CREATE POLICY gm_raw_live_source_read ON gm_full_witness_v1.source_row FOR SELECT TO snapshot_owner
 USING(session_user='gm_raw_storage_witness' AND EXISTS(SELECT 1 FROM gm_raw_live_v1.source_row r WHERE (r.base_sha,r.base_expiry)=(source_row.enrollment_sha,source_row.expires_at)));

CREATE FUNCTION gm_raw_live_v1.role_exact(r name) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT CASE WHEN r='gm_plan_projector' THEN gm_full_witness_v1.role_exact(r)
 ELSE r='gm_raw_storage_witness' AND EXISTS(SELECT 1 FROM pg_roles p WHERE p.rolname=r AND p.rolcanlogin
  AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolinherit OR p.rolreplication)
  AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid))
  AND NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_witness_v1','gm_full_witness_v1','gm_form2_v1','gm_witness_ext','gm_raw_purpose_v1') AND (has_schema_privilege(r,n.oid,'USAGE') OR has_schema_privilege(r,n.oid,'CREATE')))
  AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_witness_v1','gm_full_witness_v1','gm_form2_v1','gm_witness_ext','gm_raw_purpose_v1') AND has_function_privilege(r,p.oid,'EXECUTE'))
 END
 AND has_schema_privilege(r,'gm_raw_live_v1','USAGE') AND NOT has_schema_privilege(r,'gm_raw_live_v1','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_witness_v1','gm_full_witness_v1','gm_form2_v1','gm_witness_ext','gm_raw_purpose_v1','gm_raw_live_v1')
 AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(r,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='gm_raw_live_v1' AND has_function_privilege(r,p.oid,'EXECUTE')
 AND NOT(p.oid=ANY(CASE WHEN r='gm_plan_projector' THEN ARRAY[to_regprocedure('gm_raw_live_v1.publish(text)')::oid,to_regprocedure('gm_raw_live_v1.source_current(text)')::oid,to_regprocedure('gm_raw_live_v1.observe_custody(text)')::oid,to_regprocedure('gm_raw_live_v1.binding_matches(text,text,text,bigint,bigint,bigint)')::oid] ELSE ARRAY[to_regprocedure('gm_raw_live_v1.register(text)')::oid,to_regprocedure('gm_raw_live_v1.custody_begin(text)')::oid,to_regprocedure('gm_raw_live_v1.custody_current(text)')::oid,to_regprocedure('gm_raw_live_v1.custody_finish(text)')::oid,to_regprocedure('gm_raw_live_v1.binding_matches(text,text,text,bigint,bigint,bigint)')::oid,to_regprocedure('gm_raw_live_v1.custody_ready(text)')::oid] END)))
 $f$;
CREATE FUNCTION gm_raw_live_v1.scope_locked(h text) RETURNS SETOF gm_raw_purpose_v1.enrollment
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE a gm_raw_purpose_v1.enrollment%ROWTYPE;
 BEGIN
 IF NOT gm_raw_live_v1.role_exact(session_user) OR coalesce(h,'')!~'^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open()
 OR NOT pg_try_advisory_xact_lock_shared(726485108::bigint) OR NOT pg_try_advisory_xact_lock_shared(726485109::bigint) THEN RETURN; END IF;
 SELECT * INTO a FROM gm_raw_purpose_v1.enrollment WHERE singleton FOR SHARE NOWAIT;
 IF NOT FOUND OR gm_raw_purpose_v1.record_sha(a)<>h OR NOT gm_raw_purpose_v1.record_approved(a) OR a.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN NEXT a;
 END;$f$;
-- Root-owned local peer binding supplies the actual process identities.
-- This only compares those expected UIDs against the independently approved
-- immutable record; the kernel peer protocol must verify them separately.
CREATE FUNCTION gm_raw_live_v1.binding_matches(h text,base_value text,custody_value text,source_uid_value bigint,storage_uid_value bigint,expiry_value bigint) RETURNS boolean
 LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT 1 FROM gm_raw_live_v1.scope_locked(h) a WHERE (a.base_sha,a.custody_sha,a.source_uid,a.storage_uid,a.expiry)=(base_value,custody_value,source_uid_value,storage_uid_value,expiry_value))
 $f$;
-- Lock exact mutable managed owner/operator, jobs, queue, limit/policy and
-- chosen credential/config. Common tenant key also serializes new limits and
-- manifest revocation. NOWAIT avoids deadlock with unrelated canonical order;
-- the caller must abort on any failure. Owner-only helpers; no direct grant.
CREATE FUNCTION gm_raw_live_v1.managed_locked(a gm_raw_purpose_v1.enrollment) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
 DECLARE n bigint;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('customer_strategy_limit:'||a.tenant,0)) THEN RETURN false;END IF;
 PERFORM set_config('smarton.run_tenant',a.tenant,true);PERFORM set_config('smarton.request_subject',a.subject,true);
 PERFORM 1 FROM snapshot_v1.customer_strategy_principal p WHERE p.tenant_id=a.tenant AND p.active AND ((p.duty='POLICY' AND p.actor=a.owner_actor) OR (p.duty='START' AND p.actor=a.operator_actor)) ORDER BY p.duty FOR SHARE NOWAIT;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>2 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE m.tenant_id=a.tenant AND m.active AND m.subject IN (a.owner_actor,a.operator_actor,a.subject,a.worker) ORDER BY m.subject FOR SHARE NOWAIT;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>4 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.queue_grant q WHERE (q.tenant_id,q.subject)=(a.tenant,a.subject) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_limit x WHERE x.tenant_id=a.tenant AND x.version=a.limit_version FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_policy x WHERE x.tenant_id=a.tenant AND x.version=a.policy_version FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_manifest x WHERE (x.tenant_id,x.subject,x.request_key)=(a.tenant,a.subject,a.run_key) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run x WHERE (x.tenant_id,x.subject,x.request_key)=(a.tenant,a.subject,a.run_key) FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.customer_strategy_run_job x WHERE (x.tenant_id,x.subject,x.request_key)=(a.tenant,a.subject,a.run_key) ORDER BY x.stage FOR SHARE NOWAIT;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>5 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject)=(a.tenant,a.subject) AND (x.request_key=a.job OR EXISTS(SELECT 1 FROM jsonb_array_elements(a.sources) z WHERE z->>3=x.request_key)) ORDER BY x.request_key FOR SHARE NOWAIT;
 GET DIAGNOSTICS n=ROW_COUNT;IF n<>5 THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.deepseek_vault v WHERE v.tenant_id=a.tenant AND v.active AND v.key_ref=a.gm_descriptor->>'credential_ref' AND v.generation=(a.gm_descriptor->>'credential_generation')::bigint FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.deepseek_execution_configuration v WHERE v.tenant_id=a.tenant AND v.active AND v.configuration_sha256=a.gm_descriptor->>'config_sha' FOR SHARE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;
 RETURN gm_raw_purpose_v1.scope_matches(a);
 END;$f$;
CREATE FUNCTION gm_raw_live_v1.marker_exact(a gm_raw_purpose_v1.enrollment,m gm_raw_live_v1.source_row) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE src jsonb;l snapshot_v1.a13_ga4_lineage%ROWTYPE;g snapshot_v1.ga4_live_request_form%ROWTYPE;
 BEGIN
 IF session_user<>'gm_plan_projector' OR (m.scope_sha,m.base_sha,m.tenant,m.subject,m.expiry) IS DISTINCT FROM
 (gm_raw_purpose_v1.record_sha(a),a.base_sha,a.tenant,a.subject,a.expiry) THEN RETURN false; END IF;
 SELECT x INTO src FROM jsonb_array_elements(a.sources) x WHERE x->>0='A13_attribution_evidence';IF src IS NULL THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',a.tenant,true);PERFORM set_config('smarton.draft_subject',a.subject,true);PERFORM set_config('smarton.draft_worker',src->>5,true);
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.output_sha256,x.artifact_receipt_id)
 =(a.tenant,a.subject,src->>3,(src->>4)::bigint,src->>5,src->>2,src->>1);
 IF NOT FOUND OR (l.account,l.grant_generation,l.binding_generation,l.source_receipt_sha256) IS DISTINCT FROM
 (m.account,m.grant_generation,m.binding_generation,m.receipt_sha) THEN RETURN false;END IF;
 SELECT * INTO g FROM snapshot_v1.ga4_live_request_form x WHERE (x.tenant_id,x.subject,x.receipt_sha256)=(a.tenant,a.subject,m.receipt_sha);
 RETURN FOUND AND (g.form,g.credential_generation,g.credential_sha256) IS NOT DISTINCT FROM (2,m.credential_generation,m.credential_sha);
 END;$f$;
-- Observe actual lockdown; marker row alone does not prove credential
-- lock or canonical source. Internal identifiers never returned to LOGIN.
CREATE FUNCTION gm_raw_live_v1.live_source(m gm_raw_live_v1.source_row) RETURNS TABLE(source_xid xid,source_pid integer,source_virtual text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE marker_tid tid;full_tid tid;cred_tid tid;lr record;fr record;cr record;vx text;v record;
 BEGIN
 IF m.expiry<=extract(epoch FROM clock_timestamp()) OR NOT gm_raw_live_v1.role_exact('gm_plan_projector'::name) THEN RETURN;END IF;
 SELECT x.ctid INTO marker_tid FROM gm_raw_live_v1.source_row x WHERE x.scope_sha=m.scope_sha;
 IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO lr FROM gm_witness_ext.pgrowlocks('gm_raw_live_v1.source_row') x WHERE x.locked_row=marker_tid;
 IF NOT FOUND OR lr.multi IS DISTINCT FROM false OR cardinality(lr.xids)<>1 OR cardinality(lr.pids)<>1 OR lr.modes IS DISTINCT FROM ARRAY['For Update']::text[] THEN RETURN;END IF;
 -- pg_stat_activity can be transaction-snapshot cached. The later peer
 -- must be observed from fresh server stats, never a stale backend list.
 PERFORM pg_stat_clear_snapshot();
 SELECT x.virtualtransaction INTO vx FROM pg_locks x WHERE x.pid=lr.pids[1] AND x.locktype='transactionid' AND x.transactionid=lr.xids[1] AND x.mode='ExclusiveLock' AND x.granted;
 IF NOT FOUND OR vx IS NULL OR NOT EXISTS(SELECT 1 FROM pg_stat_activity x WHERE x.pid=lr.pids[1] AND x.datname=current_database() AND x.usename='gm_plan_projector')
 OR (SELECT count(*) FROM pg_locks x WHERE x.pid=lr.pids[1] AND x.virtualtransaction=vx AND x.locktype='advisory' AND x.mode='ShareLock' AND x.granted AND x.classid=0::oid AND x.objid IN (726485108::oid,726485109::oid) AND x.objsubid=1)<>2
 OR NOT EXISTS(SELECT 1 FROM pg_locks x WHERE x.pid=lr.pids[1] AND x.virtualtransaction=vx AND x.locktype='advisory' AND x.mode='ShareLock' AND x.granted AND x.objsubid=1 AND x.classid=((hashtextextended('customer_strategy_limit:'||m.tenant,0)>>32)&4294967295)::oid AND x.objid=(hashtextextended('customer_strategy_limit:'||m.tenant,0)&4294967295)::oid) THEN RETURN;END IF;
 SELECT x.ctid INTO full_tid FROM gm_full_witness_v1.source_row x WHERE (x.enrollment_sha,x.expires_at)=(m.base_sha,m.base_expiry);
 IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO fr FROM gm_witness_ext.pgrowlocks('gm_full_witness_v1.source_row') x WHERE x.locked_row=full_tid;
 IF NOT FOUND OR fr.multi IS DISTINCT FROM false OR (fr.xids,fr.pids,fr.modes) IS DISTINCT FROM (lr.xids,lr.pids,ARRAY['For Update']::text[]) THEN RETURN;END IF;
 SELECT x.ctid,x.credential_generation,x.credential_sha256,x.active,x.expires_at INTO v
 FROM snapshot_v1.ga4_live_credential x WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation)=(m.tenant,m.subject,m.account,m.grant_generation,m.binding_generation) ORDER BY x.credential_generation DESC LIMIT 1;
 IF NOT FOUND OR (v.credential_generation,v.credential_sha256,v.active) IS DISTINCT FROM (m.credential_generation,m.credential_sha,true)
 OR v.expires_at<to_timestamp(m.base_expiry) OR v.expires_at<=clock_timestamp() THEN RETURN; END IF;
 cred_tid:=v.ctid;
 SELECT * INTO cr FROM gm_witness_ext.pgrowlocks('snapshot_v1.ga4_live_credential') x WHERE x.locked_row=cred_tid;
 IF NOT FOUND OR cr.multi IS DISTINCT FROM false OR (cr.xids,cr.pids,cr.modes) IS DISTINCT FROM (lr.xids,lr.pids,ARRAY['For Share']::text[]) THEN RETURN;END IF;
 IF m.expiry<=extract(epoch FROM clock_timestamp()) OR NOT EXISTS(SELECT 1 FROM pg_locks x WHERE x.pid=lr.pids[1] AND x.virtualtransaction=vx AND x.locktype='transactionid' AND x.transactionid=lr.xids[1] AND x.mode='ExclusiveLock' AND x.granted) THEN RETURN;END IF;
 RETURN QUERY SELECT lr.xids[1],lr.pids[1],vx;
 END;$f$;
CREATE FUNCTION gm_raw_live_v1.publish(h text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE a gm_raw_purpose_v1.enrollment%ROWTYPE;m gm_raw_live_v1.source_row%ROWTYPE;p record;f record;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_raw_live_v1.role_exact('gm_raw_storage_witness'::name) THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_live_v1.scope_locked(h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO m FROM gm_raw_live_v1.source_row x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 -- Full witness may have been acquired by an old metadata entry, but its
 -- existence is not form2 proof. Always run both canonical routines here.
 SELECT * INTO p FROM gm_full_witness_v1.publish();
 IF NOT FOUND OR (p.enrollment_sha256,p.seal_sha256,p.source_tuple_sha256,p.expires_at,p.canonical_sources_current,p.source_access_authorized,p.storage_read_authorized)
 IS DISTINCT FROM (a.base_sha,a.seal,a.source_tuple,m.base_expiry,true,false,false) THEN RETURN false;END IF;
 SELECT * INTO f FROM gm_form2_v1.current();
 IF NOT FOUND OR (f.enrollment_sha256,f.expires_at,f.form2_current,f.source_access_authorized,f.storage_read_authorized)
 IS DISTINCT FROM (a.base_sha,m.base_expiry,true,false,false) OR NOT gm_raw_live_v1.marker_exact(a,m) OR NOT gm_raw_live_v1.managed_locked(a)
 OR NOT gm_raw_purpose_v1.record_approved(a) THEN RETURN false;END IF;
 -- Last operation: exact private witness lock, unreachable on a failed
 -- form2/managed/quorum check. No login can directly lock this row.
 PERFORM 1 FROM gm_raw_live_v1.source_row x WHERE x.scope_sha=h FOR UPDATE NOWAIT;
 RETURN FOUND AND m.expiry>extract(epoch FROM clock_timestamp());
 END;$f$;
CREATE FUNCTION gm_raw_live_v1.source_current(h text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE a gm_raw_purpose_v1.enrollment%ROWTYPE;m gm_raw_live_v1.source_row%ROWTYPE;w record;p record;f record;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_raw_live_v1.role_exact('gm_raw_storage_witness'::name) THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_live_v1.scope_locked(h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO m FROM gm_raw_live_v1.source_row x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO w FROM gm_raw_live_v1.live_source(m);IF NOT FOUND OR w.source_pid<>pg_backend_pid() THEN RETURN false;END IF;
 SELECT * INTO p FROM gm_full_witness_v1.source_current();
 IF NOT FOUND OR (p.enrollment_sha256,p.expires_at,p.canonical_sources_current,p.source_access_authorized,p.storage_read_authorized) IS DISTINCT FROM (a.base_sha,m.base_expiry,true,false,false) THEN RETURN false;END IF;
 SELECT * INTO f FROM gm_form2_v1.current();
 RETURN FOUND AND (f.enrollment_sha256,f.expires_at,f.form2_current,f.source_access_authorized,f.storage_read_authorized) IS NOT DISTINCT FROM (a.base_sha,m.base_expiry,true,false,false)
 AND gm_raw_live_v1.marker_exact(a,m) AND gm_raw_live_v1.managed_locked(a) AND gm_raw_purpose_v1.record_approved(a);
 END;$f$;
-- Readiness polling is metadata-only. Actual registration is attempted
-- exactly once by the runtime after this positive observation.
CREATE FUNCTION gm_raw_live_v1.custody_ready(h text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE a gm_raw_purpose_v1.enrollment%ROWTYPE;m gm_raw_live_v1.source_row%ROWTYPE;
 BEGIN
 IF session_user<>'gm_raw_storage_witness' THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_live_v1.scope_locked(h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO m FROM gm_raw_live_v1.source_row x WHERE x.scope_sha=h;
 IF NOT FOUND OR (m.base_sha,m.tenant,m.subject,m.expiry) IS DISTINCT FROM (a.base_sha,a.tenant,a.subject,a.expiry)
 OR EXISTS(SELECT 1 FROM gm_raw_live_v1.registration x WHERE x.scope_sha=h) THEN RETURN false;END IF;
 RETURN EXISTS(SELECT 1 FROM gm_raw_live_v1.live_source(m));
 END;$f$;
-- Independent custody registration is committed before starting the actual
-- custody transaction. No caller XID; only real source locks supply it.
CREATE FUNCTION gm_raw_live_v1.register(h text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE a gm_raw_purpose_v1.enrollment%ROWTYPE;m gm_raw_live_v1.source_row%ROWTYPE;w record;later record;
 BEGIN
 IF session_user<>'gm_raw_storage_witness' THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_live_v1.scope_locked(h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO m FROM gm_raw_live_v1.source_row x WHERE x.scope_sha=h;
 IF NOT FOUND OR (m.base_sha,m.tenant,m.subject,m.expiry) IS DISTINCT FROM (a.base_sha,a.tenant,a.subject,a.expiry) THEN RETURN false;END IF;
 SELECT * INTO w FROM gm_raw_live_v1.live_source(m);IF NOT FOUND OR w.source_pid=pg_backend_pid() THEN RETURN false;END IF;
 INSERT INTO gm_raw_live_v1.registration(scope_sha,source_xid,source_pid,source_virtual,expiry) VALUES(h,w.source_xid,w.source_pid,w.source_virtual,m.expiry) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO later FROM gm_raw_live_v1.live_source(m);
 IF NOT FOUND OR (later.source_xid,later.source_pid,later.source_virtual) IS DISTINCT FROM (w.source_xid,w.source_pid,w.source_virtual) THEN RAISE EXCEPTION 'source transaction changed';END IF;
 RETURN true;
 END;$f$;
CREATE FUNCTION gm_raw_live_v1.custody_locked(h text,own_lock boolean) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE a gm_raw_purpose_v1.enrollment%ROWTYPE;m gm_raw_live_v1.source_row%ROWTYPE;r gm_raw_live_v1.registration%ROWTYPE;w record;lock_row record;rtid tid;
 BEGIN
 IF session_user<>'gm_raw_storage_witness' THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_live_v1.scope_locked(h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO m FROM gm_raw_live_v1.source_row x WHERE x.scope_sha=h;
 IF NOT FOUND OR (m.base_sha,m.tenant,m.subject,m.expiry) IS DISTINCT FROM (a.base_sha,a.tenant,a.subject,a.expiry) THEN RETURN false;END IF;
 SELECT * INTO r FROM gm_raw_live_v1.registration x WHERE x.scope_sha=h;
 IF NOT FOUND OR r.finished_at IS NOT NULL OR r.expiry<>m.expiry OR r.registered_xid=pg_current_xact_id() THEN RETURN false;END IF;
 SELECT * INTO w FROM gm_raw_live_v1.live_source(m);
 IF NOT FOUND OR (w.source_xid,w.source_pid,w.source_virtual) IS DISTINCT FROM (r.source_xid,r.source_pid,r.source_virtual) THEN RETURN false;END IF;
 -- Like the source marker: lock only AFTER independent scope/current proof.
 -- A failed or ABA begin must not leave a custody proof row locker.
 IF NOT own_lock THEN
 PERFORM 1 FROM gm_raw_live_v1.registration x WHERE x.scope_sha=h AND x.finished_at IS NULL
 AND x.source_xid=r.source_xid AND x.source_pid=r.source_pid AND x.source_virtual=r.source_virtual
 AND x.expiry=r.expiry AND x.registered_xid=r.registered_xid FOR UPDATE NOWAIT;
 IF NOT FOUND THEN RETURN false;END IF;
 END IF;
 SELECT x.ctid INTO rtid FROM gm_raw_live_v1.registration x WHERE x.scope_sha=h;
 SELECT * INTO lock_row FROM gm_witness_ext.pgrowlocks('gm_raw_live_v1.registration') x WHERE x.locked_row=rtid;
 RETURN FOUND AND lock_row.multi IS FALSE AND cardinality(lock_row.xids)=1 AND lock_row.pids IS NOT DISTINCT FROM ARRAY[pg_backend_pid()]::integer[]
 AND lock_row.modes IS NOT DISTINCT FROM ARRAY['For Update']::text[] AND EXISTS(SELECT 1 FROM pg_locks x WHERE x.pid=pg_backend_pid() AND x.locktype='transactionid' AND x.transactionid=lock_row.xids[1] AND x.mode='ExclusiveLock' AND x.granted)
 AND m.expiry>extract(epoch FROM clock_timestamp());
 END;$f$;
CREATE FUNCTION gm_raw_live_v1.custody_begin(h text) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT gm_raw_live_v1.custody_locked(h,false)
 $f$;
CREATE FUNCTION gm_raw_live_v1.custody_current(h text) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT gm_raw_live_v1.custody_locked(h,true)
 $f$;
-- The source is an independent observer, not the custody transaction. A
-- current committed registration plus an actual independently authenticated
-- custody locker is externally observable without reading an uncommitted
-- observation or accepting caller-supplied transaction IDs. Metadata only.
CREATE FUNCTION gm_raw_live_v1.observe_custody(h text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE m gm_raw_live_v1.source_row%ROWTYPE;r gm_raw_live_v1.registration%ROWTYPE;w record;lr record;rtid tid;vx text;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_raw_live_v1.source_current(h)
 OR NOT gm_raw_live_v1.role_exact('gm_raw_storage_witness'::name) THEN RETURN false;END IF;
 SELECT * INTO m FROM gm_raw_live_v1.source_row x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO w FROM gm_raw_live_v1.live_source(m);IF NOT FOUND OR w.source_pid<>pg_backend_pid() THEN RETURN false;END IF;
 SELECT * INTO r FROM gm_raw_live_v1.registration x WHERE x.scope_sha=h;
 IF NOT FOUND OR r.finished_at IS NOT NULL OR r.expiry<>m.expiry
 OR (w.source_xid,w.source_pid,w.source_virtual) IS DISTINCT FROM (r.source_xid,r.source_pid,r.source_virtual) THEN RETURN false;END IF;
 SELECT x.ctid INTO rtid FROM gm_raw_live_v1.registration x WHERE x.scope_sha=h;
 SELECT * INTO lr FROM gm_witness_ext.pgrowlocks('gm_raw_live_v1.registration') x WHERE x.locked_row=rtid;
 IF NOT FOUND OR lr.multi IS DISTINCT FROM false OR cardinality(lr.xids)<>1 OR cardinality(lr.pids)<>1 OR lr.pids[1]=pg_backend_pid() OR lr.modes IS DISTINCT FROM ARRAY['For Update']::text[] THEN RETURN false;END IF;
 -- pg_stat_activity can be transaction-snapshot cached. The later peer
 -- must be observed from fresh server stats, never a stale backend list.
 PERFORM pg_stat_clear_snapshot();
 SELECT x.virtualtransaction INTO vx FROM pg_locks x WHERE x.pid=lr.pids[1] AND x.locktype='transactionid' AND x.transactionid=lr.xids[1] AND x.mode='ExclusiveLock' AND x.granted;
 RETURN FOUND AND vx IS NOT NULL
 AND EXISTS(SELECT 1 FROM pg_stat_activity x WHERE x.pid=lr.pids[1] AND x.datname=current_database() AND x.usename='gm_raw_storage_witness')
 AND (SELECT count(*) FROM pg_locks x WHERE x.pid=lr.pids[1] AND x.virtualtransaction=vx AND x.locktype='advisory' AND x.mode='ShareLock' AND x.granted AND x.classid=0::oid AND x.objid IN (726485108::oid,726485109::oid) AND x.objsubid=1)=2
 AND m.expiry>extract(epoch FROM clock_timestamp());
 END;$f$;
CREATE FUNCTION gm_raw_live_v1.custody_finish(h text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 BEGIN
 IF NOT gm_raw_live_v1.custody_locked(h,true) THEN RETURN false;END IF;
 UPDATE gm_raw_live_v1.registration x SET finished_at=clock_timestamp() WHERE x.scope_sha=h AND x.finished_at IS NULL;
 RETURN FOUND;
 END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_raw_live_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_raw_live_v1 TO gm_plan_projector,gm_raw_storage_witness;
GRANT EXECUTE ON FUNCTION gm_raw_live_v1.publish(text),gm_raw_live_v1.source_current(text),gm_raw_live_v1.observe_custody(text),gm_raw_live_v1.binding_matches(text,text,text,bigint,bigint,bigint) TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_raw_live_v1.register(text),gm_raw_live_v1.custody_begin(text),gm_raw_live_v1.custody_current(text),gm_raw_live_v1.custody_finish(text),gm_raw_live_v1.binding_matches(text,text,text,bigint,bigint,bigint),gm_raw_live_v1.custody_ready(text) TO gm_raw_storage_witness;
RESET ROLE;
COMMIT;
