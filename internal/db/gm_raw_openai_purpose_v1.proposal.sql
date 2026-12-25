-- Review-only OpenAI alternate raw-purpose approval ledger. Original DeepSeek unchanged. No raw endpoint, role provisioning,
-- existing permission/ACL change, actual approval, or activation. A separate
-- independently reviewed broker deployment must additionally establish the
-- exact live canonical source/custody transaction proof, current managed
-- manifest and kernel identities before using this record. An approval is
-- never itself authority to read bytes or authorize provider execution.
BEGIN;
DO $p$
DECLARE n text; r record;
BEGIN
 IF to_regclass('gm_commitment_v1.enrollment') IS NULL OR to_regclass('gm_custody_v1.enrollment') IS NULL
 OR to_regclass('snapshot_v1.customer_strategy_manifest') IS NULL
 OR to_regprocedure('gm_managed_openai_v1.current_plan()') IS NULL
 OR to_regprocedure('gm_form2_v1.current()') IS NULL THEN RAISE EXCEPTION 'exact raw purpose prerequisites'; END IF;
 FOREACH n IN ARRAY ARRAY['gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver'] LOOP
 SELECT * INTO r FROM pg_roles WHERE rolname=n;
 IF NOT FOUND OR NOT r.rolcanlogin OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication
 OR EXISTS(SELECT 1 FROM pg_auth_members a WHERE a.member=r.oid OR a.roleid=r.oid)
 OR EXISTS(SELECT 1 FROM pg_namespace z WHERE z.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_witness_v1','gm_full_witness_v1','gm_form2_v1','gm_witness_ext','gm_managed_openai_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND (has_schema_privilege(r.oid,z.oid,'USAGE') OR has_schema_privilege(r.oid,z.oid,'CREATE')))
 OR EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace z ON z.oid=p.pronamespace WHERE z.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_witness_v1','gm_full_witness_v1','gm_form2_v1','gm_witness_ext','gm_managed_openai_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND has_function_privilege(r.oid,p.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace z ON z.oid=c.relnamespace WHERE z.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_witness_v1','gm_full_witness_v1','gm_form2_v1','gm_witness_ext','gm_managed_openai_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r.oid,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 THEN RAISE EXCEPTION 'independent raw approval principal missing or unsafe'; END IF;
 END LOOP;
END;$p$;
CREATE SCHEMA gm_raw_openai_purpose_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_raw_openai_purpose_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
-- New separate explicit-purpose envelope. Offline insert only. One exact
-- immutable enrollment; source/custody readers have NO ACL here.
CREATE TABLE gm_raw_openai_purpose_v1.enrollment(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 purpose text NOT NULL CHECK(purpose='GM_PRECLAIM_DIGEST_ONLY'),
 base_sha text NOT NULL CHECK(base_sha~'^[a-f0-9]{64}$'),
 custody_sha text NOT NULL CHECK(custody_sha~'^[a-f0-9]{64}$'),
 tenant text NOT NULL CHECK(tenant~'^[A-Za-z0-9_-]{1,96}$'),
 subject text NOT NULL CHECK(subject~'^[A-Za-z0-9_-]{1,96}$'),
 run_key text NOT NULL CHECK(run_key~'^[A-Za-z0-9_-]{1,96}$'),
 job text NOT NULL CHECK(job~'^[A-Za-z0-9_-]{1,64}$'),
 worker text NOT NULL CHECK(worker~'^[A-Za-z0-9_-]{1,96}$'),
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 2),
 owner_actor text NOT NULL,operator_actor text NOT NULL,
 source_owner_actor text NOT NULL,storage_owner_actor text NOT NULL,
 manifest_sha text NOT NULL CHECK(manifest_sha~'^[a-f0-9]{64}$'),
 policy_version int NOT NULL,limit_version int NOT NULL,
 gm_descriptor jsonb NOT NULL CHECK(jsonb_typeof(gm_descriptor)='object'),
 provider text NOT NULL CHECK(provider='openai'),model text NOT NULL CHECK(model~'^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model NOT LIKE 'gpt-fixture%'),
 config_reviewer text NOT NULL,plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),plan_expiry bigint NOT NULL,
 CHECK(expiry<=plan_expiry),
 seal text NOT NULL CHECK(seal~'^[a-f0-9]{64}$'),
 source_tuple text NOT NULL CHECK(source_tuple~'^[a-f0-9]{64}$'),
 authority_sha text NOT NULL CHECK(authority_sha~'^[a-f0-9]{64}$'),
 sources jsonb NOT NULL CHECK(jsonb_typeof(sources)='array' AND jsonb_array_length(sources)=6),
 files jsonb NOT NULL CHECK(jsonb_typeof(files)='array' AND jsonb_array_length(files)=4),
 source_login name NOT NULL CHECK(source_login='gm_plan_projector'),
 custody_login name NOT NULL CHECK(custody_login='customer_strategy_gm_custody_reader'),
 source_uid bigint NOT NULL CHECK(source_uid>0),storage_uid bigint NOT NULL CHECK(storage_uid>0),
 store_device bigint NOT NULL CHECK(store_device>=0),store_inode bigint NOT NULL CHECK(store_inode>0),
 expiry bigint NOT NULL,
 CHECK(source_uid<>storage_uid),
 CHECK(owner_actor NOT IN (operator_actor,source_owner_actor,storage_owner_actor,subject,worker)
 AND source_owner_actor NOT IN (operator_actor,storage_owner_actor,subject,worker)
 AND storage_owner_actor NOT IN (operator_actor,subject,worker) AND config_reviewer NOT IN (owner_actor,operator_actor,subject,worker))
);
CREATE TABLE gm_raw_openai_purpose_v1.decision(
 scope_sha text NOT NULL CHECK(scope_sha~'^[a-f0-9]{64}$'),
 principal name NOT NULL CHECK(principal IN ('gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver')),
 action text NOT NULL CHECK(action IN ('approve','revoke')),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(scope_sha,principal,action)
);
ALTER TABLE gm_raw_openai_purpose_v1.enrollment ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_raw_openai_purpose_v1.enrollment FORCE ROW LEVEL SECURITY;
ALTER TABLE gm_raw_openai_purpose_v1.decision ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_raw_openai_purpose_v1.decision FORCE ROW LEVEL SECURITY;
CREATE POLICY raw_read ON gm_raw_openai_purpose_v1.enrollment FOR SELECT TO snapshot_owner USING(session_user IN ('snapshot_owner','gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver'));
CREATE POLICY raw_insert ON gm_raw_openai_purpose_v1.enrollment FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
CREATE POLICY raw_lock ON gm_raw_openai_purpose_v1.enrollment FOR UPDATE TO snapshot_owner USING(session_user IN ('gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver')) WITH CHECK(false);
CREATE POLICY raw_decision_read ON gm_raw_openai_purpose_v1.decision FOR SELECT TO snapshot_owner USING(session_user IN ('snapshot_owner','gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver'));
CREATE POLICY raw_decision_insert ON gm_raw_openai_purpose_v1.decision FOR INSERT TO snapshot_owner WITH CHECK(principal=session_user AND session_user IN ('gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver'));
REVOKE ALL ON ALL TABLES IN SCHEMA gm_raw_openai_purpose_v1 FROM PUBLIC;
-- No new LOGIN table grants. These two owner-internal policies allow exact
-- manifest identity checks at decision time, never expose raw data to approvers.
CREATE POLICY gm_openai_raw_manifest_read ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver')
 AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment e WHERE (e.tenant,e.subject,e.run_key)=(customer_strategy_manifest.tenant_id,customer_strategy_manifest.subject,customer_strategy_manifest.request_key)));
CREATE POLICY gm_openai_raw_manifest_revoke_read ON snapshot_v1.customer_strategy_manifest_revoked FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver')
 AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment e WHERE (e.tenant,e.subject,e.run_key)=(customer_strategy_manifest_revoked.tenant_id,customer_strategy_manifest_revoked.subject,customer_strategy_manifest_revoked.request_key)));
CREATE POLICY gm_openai_raw_custody_read ON gm_custody_v1.enrollment FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver') AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment e WHERE e.base_sha=gm_custody_v1.enrollment.gm_enrollment_sha));
CREATE POLICY gm_openai_raw_custody_decision_read ON gm_custody_v1.decision FOR SELECT TO snapshot_owner
 USING(session_user IN ('gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver') AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment e WHERE e.base_sha=gm_custody_v1.decision.gm_enrollment_sha AND e.custody_sha=gm_custody_v1.decision.custody_sha));
-- Exact managed owner/current stage read predicates, all internal only. These
-- are approval-time checks; final raw consumption must independently repeat
-- locked canonical source, current manifest and peer/custody checks.
DO $pol$ DECLARE tab text; pred text; BEGIN
 FOR tab,pred IN SELECT * FROM (VALUES
 ('customer_strategy_principal','e.tenant=customer_strategy_principal.tenant_id AND ((customer_strategy_principal.duty=''POLICY'' AND customer_strategy_principal.actor=e.owner_actor) OR (customer_strategy_principal.duty=''START'' AND customer_strategy_principal.actor=e.operator_actor))'),
 ('membership','e.tenant=membership.tenant_id AND membership.subject IN (e.owner_actor,e.operator_actor,e.subject,e.worker,e.config_reviewer)'),
 ('queue_grant','(e.tenant,e.subject)=(queue_grant.tenant_id,queue_grant.subject)'),
 ('queue_job','(e.tenant,e.subject)=(queue_job.tenant_id,queue_job.subject) AND (queue_job.request_key=e.job OR EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>3=queue_job.request_key))'),
 ('customer_strategy_limit','e.tenant=customer_strategy_limit.tenant_id'),
 ('customer_strategy_run_policy','e.tenant=customer_strategy_run_policy.tenant_id'),
 ('customer_strategy_run','(e.tenant,e.subject,e.run_key)=(customer_strategy_run.tenant_id,customer_strategy_run.subject,customer_strategy_run.request_key)'),
 ('customer_strategy_run_job','(e.tenant,e.subject,e.run_key)=(customer_strategy_run_job.tenant_id,customer_strategy_run_job.subject,customer_strategy_run_job.request_key)'),
 ('customer_api_vault','e.tenant=customer_api_vault.tenant_id AND customer_api_vault.key_ref=e.gm_descriptor->>''credential_ref'' AND customer_api_vault.generation=(e.gm_descriptor->>''credential_generation'')::bigint'),
 ('managed_openai_review_binding','(e.tenant,e.subject,e.run_key,e.job)=(managed_openai_review_binding.tenant_id,managed_openai_review_binding.subject,managed_openai_review_binding.request_key,managed_openai_review_binding.job_id) AND managed_openai_review_binding.stage=''GM'''),
 ('managed_openai_review_configuration','e.tenant=managed_openai_review_configuration.tenant_id AND managed_openai_review_configuration.configuration_sha=e.gm_descriptor->>''config_sha'''),
 ('managed_openai_review_config_revoked','e.tenant=managed_openai_review_config_revoked.tenant_id AND managed_openai_review_config_revoked.configuration_sha=e.gm_descriptor->>''config_sha'''),
 ('customer_strategy_end','(e.tenant,e.subject,e.run_key)=(customer_strategy_end.tenant_id,customer_strategy_end.subject,customer_strategy_end.request_key)')) v(t,p) LOOP
 EXECUTE format('CREATE POLICY gm_openai_raw_current_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''gm_openai_raw_owner_approver'',''gm_openai_raw_source_approver'',''gm_openai_raw_storage_approver'') AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment e WHERE %s))',tab,pred);
 END LOOP;
END;$pol$;
CREATE FUNCTION gm_raw_openai_purpose_v1.plan_pinned() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('gm_managed_openai_v1.current_plan()')
 AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='10a4e1c26c887f3a2bcae56a75010cb2e45188a96f3ee7f417ea0fddead05efa'
 AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
 AND has_function_privilege('gm_plan_projector',p.oid,'EXECUTE')
 AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=2 AND EXISTS(SELECT 1 FROM unnest(p.proconfig) v WHERE replace(v,' ','')='search_path=pg_catalog,pg_temp')
 AND EXISTS(SELECT 1 FROM unnest(p.proconfig) v WHERE lower(v)='timezone=utc')
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee NOT IN (p.proowner,to_regrole('gm_plan_projector')::oid) OR a.is_grantable AND a.grantee<>p.proowner))
 $f$;
DO $p$ BEGIN IF gm_raw_openai_purpose_v1.plan_pinned() IS DISTINCT FROM true THEN RAISE EXCEPTION 'raw OpenAI exact plan pin differs';END IF;END $p$;
CREATE FUNCTION gm_raw_openai_purpose_v1.record_sha(e gm_raw_openai_purpose_v1.enrollment) RETURNS text
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT encode(sha256(convert_to(jsonb_build_array('smarton-gm-openai-raw-purpose-v1',to_jsonb(e))::text,'UTF8')),'hex')
 $f$;
-- Internal append-only decision completeness, not a read authorizer. Any
-- future raw consumer must also perform live scope and full witness checks.
CREATE FUNCTION gm_raw_openai_purpose_v1.record_approved(e gm_raw_openai_purpose_v1.enrollment) RETURNS boolean
 LANGUAGE sql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT e.expiry>extract(epoch FROM clock_timestamp())
 AND (SELECT count(*) FROM gm_raw_openai_purpose_v1.decision d WHERE d.scope_sha=gm_raw_openai_purpose_v1.record_sha(e) AND d.action='approve')=3
 AND NOT EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.decision d WHERE d.scope_sha=gm_raw_openai_purpose_v1.record_sha(e) AND d.action='revoke')
 $f$;
CREATE FUNCTION gm_raw_openai_purpose_v1.role_exact(r name) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT r IN ('gm_openai_raw_owner_approver','gm_openai_raw_source_approver','gm_openai_raw_storage_approver')
 AND EXISTS(SELECT 1 FROM pg_roles p WHERE p.rolname=r AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolinherit OR p.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members a WHERE a.member=p.oid OR a.roleid=p.oid))
 AND has_schema_privilege(r,'gm_raw_openai_purpose_v1','USAGE') AND NOT has_schema_privilege(r,'gm_raw_openai_purpose_v1','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_witness_v1','gm_full_witness_v1','gm_form2_v1','gm_witness_ext','gm_managed_openai_v1','gm_raw_purpose_v1','gm_raw_live_v1') AND (has_schema_privilege(r,n.oid,'USAGE') OR has_schema_privilege(r,n.oid,'CREATE')))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_witness_v1','gm_full_witness_v1','gm_form2_v1','gm_witness_ext','gm_managed_openai_v1','gm_raw_purpose_v1','gm_raw_live_v1','gm_raw_openai_purpose_v1') AND has_function_privilege(r,p.oid,'EXECUTE') AND p.oid<>to_regprocedure('gm_raw_openai_purpose_v1.decide(text,text)')::oid)
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_witness_v1','gm_full_witness_v1','gm_form2_v1','gm_witness_ext','gm_managed_openai_v1','gm_raw_purpose_v1','gm_raw_live_v1','gm_raw_openai_purpose_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(r,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 $f$;
-- Compare exact existing independently approved six descriptors and four
-- file names/digests. All components constrained ASCII; jsonb array text
-- without separator spaces matches PrivateDraftStore._name canonical JSON.
CREATE FUNCTION gm_raw_openai_purpose_v1.scope_matches(a gm_raw_openai_purpose_v1.enrollment) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp SET TimeZone='UTC' AS $f$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE;c gm_custody_v1.enrollment%ROWTYPE;m snapshot_v1.customer_strategy_manifest%ROWTYPE;
 fs jsonb; l snapshot_v1.customer_strategy_limit%ROWTYPE; policy_row snapshot_v1.customer_strategy_run_policy%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE; runrow snapshot_v1.customer_strategy_run%ROWTYPE;
 br snapshot_v1.managed_openai_review_binding%ROWTYPE;cf snapshot_v1.managed_openai_review_configuration%ROWTYPE; raw jsonb;cfg jsonb;quoted numeric;expiry_bound bigint;brand text;goals text;wanted text;
 BEGIN
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_raw_openai_purpose_v1.plan_pinned() IS DISTINCT FROM true OR a.base_sha<>gm_commitment_v1.enrollment_sha(e)
 OR gm_commitment_v1.approved(e) IS DISTINCT FROM true
 OR (a.tenant,a.subject,a.job,a.worker,a.generation,a.provider,a.model,a.seal,a.source_tuple,a.authority_sha,a.sources)
 IS DISTINCT FROM (e.tenant,e.subject,e.job,e.worker,e.generation,e.provider,e.model,e.seal,e.source_tuple,e.authority_sha,e.sources)
 OR a.expiry>e.expiry OR a.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_custody_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_custody_v1.matches(c,e) IS DISTINCT FROM true OR a.custody_sha<>gm_custody_v1.record_sha(c)
 OR NOT EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=a.custody_sha AND d.gm_enrollment_sha=a.base_sha AND d.action='approve')
 OR EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE d.custody_sha=a.custody_sha AND d.gm_enrollment_sha=a.base_sha AND d.action='revoke') THEN RETURN false;END IF;
 SELECT jsonb_agg(jsonb_build_array(x->>0,
 encode(sha256(convert_to(replace(jsonb_build_array(e.tenant,e.subject,x->>3,x->>5,(x->>4)::bigint,x->>2)::text,', ',','),'UTF8')),'hex')||'.json',x->>2) ORDER BY (x->>0) COLLATE "C") INTO fs
 FROM jsonb_array_elements(c.private_sources) x;
 IF a.files IS DISTINCT FROM fs THEN RETURN false;END IF;
 SELECT * INTO m FROM snapshot_v1.customer_strategy_manifest v WHERE (v.tenant_id,v.subject,v.request_key)=(a.tenant,a.subject,a.run_key);
 IF NOT FOUND OR a.manifest_sha<>encode(sha256(convert_to(to_jsonb(m)::text,'UTF8')),'hex')
 OR (a.owner_actor,a.operator_actor,a.policy_version,a.limit_version,a.gm_descriptor)
 IS DISTINCT FROM (m.owner_actor,m.operator_actor,m.run_policy_version,m.limit_version,m.envelope->'GM')
 OR a.provider IS DISTINCT FROM a.gm_descriptor->>'provider' OR a.model IS DISTINCT FROM a.gm_descriptor->>'model'
 OR a.job IS DISTINCT FROM snapshot_v1.customer_strategy_stage_key(a.run_key,'GM')
 OR a.expiry>extract(epoch FROM m.expires_at)
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_revoked v WHERE (v.tenant_id,v.subject,v.request_key)=(a.tenant,a.subject,a.run_key))
 THEN RETURN false;END IF;
 -- Actual current managed run, mapping, independent principals, policy and
 -- selected key generation. These are conditions for recording approval,
 -- not a live source-read transaction witness.
 PERFORM set_config('smarton.run_tenant',a.tenant,true);
 PERFORM set_config('smarton.request_subject',a.subject,true);
 SELECT * INTO runrow FROM snapshot_v1.customer_strategy_run z WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key);
 IF NOT FOUND OR (runrow.operator,runrow.policy_version) IS DISTINCT FROM (a.operator_actor,a.policy_version)
 OR runrow.deadline<to_timestamp(a.expiry) THEN RETURN false; END IF;
 SELECT * INTO l FROM snapshot_v1.customer_strategy_limit z WHERE z.tenant_id=a.tenant ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR l.version<>a.limit_version OR l.max_open=0 OR l.max_day=0 OR l.valid_until<to_timestamp(a.expiry) THEN RETURN false;END IF;
 SELECT * INTO policy_row FROM snapshot_v1.customer_strategy_run_policy z WHERE z.tenant_id=a.tenant ORDER BY version DESC LIMIT 1;
 IF NOT FOUND OR policy_row.version<>a.policy_version OR policy_row.max_minutes<runrow.minutes OR policy_row.valid_until<to_timestamp(a.expiry) THEN RETURN false;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant z WHERE (z.tenant_id,z.subject)=(a.tenant,a.subject);
 IF NOT FOUND OR NOT q.active OR q.expires_at<to_timestamp(a.expiry) THEN RETURN false;END IF;
 IF (SELECT count(*) FROM snapshot_v1.customer_strategy_principal z WHERE z.tenant_id=a.tenant AND z.active AND ((z.duty='POLICY' AND z.actor=a.owner_actor) OR (z.duty='START' AND z.actor=a.operator_actor)))<>2
 OR (SELECT count(*) FROM snapshot_v1.membership z WHERE z.tenant_id=a.tenant AND z.active AND ((z.subject=a.owner_actor AND z.member_role='customer_strategy_owner') OR (z.subject=a.operator_actor AND z.member_role='customer_strategy_operator') OR (z.subject=a.subject AND z.member_role='viewer') OR (z.subject=a.worker AND z.member_role='artifact_producer_GM')))<>4 THEN RETURN false;END IF;
 IF snapshot_v1.customer_strategy_manifest_map_exact(a.tenant,a.subject,a.run_key) IS DISTINCT FROM true
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(z.tenant_id,z.subject,z.job_key) WHERE (z.tenant_id,z.subject,z.request_key,z.stage,z.job_key)=(a.tenant,a.subject,a.run_key,'GM',a.job) AND j.state='PLANNED' AND j.generation=0)
 OR (SELECT count(*) FROM snapshot_v1.customer_strategy_run_job z JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(z.tenant_id,z.subject,z.job_key)
 JOIN LATERAL jsonb_array_elements(a.sources) x ON (z.stage,z.job_key,j.generation,j.draft_sha256,j.producer)=(split_part(x->>0,'_',1),x->>3,(x->>4)::bigint,x->>2,x->>5)
 WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key) AND j.state='ACCEPTED' AND j.producer<>j.reviewer)<>4 THEN RETURN false;END IF;
 IF a.provider IS DISTINCT FROM 'openai' OR a.gm_descriptor->>'source_version_sha' IS DISTINCT FROM a.source_tuple
 OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_end z WHERE (z.tenant_id,z.subject,z.request_key)=(a.tenant,a.subject,a.run_key)) THEN RETURN false;END IF;
 SELECT * INTO br FROM snapshot_v1.managed_openai_review_binding z WHERE z.reader_login='customer_strategy_openai_metadata_reader' AND (z.tenant_id,z.subject,z.request_key,z.job_id,z.stage)=(a.tenant,a.subject,a.run_key,a.job,'GM');
 IF NOT FOUND OR (br.configuration_sha,br.source_sha,br.reviewer_actor) IS DISTINCT FROM (a.gm_descriptor->>'config_sha',a.source_tuple,a.config_reviewer)
 OR br.cap_micro>(a.gm_descriptor->>'cap_micro')::bigint OR br.cap_micro>m.total_cap_micro THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership z WHERE z.tenant_id=a.tenant AND z.subject=a.config_reviewer AND z.member_role='artifact_reviewer_A15' AND z.active) THEN RETURN false;END IF;
 SELECT * INTO cf FROM snapshot_v1.managed_openai_review_configuration z WHERE (z.tenant_id,z.configuration_sha,z.reviewed_by)=(a.tenant,br.configuration_sha,br.reviewer_actor);
 IF NOT FOUND OR cf.configuration_sha<>encode(sha256(convert_to(cf.config_body,'UTF8')),'hex')
 OR EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_config_revoked z WHERE (z.tenant_id,z.configuration_sha)=(a.tenant,br.configuration_sha)) THEN RETURN false;END IF;
 raw:=cf.config_body::jsonb;cfg:=raw->'configuration';
 IF jsonb_typeof(raw) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(raw))<>2 OR raw->>'domain' IS DISTINCT FROM 'smarton-managed-openai-config-v1-review'
 OR jsonb_typeof(cfg) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(cfg))<>10
 OR NOT(cfg ?& ARRAY['tenant','provider','model','tokenizer_sha256','pricing_sha256','context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at'])
 OR (cfg->>'tenant',cfg->>'provider',cfg->>'model') IS DISTINCT FROM (a.tenant,'openai',a.model)
 OR coalesce(cfg->>'tokenizer_sha256','')!~'^[a-f0-9]{64}$' OR coalesce(cfg->>'pricing_sha256','')!~'^[a-f0-9]{64}$'
 OR EXISTS(SELECT 1 FROM unnest(ARRAY['context_tokens','max_output_tokens','input_rate_microusd_per_million','output_rate_microusd_per_million','expires_at']) k WHERE jsonb_typeof(cfg->k) IS DISTINCT FROM 'number' OR coalesce(cfg->>k,'')!~'^[1-9][0-9]{0,12}$') THEN RETURN false;END IF;
 IF (cfg->>'context_tokens')::bigint NOT BETWEEN 1 AND 2147483647 OR br.max_input_tokens+br.max_output_tokens>(cfg->>'context_tokens')::bigint
 OR (cfg->>'max_output_tokens')::bigint NOT BETWEEN 1 AND 100000 OR br.max_output_tokens>(cfg->>'max_output_tokens')::bigint
 OR (cfg->>'input_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000 OR (cfg->>'output_rate_microusd_per_million')::bigint NOT BETWEEN 1 AND 1000000000000
 OR (cfg->>'expires_at')::bigint NOT BETWEEN 1 AND 253402300799 THEN RETURN false;END IF;
 quoted:=ceil((br.max_input_tokens::numeric*(cfg->>'input_rate_microusd_per_million')::numeric+br.max_output_tokens::numeric*(cfg->>'output_rate_microusd_per_million')::numeric)/1000000);
 expiry_bound:=least(e.expiry,(cfg->>'expires_at')::bigint);
 IF quoted>br.cap_micro OR expiry_bound<>a.plan_expiry OR a.expiry>expiry_bound OR NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_api_vault z WHERE z.tenant_id=a.tenant AND z.active AND z.key_ref=a.gm_descriptor->>'credential_ref' AND z.generation=(a.gm_descriptor->>'credential_generation')::bigint AND z.monthly_cap_minor::numeric*10000>=br.cap_micro) THEN RETURN false;END IF;
 SELECT z->>2 INTO brand FROM jsonb_array_elements(e.sources) z WHERE z->>0='versioned_brand_facts';
 SELECT z->>2 INTO goals FROM jsonb_array_elements(e.sources) z WHERE z->>0='approved_goals_caps';
 wanted:=encode(sha256(convert_to(jsonb_build_array('gm-managed-openai-plan-v1',a.base_sha,e.seal,e.source_tuple,brand,goals,a.manifest_sha,br.configuration_sha,br.reviewer_actor,e.model,a.gm_descriptor->>'credential_ref',(a.gm_descriptor->>'credential_generation')::bigint,br.max_input_tokens,br.max_output_tokens,br.cap_micro,quoted,expiry_bound)::text,'UTF8')),'hex');
 IF wanted IS DISTINCT FROM a.plan_sha THEN RETURN false;END IF;
 RETURN true;
 EXCEPTION WHEN data_exception THEN RETURN false;
 END;$f$;
CREATE FUNCTION gm_raw_openai_purpose_v1.decide(expected_sha text,action_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;
 BEGIN
 IF gm_raw_openai_purpose_v1.role_exact(session_user) IS DISTINCT FROM true OR coalesce(expected_sha,'')!~'^[a-f0-9]{64}$'
 OR action_value IS NULL OR action_value NOT IN ('approve','revoke') THEN RETURN false;END IF;
 -- Revoke serializes with the SAME source/custody shared root lock;
 -- this also serializes old metadata enrollment and custody revocations.
 PERFORM pg_advisory_xact_lock(726485108::bigint);
 PERFORM pg_advisory_xact_lock(726485109::bigint);
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR gm_raw_openai_purpose_v1.record_sha(a)<>expected_sha THEN RETURN false;END IF;
 IF action_value='approve' THEN
 IF NOT pg_try_advisory_xact_lock(hashtextextended('customer_strategy_limit:'||a.tenant,0)) THEN RETURN false;END IF;
 IF snapshot_v1.recovery_is_open() IS DISTINCT FROM true OR gm_raw_openai_purpose_v1.scope_matches(a) IS DISTINCT FROM true
 OR EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.decision d WHERE d.scope_sha=expected_sha AND d.action='revoke') THEN RETURN false;END IF;
 END IF;
 INSERT INTO gm_raw_openai_purpose_v1.decision(scope_sha,principal,action) VALUES(expected_sha,session_user,action_value) ON CONFLICT DO NOTHING;
 RETURN FOUND;
 END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_raw_openai_purpose_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_raw_openai_purpose_v1 TO gm_openai_raw_owner_approver,gm_openai_raw_source_approver,gm_openai_raw_storage_approver;
GRANT EXECUTE ON FUNCTION gm_raw_openai_purpose_v1.decide(text,text) TO gm_openai_raw_owner_approver,gm_openai_raw_source_approver,gm_openai_raw_storage_approver;
-- Projector can observe the exact independently approved raw purpose only
-- in the same transaction as canonical six-source/current plan. This is a
-- review precondition for a future broker, NOT authority to materialize.
CREATE POLICY raw_projector_read ON gm_raw_openai_purpose_v1.enrollment FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE gm_commitment_v1.enrollment_sha(e)=base_sha));
CREATE POLICY raw_projector_decisions ON gm_raw_openai_purpose_v1.decision FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment a WHERE gm_raw_openai_purpose_v1.record_sha(a)=scope_sha));
CREATE POLICY gm_openai_raw_projector_custody ON gm_custody_v1.enrollment FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment a WHERE a.base_sha=gm_enrollment_sha));
CREATE POLICY gm_openai_raw_projector_custody_decision ON gm_custody_v1.decision FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_raw_openai_purpose_v1.enrollment a WHERE a.base_sha=decision.gm_enrollment_sha AND a.custody_sha=decision.custody_sha));
CREATE FUNCTION gm_raw_openai_purpose_v1.hold_precondition() RETURNS TABLE(scope_sha256 text,plan_sha256 text,expires_at bigint,raw_approved boolean,raw_access_authorized boolean,hold_authorized boolean,execution_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;plan_result record;c gm_custody_v1.enrollment%ROWTYPE;e gm_commitment_v1.enrollment%ROWTYPE;
BEGIN
 IF session_user<>'gm_plan_projector' OR gm_raw_openai_purpose_v1.plan_pinned() IS DISTINCT FROM true OR gm_witness_v1.role_ok(session_user) IS DISTINCT FROM true
 OR NOT has_schema_privilege(session_user,'gm_raw_openai_purpose_v1','USAGE') OR has_schema_privilege(session_user,'gm_raw_openai_purpose_v1','CREATE')
 OR EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='gm_raw_openai_purpose_v1' AND p.oid<>to_regprocedure('gm_raw_openai_purpose_v1.hold_precondition()') AND has_function_privilege(session_user,p.oid,'EXECUTE'))
 OR EXISTS(SELECT 1 FROM pg_class z JOIN pg_namespace n ON n.oid=z.relnamespace WHERE n.nspname='gm_raw_openai_purpose_v1' AND z.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(session_user,z.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(session_user,z.oid,'DELETE,TRUNCATE,TRIGGER')))
 OR NOT pg_try_advisory_xact_lock_shared(726485108::bigint) OR NOT pg_try_advisory_xact_lock_shared(726485109::bigint) THEN RETURN;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_raw_openai_purpose_v1.record_approved(a) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO plan_result FROM gm_managed_openai_v1.current_plan();
 IF NOT FOUND OR (plan_result.plan_sha256,plan_result.enrollment_sha256,plan_result.source_tuple_sha256,plan_result.expires_at,plan_result.canonical_sources_current,plan_result.source_access_authorized,plan_result.storage_read_authorized,plan_result.execution_authorized) IS DISTINCT FROM (a.plan_sha,a.base_sha,a.source_tuple,a.plan_expiry,true,false,false,false) THEN RETURN;END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_commitment_v1.enrollment_sha(e) IS DISTINCT FROM a.base_sha THEN RETURN;END IF;
 SELECT * INTO c FROM gm_custody_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_custody_v1.matches(c,e) IS DISTINCT FROM true OR gm_custody_v1.record_sha(c) IS DISTINCT FROM a.custody_sha
 OR NOT EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE (d.gm_enrollment_sha,d.custody_sha,d.action)=(a.base_sha,a.custody_sha,'approve'))
 OR EXISTS(SELECT 1 FROM gm_custody_v1.decision d WHERE (d.gm_enrollment_sha,d.custody_sha,d.action)=(a.base_sha,a.custody_sha,'revoke')) THEN RETURN;END IF;
 RETURN QUERY SELECT gm_raw_openai_purpose_v1.record_sha(a),a.plan_sha,a.expiry,true,false,false,false;
END;$f$;
REVOKE ALL ON FUNCTION gm_raw_openai_purpose_v1.hold_precondition() FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_raw_openai_purpose_v1 TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_raw_openai_purpose_v1.hold_precondition() TO gm_plan_projector;
-- Explicit canonical hold fence for managed OpenAI GM only. Even all raw
-- approvals above cannot create money/hold rows before the separately
-- authored actual raw-custody and payload commitment. Legacy and DeepSeek
-- fixtures remain untouched; root global managed dispatch stop stays intact.
CREATE POLICY gm_managed_openai_hold_scope ON snapshot_v1.customer_strategy_manifest FOR SELECT TO snapshot_owner
 USING(session_user IN ('production_grant_issuer','gm_hold_writer') AND tenant_id=nullif(current_setting('smarton.run_tenant',true),''));
CREATE FUNCTION snapshot_v1.gm_managed_openai_hold_stopped() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE model_value text;
BEGIN
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run_job z WHERE (z.tenant_id,z.subject,z.job_key,z.stage)=(NEW.tenant_id,NEW.subject,NEW.job_id,'GM'))
 AND NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_run z WHERE (z.tenant_id,z.subject,z.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id)) THEN RETURN NEW;END IF;
 IF TG_RELID='snapshot_v1.gm_hold_approval'::regclass THEN model_value:=NEW.model;
 ELSE
 SELECT a.model INTO model_value FROM snapshot_v1.gm_hold_approval a WHERE (a.tenant_id,a.subject,a.job_id,a.generation)=(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation);
 END IF;
 IF model_value IS DISTINCT FROM 'deepseek-flash' OR EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest m WHERE (m.tenant_id,m.subject,m.request_key)=(NEW.tenant_id,NEW.subject,NEW.job_id) AND m.envelope->'GM'->>'provider'='openai') THEN RAISE EXCEPTION 'managed OpenAI GM hold awaits actual raw commitment' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_managed_openai_hold_stopped() FROM PUBLIC;
CREATE TRIGGER zz_gm_managed_openai_hold_stopped BEFORE INSERT ON snapshot_v1.gm_hold_approval FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_managed_openai_hold_stopped();
CREATE TRIGGER zz_gm_managed_openai_hold_stopped BEFORE INSERT ON snapshot_v1.gm_hold_binding FOR EACH ROW EXECUTE FUNCTION snapshot_v1.gm_managed_openai_hold_stopped();
RESET ROLE;
COMMIT;
