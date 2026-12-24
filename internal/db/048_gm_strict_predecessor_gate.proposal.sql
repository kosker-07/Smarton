-- REVIEW ONLY 048 strict final GM source lineage and sealing gate; exact 042/039/044 prior functions pinned.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pin$ DECLARE p record; BEGIN
 FOR p IN SELECT * FROM (VALUES
 ('snapshot_v1.a02a14_review_a01_bind(text,text)','f761d34e83a58dda96e59e38ac84aad1a76fb89cba655e4db786384c3c200174'),
 ('snapshot_v1.a02_review_sources_current(text,text,text,text,bigint,text,bigint,text)','0e72322b340d32250ecd42164e0b539fa37ee6875fb8c5e1fcde9edd26b96e93'),
 ('snapshot_v1.a14_review_ga4_current(text,text,text,text,bigint,text)','e6287f06ae70e81d8755dde59a7248f30394740d7d8eb8803a0f75a9e263f923'),
 ('snapshot_v1.a14_review_aggregate_source(text,text,text,bigint)','e66a6e9cbdd83488db6a7da8ab6f9205a69d4dbfb2dc28907d4c809594fa30aa'),
 ('snapshot_v1.a14_review_source_rows(text,text,text,text,bigint,text,bigint,text)','e9a9d0defb39e071ea8ff42a6b063b31a21d09fbb6960fe4bbd9a4725e783c6c'),
 ('snapshot_v1.review_a02_a14_rows(text,text,text,bigint,text,text)','7bc2310d74c596ab5763374125dfdec9a4b8af1aa15a8475d5524f079f1db942'),
 ('snapshot_v1.gm_a02_a14_handoff_current(text,text,text,text)','004f3f040245067e8216cdb4120d6653fb450076ee429fd511244cda71aac658'),
 ('snapshot_v1.gm_handoff_status(text,text,text,text)','898b100909f2650df5e22485e1ca38951bf6b275e521e24f78615a3e718ee216'),
 ('snapshot_v1.gm_worker_handoff_status(text,text,text,text)','1ee38ca5cb1b06cff3f65bd57d058bc0ac1eb7459bf27f7cca61b27f09136b93'),
 ('snapshot_v1.a13_derived_source_lineage_current(text,text,text,text,bigint,text)','d2cc15a89445bc0624938e31f23c4ecd73a6392350e89411681f8fccd483aa6e'),
 ('profile_v1.gm_pinned_status(text,text,bigint,text)','62d59c4c3869dea2a4aa68862239668baff3e5405c12b1d6f7623711a87a12f7'),
 ('snapshot_v1.seal_gm_evidence(text,text,text,text)','3a3922f1d4cb0ea7ff62d2c3a262b3f21705e5546e8c910d91d31e279ccd15a5')
 ) AS expected(signature,sha) LOOP
 IF NOT EXISTS(SELECT 1 FROM pg_proc x WHERE x.oid=to_regprocedure(p.signature)
 AND encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=p.sha
 AND pg_get_userbyid(x.proowner)=CASE WHEN p.signature LIKE 'profile_v1.%' THEN 'profile_owner' ELSE 'snapshot_owner' END)
 THEN RAISE EXCEPTION '048 prior drift: %',p.signature; END IF;
 END LOOP;
END $pin$;
DO $pol$ DECLARE tab text; col text; f text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a02_source_approval','a02_source_snapshot','a02_source_revocation','a01_public_derived','a01_public_derived_consent','a01_public_derived_revoke','a01_output_source','a01_public_approval','a01_public_snapshot','a01_public_revocation','a02_output_source','a14_output_source','a14_history_approval','a14_history_snapshot','a14_history_revocation','a13_validated_aggregate','a14_aggregate_handoff','a14_source_seal','queue_job','queue_grant','artifact_receipt','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt','a13_ga4_lineage','ga4_live_binding','ga4_live_observation','ga4_live_ok','connector_grant','membership'] LOOP
 IF to_regclass('snapshot_v1.'||tab) IS NULL THEN RAISE EXCEPTION '048 required source table missing: %',tab; END IF;
 col:=CASE WHEN tab='artifact_receipt' THEN 'job_subject' ELSE 'subject' END;
 f:=CASE WHEN tab='membership' THEN '' ELSE format(' AND %I=current_setting(''smarton.review_subject'',true)',col) END;
 IF tab='connector_grant' THEN f:=f||' AND source=''ga4_firebase'''; END IF;
 EXECUTE format($q$CREATE POLICY gm_strict_lineage_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('gm_hold_writer','role_attempt_runtime','gm_promotion_writer','gm_evidence_approver') AND tenant_id=current_setting('smarton.tenant',true)%s)$q$,tab,f);
 IF tab IN ('queue_job','queue_grant','role_attempt_grant','production_provider_approval','ga4_live_binding','connector_grant','membership') THEN
 EXECUTE format($q$CREATE POLICY gm_strict_lineage_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN ('gm_hold_writer','role_attempt_runtime','gm_promotion_writer','gm_evidence_approver') AND tenant_id=current_setting('smarton.tenant',true)%s) WITH CHECK(false)$q$,tab,f);
 END IF;
 END LOOP;
END $pol$;
RESET ROLE;
SET LOCAL ROLE profile_owner;
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['profile','revocation','approval','approval_use'] LOOP
 EXECUTE format($q$CREATE POLICY gm_seal_profile_read ON profile_v1.%I FOR SELECT TO profile_owner
 USING(session_user='gm_evidence_approver' AND tenant_id=nullif(current_setting('smarton.gm_profile_tenant',true),''))$q$,tab);
 END LOOP;
END $p$;

CREATE OR REPLACE FUNCTION profile_v1.gm_pinned_status(t text,k text,v bigint,h text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE p profile_v1.profile%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('gm_readiness_reader','gm_input_reader','gm_hold_writer','gm_evidence_approver') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR k NOT IN ('brand','goal') OR v IS NULL OR h IS NULL OR h !~ '^[a-f0-9]{64}$' THEN RETURN 'MISSING'; END IF;
 PERFORM set_config('smarton.gm_profile_tenant',t,true);
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||k,54119019));
 SELECT * INTO p FROM profile_v1.profile WHERE tenant_id=t AND kind=k AND version=v AND payload_sha256=h;
 IF NOT FOUND OR profile_v1._hash(p.payload)<>h OR NOT profile_v1._payload_ok(k,p.payload)
 OR NOT EXISTS(SELECT 1 FROM profile_v1.approval_use u JOIN profile_v1.approval a ON a.approval_digest=u.approval_digest
 WHERE u.tenant_id=t AND u.kind=k AND u.version=v AND u.operation='import' AND a.tenant_id=t AND a.kind=k AND a.operation='import'
 AND a.payload_sha256=h AND a.valid_until=p.valid_until AND a.source_key=p.source_key) THEN RETURN 'MISSING'; END IF;
 IF p.valid_until<=extract(epoch FROM clock_timestamp()) OR EXISTS(SELECT 1 FROM profile_v1.revocation r WHERE r.tenant_id=t AND r.kind=k AND r.version=v)
 OR v IS DISTINCT FROM (SELECT max(x.version) FROM profile_v1.profile x WHERE x.tenant_id=t AND x.kind=k) THEN RETURN 'EXPIRED'; END IF;
 RETURN 'READY';
 END; $fn$;
REVOKE ALL ON FUNCTION profile_v1.gm_pinned_status(text,text,bigint,text) FROM PUBLIC;
RESET ROLE;
SET LOCAL ROLE snapshot_owner;
CREATE OR REPLACE FUNCTION snapshot_v1.a02a14_review_a01_bind(t text,s text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader','gm_hold_writer','role_attempt_runtime','gm_promotion_writer','gm_evidence_approver')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a01_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 RETURN FOUND AND q.active AND q.expires_at>clock_timestamp();
 END;$fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.a02_review_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_source_approval%ROWTYPE; v snapshot_v1.a02_source_snapshot%ROWTYPE;
 d snapshot_v1.a01_public_derived%ROWTYPE; c snapshot_v1.a01_public_derived_consent%ROWTYPE; src record;
 ids text[]; rid text; seen text[]:=ARRAY[]::text[]; n bigint; expires bigint:=253402300799; captured bigint; m snapshot_v1.membership%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; derived_ids text[];
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader','gm_hold_writer','role_attempt_runtime','gm_promotion_writer','gm_evidence_approver')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open()
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.review_subject',true),'') THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a02_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN NULL; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A02' THEN RETURN NULL; END IF;
 SELECT array_agg(x.receipt_id ORDER BY x.receipt_id) INTO ids FROM snapshot_v1.a02_source_approval x
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g;
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN NULL; END IF;
 FOREACH rid IN ARRAY ids LOOP
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,330202));
   SELECT * INTO a FROM snapshot_v1.a02_source_approval x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider)
       IS DISTINCT FROM (j,w,g,scope_id,scope_gen,job_sha,'openai'::text)
       OR EXISTS(SELECT 1 FROM snapshot_v1.a02_source_revocation r WHERE r.tenant_id=t AND r.subject=s AND r.receipt_id=rid) THEN RETURN NULL; END IF;
   SELECT * INTO v FROM snapshot_v1.a02_source_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>v.normalized_sha256
       OR a.kind=ANY(seen) THEN RETURN NULL; END IF;
   n:=floor(extract(epoch FROM clock_timestamp()));
   IF a.kind='adult_audience_aggregate' THEN
     captured:=(convert_from(v.content,'UTF8')::jsonb->>'periodEndUtcEpoch')::bigint;
     IF captured>n OR captured<n-2419200 OR v.period_start+604800<>captured THEN RETURN NULL; END IF;
     expires:=least(expires,a.consent_until,captured+2419200);
   ELSIF a.kind='approved_market_priorities' THEN
     captured:=(convert_from(v.content,'UTF8')::jsonb->>'effectiveAtUtcEpoch')::bigint;
     IF captured>n OR captured<n-2592000 THEN RETURN NULL; END IF;
     expires:=least(expires,a.consent_until,captured+2592000);
   ELSE RETURN NULL; END IF;
   seen:=array_append(seen,a.kind);
 END LOOP;
 IF NOT ('adult_audience_aggregate'=ANY(seen) AND 'approved_market_priorities'=ANY(seen)) THEN RETURN NULL; END IF;
 SELECT array_agg(x.derived_id ORDER BY x.derived_id) INTO derived_ids FROM snapshot_v1.a01_public_derived_consent x
 WHERE x.tenant_id=t AND x.subject=s AND x.target_job=j AND x.target_generation=g;
 IF cardinality(derived_ids) IS DISTINCT FROM 1 THEN RETURN NULL; END IF;
 rid:=derived_ids[1];
 SELECT x.* INTO d FROM snapshot_v1.a01_public_derived x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid;
 IF NOT FOUND OR d.source_producer=w OR encode(sha256(d.content),'hex')<>d.digest THEN RETURN NULL; END IF;
 -- 031 exact independent A15 proof, current original public source consents and
 -- accepted A01 predecessor; same lineage helper and locks, not a copied alias.
 SELECT * INTO src FROM snapshot_v1.a02a14_review_a01_source(t,s,d.source_job,d.source_generation,d.source_artifact_id);
 IF NOT FOUND OR src.summary IS DISTINCT FROM d.content OR src.review_id<>d.review_receipt_id OR src.review_sha<>d.review_sha256
 OR src.proof_id<>d.proof_receipt_id OR src.proof_sha<>d.proof_sha256 OR src.producer<>d.source_producer THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid||':'||j||':'||g,310101));
 SELECT x.* INTO c FROM snapshot_v1.a01_public_derived_consent x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid AND x.target_job=j AND x.target_generation=g;
 IF NOT FOUND OR (c.target_worker,c.scope_id,c.scope_generation,c.role_job_sha256,c.digest,c.provider)
 IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,d.digest,'openai'::text)
 OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_derived_revoke x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid AND x.target_job=j AND x.target_generation=g) THEN RETURN NULL; END IF;
 SELECT x.* INTO q FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j FOR SHARE;
 IF NOT FOUND OR q.predecessor IS DISTINCT FROM d.source_job THEN RETURN NULL; END IF;
 expires:=least(expires,c.expires_epoch,src.expiry);
 IF expires<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN expires;
 END;$fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.a14_review_ga4_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader','gm_hold_writer','role_attempt_runtime','gm_promotion_writer','gm_evidence_approver')
 OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS NULL OR sub IS DISTINCT FROM nullif(current_setting('smarton.draft_subject',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.draft_worker',true),'')
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR gen IS NULL OR gen NOT BETWEEN 1 AND 2
 OR digest IS NULL OR digest !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 SELECT x.* INTO l FROM snapshot_v1.a13_ga4_lineage x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk
 AND x.lease_generation=gen AND x.worker_actor=worker AND x.output_sha256=digest;
 IF NOT FOUND THEN RETURN false; END IF;
 -- Same replacement insertion advisory lock as 015/022. Lock order:
 -- exact source binding, then connector grant, then caller's membership/queue.
 PERFORM snapshot_v1.ga4_scope_lock(t,sub,l.account);
 SELECT x.* INTO b FROM snapshot_v1.ga4_live_binding x WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account
 AND x.grant_generation=l.grant_generation AND x.binding_generation=l.binding_generation AND x.binding_sha256=l.binding_sha256 FOR SHARE;
 IF NOT FOUND OR NOT b.active THEN RETURN false; END IF;
 SELECT x.* INTO g FROM snapshot_v1.connector_grant x WHERE x.tenant_id=t AND x.subject=sub AND x.source='ga4_firebase'
 AND x.account=l.account AND x.generation=l.grant_generation FOR SHARE;
 IF NOT FOUND OR NOT g.active OR g.scope<>'property:read:sessions' THEN RETURN false; END IF;
 SELECT x.* INTO o FROM snapshot_v1.ga4_live_observation x JOIN snapshot_v1.ga4_live_ok ok
 ON (ok.tenant_id,ok.subject,ok.receipt_sha256)=(x.tenant_id,x.subject,x.receipt_sha256)
 WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account AND x.receipt_sha256=l.source_receipt_sha256
 AND x.grant_generation=l.grant_generation AND x.binding_generation=l.binding_generation AND x.binding_sha256=l.binding_sha256 AND ok.decision='OK';
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name=b.time_zone) THEN RETURN false; END IF;
 instant:=clock_timestamp();
 RETURN b.expires_at>instant AND g.expires_at>extract(epoch FROM instant)
 AND g.generation IS NOT DISTINCT FROM (SELECT max(x.generation) FROM snapshot_v1.connector_grant x
  WHERE x.tenant_id=t AND x.subject=sub AND x.source='ga4_firebase' AND x.account=l.account)
 AND b.binding_generation IS NOT DISTINCT FROM (SELECT max(x.binding_generation) FROM snapshot_v1.ga4_live_binding x
  WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account AND x.grant_generation=g.generation)
 AND o.as_of<=extract(epoch FROM instant) AND o.as_of>extract(epoch FROM instant)-172800
 AND o.day IS NOT DISTINCT FROM ((to_timestamp(o.as_of) AT TIME ZONE b.time_zone)::date-1);
 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.a14_review_aggregate_source(t text,sub text,jk text,gen bigint) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text:='A13'; l snapshot_v1.a13_ga4_lineage%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader','gm_hold_writer','role_attempt_runtime','gm_promotion_writer','gm_evidence_approver') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR sub IS DISTINCT FROM nullif(current_setting('smarton.aggregate_subject',true),'') THEN RETURN NULL; END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.draft_subject',sub,true); PERFORM set_config('smarton.draft_worker',l.worker_actor,true);
 IF NOT snapshot_v1.a14_review_ga4_current(t,sub,jk,l.worker_actor,gen,l.output_sha256) THEN RETURN NULL; END IF;
 IF NOT snapshot_v1.artifact_admitted(t,sub,jk,gen) THEN RETURN NULL; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk;
 IF NOT FOUND OR j.state<>'ACCEPTED' OR j.generation<>gen OR j.draft_sha256 IS DISTINCT FROM l.output_sha256 THEN RETURN NULL; END IF;
 SELECT * INTO d FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=l.artifact_receipt_id AND job_subject=sub AND job_key=jk
  AND generation=gen AND actor_role=role_value AND actor_id=j.producer AND kind='A13_attribution_evidence' AND provenance='AGENT_ARTIFACT' AND digest=l.output_sha256;
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR g.fixture_only OR g.role<>role_value OR g.worker_actor<>d.actor_id OR NOT g.inputs_reviewed OR g.version<>'w10-v1' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
 OR g.skill<>'marketing-attribution' OR g.skill_sha256<>'e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80'
 OR g.envelope_sha256<>'3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da' THEN RETURN NULL; END IF;
 IF NOT g.active OR NOT g.kill_switch_clear OR d.issued_at<=clock_timestamp()-interval '24 hours' THEN RETURN NULL; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=sub AND job_id=jk;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.output_sha256 IS DISTINCT FROM d.digest OR a.worker_actor<>d.actor_id
 OR a.lease_generation<>g.lease_generation OR a.authority_sha256<>g.authority_sha256 OR a.reservation_id<>g.reservation_id THEN RETURN NULL; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR p.authority_sha256<>a.authority_sha256 OR p.request_sha256<>a.request_sha256 OR p.model<>g.model THEN RETURN NULL; END IF;
 IF NOT p.active OR NOT snapshot_v1.artifact_actor_role(t,d.actor_id,role_value) THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u
 USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk AND x.request_sha256=a.request_sha256
 AND x.payload_sha256=p.payload_sha256 AND x.configuration_sha256=p.configuration_sha256
 AND u.reply_sha256=a.raw_reply_sha256 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd) THEN RETURN NULL; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=sub AND z.job_id=jk
 AND z.lease_generation=gen AND z.worker_actor=d.actor_id AND z.stage='PRECOMMIT' AND z.state='REVIEW_PENDING'
 AND z.request_sha256=a.request_sha256 AND z.output_sha256=d.digest)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=sub AND z.job_id=jk
 AND z.lease_generation=gen AND z.worker_actor=d.actor_id AND z.stage='FINISH' AND z.state='REVIEW_PENDING'
 AND z.request_sha256=a.request_sha256 AND z.output_sha256=d.digest) THEN RETURN NULL; END IF;
 SELECT r.* INTO verdict FROM snapshot_v1.artifact_receipt r WHERE r.tenant_id=t AND r.job_subject=sub AND r.job_key=jk AND r.generation=gen
  AND r.actor_id=j.reviewer AND r.actor_role='A15' AND r.kind='A15_exact_artifact_verdict' AND r.provenance='INDEPENDENT_VERDICT'
  AND r.target_id=d.receipt_id AND r.target_sha256=d.digest AND r.target_producer=d.actor_id AND r.verdict='PASS';
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=verdict.evidence_id AND job_subject=sub AND job_key=jk
  AND generation=gen AND actor_role='EVIDENCE' AND provenance='VERIFIED_TEST_EVIDENCE' AND target_id=d.receipt_id
  AND target_sha256=d.digest AND target_producer=d.actor_id AND actor_id NOT IN (d.actor_id,verdict.actor_id);
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF NOT snapshot_v1.artifact_actor_role(t,verdict.actor_id,'A15') OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE') THEN RETURN NULL; END IF;
 -- No derived A13 availability if GA4 lineage has been revoked or stale.
 IF role_value='A13' THEN
  PERFORM set_config('smarton.draft_subject',sub,true);PERFORM set_config('smarton.draft_worker',d.actor_id,true);
  IF NOT snapshot_v1.a14_review_ga4_current(t,sub,jk,d.actor_id,gen,d.digest) THEN RETURN NULL; END IF;
 END IF;
 SELECT * INTO o FROM snapshot_v1.ga4_live_observation WHERE tenant_id=t AND subject=sub AND receipt_sha256=l.source_receipt_sha256;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('schemaVersion',1,'kind','A13_validated_aggregates','metric','sessions','total',o.total,
 'propertyLocalDate',to_char(o.day,'YYYY-MM-DD'),'observedAtEpoch',o.as_of,'sourceReceiptSHA256',encode(l.source_receipt_sha256,'hex'),
 'sourceArtifactSHA256',d.digest,'independentVerdictSHA256',verdict.digest,'verifiedTestSHA256',proof.digest);

 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.a14_review_source_rows(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,producer_id text,content bytea,valid_until bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a14_history_approval%ROWTYPE;v snapshot_v1.a14_history_snapshot%ROWTYPE; x snapshot_v1.a14_history_approval%ROWTYPE;
 v2 snapshot_v1.a14_history_snapshot%ROWTYPE; h snapshot_v1.a14_aggregate_handoff%ROWTYPE; d snapshot_v1.a13_validated_aggregate%ROWTYPE;
 l snapshot_v1.a13_ga4_lineage%ROWTYPE; m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE;
 qq snapshot_v1.queue_grant%ROWTYPE; sr snapshot_v1.artifact_receipt%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 cg snapshot_v1.connector_grant%ROWTYPE; obs snapshot_v1.ga4_live_observation%ROWTYPE;
 p jsonb; n bigint; expiry bigint;
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader','gm_hold_writer','role_attempt_runtime','gm_promotion_writer','gm_evidence_approver')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR scope_gen IS NULL OR scope_gen<1 OR job_sha IS NULL OR job_sha !~ '^[a-f0-9]{64}$'
 OR NOT snapshot_v1.recovery_is_open()
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.review_subject',true),'') THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a14_history_subject',s,true);PERFORM set_config('smarton.aggregate_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership z WHERE z.tenant_id=t AND z.subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership z WHERE z.tenant_id=t AND z.subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A14' THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s,340101));
 SELECT * INTO a FROM snapshot_v1.a14_history_approval z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.generation=g AND z.kind='campaign_receipts';
 IF NOT FOUND OR (a.worker_actor,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,'openai'::text) THEN RETURN; END IF;
 SELECT * INTO x FROM snapshot_v1.a14_history_approval z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.generation=g AND z.kind='experiment_definitions';
 IF NOT FOUND OR (x.worker_actor,x.scope_grant_id,x.scope_generation,x.job_sha256,x.provider) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,'openai'::text) THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.a14_history_revocation z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_id IN (a.receipt_id,x.receipt_id)) THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.a14_history_snapshot z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_id=a.receipt_id;
 IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>a.normalized_sha256 THEN RETURN; END IF;
 SELECT * INTO v2 FROM snapshot_v1.a14_history_snapshot z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_id=x.receipt_id;
 IF NOT FOUND OR v2.kind<>x.kind OR v2.normalized_sha256<>x.normalized_sha256 OR encode(sha256(v2.content),'hex')<>x.normalized_sha256 THEN RETURN; END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));
 IF least(a.consent_until,x.consent_until)<=n OR NOT snapshot_v1.a14_history_linked(v.content,v2.content,n) THEN RETURN; END IF;
 SELECT * INTO h FROM snapshot_v1.a14_aggregate_handoff z WHERE z.tenant_id=t AND z.subject=s AND z.target_job=j AND z.worker_actor=w;
 IF NOT FOUND OR h.expires_at<=clock_timestamp() THEN RETURN; END IF;
 p:=snapshot_v1.a14_review_aggregate_source(t,s,h.source_job,h.source_generation);
 IF p IS NULL THEN RETURN; END IF;
 SELECT * INTO d FROM snapshot_v1.a13_validated_aggregate z WHERE z.tenant_id=t AND z.subject=s AND z.source_job=h.source_job AND z.source_generation=h.source_generation AND z.digest=h.digest;
 IF NOT FOUND OR d.payload IS DISTINCT FROM p OR encode(sha256(convert_to(d.payload::text,'UTF8')),'hex')<>h.digest THEN RETURN; END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=h.source_job AND z.lease_generation=h.source_generation;
 IF NOT FOUND OR l.output_sha256 IS DISTINCT FROM p->>'sourceArtifactSHA256' THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job z WHERE z.tenant_id=t AND z.subject=s AND z.request_key=h.source_job FOR SHARE;
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>h.source_generation OR q.producer<>l.worker_actor THEN RETURN; END IF;
 SELECT * INTO qq FROM snapshot_v1.queue_grant z WHERE z.tenant_id=t AND z.subject=s FOR SHARE;
 IF NOT FOUND OR NOT qq.active THEN RETURN; END IF;
 SELECT * INTO sr FROM snapshot_v1.artifact_receipt z WHERE z.tenant_id=t AND z.receipt_id=l.artifact_receipt_id AND z.job_subject=s AND z.job_key=h.source_job AND z.generation=h.source_generation;
 IF NOT FOUND OR sr.digest<>l.output_sha256 OR sr.actor_id<>l.worker_actor THEN RETURN; END IF;
 -- The nested actual 026 lineage helper already took the exact GA4 advisory
 -- and row locks; compute the earliest material freshness/consent deadline.
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding z WHERE z.tenant_id=t AND z.subject=s AND z.account=l.account AND z.grant_generation=l.grant_generation AND z.binding_generation=l.binding_generation AND z.binding_sha256=l.binding_sha256 FOR SHARE;
 IF NOT FOUND OR NOT b.active THEN RETURN; END IF;
 SELECT * INTO cg FROM snapshot_v1.connector_grant z WHERE z.tenant_id=t AND z.subject=s AND z.source='ga4_firebase' AND z.account=l.account AND z.generation=l.grant_generation FOR SHARE;
 IF NOT FOUND OR NOT cg.active THEN RETURN; END IF;
 SELECT * INTO obs FROM snapshot_v1.ga4_live_observation z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_sha256=l.source_receipt_sha256;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job z WHERE z.tenant_id=t AND z.subject=s AND z.request_key=j AND z.predecessor=h.source_job FOR SHARE) THEN RETURN; END IF;
 expiry:=least(a.consent_until,x.consent_until,floor(extract(epoch FROM h.expires_at))::bigint,
 floor(extract(epoch FROM q.deadline))::bigint,floor(extract(epoch FROM qq.expires_at))::bigint,
 floor(extract(epoch FROM sr.issued_at+interval '24 hours'))::bigint,
 floor(extract(epoch FROM b.expires_at))::bigint,cg.expires_at,obs.as_of+172800);
 IF expiry<=extract(epoch FROM clock_timestamp()) OR h.digest IN (a.normalized_sha256,x.normalized_sha256) OR a.normalized_sha256=x.normalized_sha256 THEN RETURN; END IF;
 RETURN QUERY SELECT a.kind,a.receipt_id,a.normalized_sha256,NULL::text,v.content,expiry
 UNION ALL SELECT x.kind,x.receipt_id,x.normalized_sha256,NULL::text,v2.content,expiry
 UNION ALL SELECT 'A13_validated_aggregates'::text,'a13-aggregate-'||h.digest,h.digest,l.worker_actor::text,convert_to(p::text,'UTF8'),expiry;
 END;$fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.review_a02_a14_rows(t text,s text,j text,g bigint,k text,parent_id text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,content bytea,valid_until bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; p snapshot_v1.artifact_receipt%ROWTYPE; r snapshot_v1.role_attempt_grant%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; prov snapshot_v1.production_provider_approval%ROWTYPE; exp bigint; role_value text; n bigint;
 BEGIN
 IF session_user NOT IN ('a02a14_review_reader','gm_readiness_reader','gm_input_reader','gm_hold_writer','role_attempt_runtime','gm_promotion_writer','gm_evidence_approver')
 OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS NULL OR s IS DISTINCT FROM nullif(current_setting('smarton.review_subject',true),'')
 OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$' OR g IS NULL OR g NOT BETWEEN 1 AND 2
 OR parent_id IS NULL OR parent_id !~ '^draft-[a-f0-9]{64}$'
 OR k NOT IN ('A02_market_matrix','A14_performance_report') OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 role_value:=split_part(k,'_',1);
 IF NOT snapshot_v1.artifact_admitted(t,s,j,g) THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.state NOT IN ('REVIEW_PENDING','ACCEPTED') OR q.generation<>g THEN RETURN; END IF;
 SELECT x.* INTO p FROM snapshot_v1.artifact_receipt x WHERE x.tenant_id=t AND x.job_subject=s AND x.job_key=j AND x.generation=g AND x.receipt_id=parent_id;
 IF NOT FOUND OR p.kind<>k OR p.provenance<>'AGENT_ARTIFACT' OR p.actor_role<>role_value OR p.actor_id<>q.producer
 OR p.digest IS DISTINCT FROM q.draft_sha256 OR p.issued_at<=clock_timestamp()-interval '24 hours'
 OR NOT snapshot_v1.artifact_actor_role(t,p.actor_id,role_value) THEN RETURN; END IF;
 SELECT * INTO r FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=s AND job_id=j AND lease_generation=g FOR SHARE;
 IF NOT FOUND OR r.role<>role_value OR r.worker_actor<>p.actor_id OR r.fixture_only OR NOT r.active OR NOT r.kill_switch_clear OR NOT r.inputs_reviewed
 OR r.version<>'w10-v1' OR r.policy_version<>'role-artifact-v2' OR r.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
 OR (role_value='A02' AND (r.skill<>'marketing-customer-research' OR r.skill_sha256<>'afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0' OR r.envelope_sha256<>'d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c'))
 OR (role_value='A14' AND (r.skill<>'marketing-analytics' OR r.skill_sha256<>'2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7' OR r.envelope_sha256<>'ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169')) THEN RETURN; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=s AND job_id=j;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.output_sha256<>p.digest OR a.lease_generation<>g OR a.worker_actor<>p.actor_id OR a.authority_sha256<>r.authority_sha256 OR a.reservation_id<>r.reservation_id THEN RETURN; END IF;
 SELECT * INTO prov FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=s AND job_id=j AND lease_generation=g FOR SHARE;
 IF NOT FOUND OR NOT prov.active OR prov.authority_sha256<>a.authority_sha256 OR prov.request_sha256<>a.request_sha256 OR prov.model<>r.model THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.request_sha256=a.request_sha256 AND x.payload_sha256=prov.payload_sha256 AND x.configuration_sha256=prov.configuration_sha256 AND u.reply_sha256=a.raw_reply_sha256 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd) THEN RETURN; END IF;
 IF (SELECT count(DISTINCT stage) FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.lease_generation=g AND z.worker_actor=p.actor_id AND z.stage IN ('PRECOMMIT','FINISH') AND z.state='REVIEW_PENDING' AND z.request_sha256=a.request_sha256 AND z.output_sha256=p.digest)<>2 THEN RETURN; END IF;
 IF role_value='A02' THEN
  exp:=snapshot_v1.a02_review_sources_current(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256);
  IF exp IS NULL THEN RETURN; END IF;
  SELECT count(*) INTO n FROM snapshot_v1.a02_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.artifact_receipt_id=parent_id;
  IF n<>3 OR (SELECT count(DISTINCT x.source_sha256) FROM snapshot_v1.a02_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g)<>3 THEN RETURN; END IF;
  IF EXISTS(SELECT 1 FROM snapshot_v1.a02_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND
    NOT (EXISTS(SELECT 1 FROM snapshot_v1.a02_source_approval y WHERE (y.tenant_id,y.subject,y.job_id,y.generation,y.kind,y.receipt_id,y.normalized_sha256)=(t,s,j,g,x.source_kind,x.source_receipt_id,x.source_sha256))
      OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_derived_consent y WHERE (y.tenant_id,y.subject,y.target_job,y.target_generation,y.derived_id,y.digest)=(t,s,j,g,x.source_receipt_id,x.source_sha256) AND x.source_kind='A01_public_competitor_profile'))) THEN RETURN; END IF;
  RETURN QUERY SELECT x.source_kind,x.source_receipt_id,x.source_sha256,
    CASE WHEN x.source_kind='A01_public_competitor_profile' THEN d.content ELSE z.content END,exp
    FROM snapshot_v1.a02_output_source x LEFT JOIN snapshot_v1.a01_public_derived d ON (d.tenant_id,d.subject,d.derived_id)=(x.tenant_id,x.subject,x.derived_receipt_id)
    LEFT JOIN snapshot_v1.a02_source_snapshot z ON (z.tenant_id,z.subject,z.receipt_id)=(x.tenant_id,x.subject,x.intake_receipt_id)
    WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g;
 ELSE
  exp:=snapshot_v1.a14_review_sources_current(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256);
  IF exp IS NULL THEN RETURN; END IF;
  IF (SELECT count(*) FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.artifact_receipt_id=parent_id)<>3
  OR (SELECT count(DISTINCT x.source_sha256) FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g)<>3
  OR EXISTS(SELECT 1 FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g
    AND NOT EXISTS(SELECT 1 FROM snapshot_v1.a14_review_source_rows(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256) z WHERE (z.source_kind,z.receipt_id,z.digest)=(x.source_kind,x.source_receipt_id,x.source_sha256))) THEN RETURN; END IF;
  RETURN QUERY SELECT z.source_kind,z.receipt_id,z.digest,z.content,exp
    FROM snapshot_v1.a14_review_source_rows(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256) z;
 END IF;
 END;$fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_a02_a14_handoff_current(t text,s text,jk text,k text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h record;
 BEGIN
 IF session_user NOT IN ('gm_readiness_reader','gm_input_reader','gm_hold_writer','role_attempt_runtime','gm_promotion_writer','gm_evidence_approver') OR k NOT IN ('A02_market_matrix','A14_performance_report')
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.gm_subject',true),'') THEN RETURN false; END IF;
 SELECT * INTO h FROM snapshot_v1.gm_evidence_handoff WHERE tenant_id=t AND subject=s AND job_id=jk AND kind=k;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM set_config('smarton.review_subject',s,true);
 RETURN snapshot_v1.a02_a14_accepted_current(t,s,h.source_job,h.source_generation,k,h.receipt_id);
 END;$fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_handoff_status(t text,sub text,jk text,k text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h snapshot_v1.gm_evidence_handoff%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text;
 BEGIN
 IF session_user NOT IN ('gm_readiness_reader','gm_input_reader','gm_hold_writer','gm_evidence_approver') THEN RETURN 'MISSING'; END IF;
 SELECT * INTO h FROM snapshot_v1.gm_evidence_handoff WHERE tenant_id=t AND subject=sub AND job_id=jk AND kind=k;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 role_value:=split_part(k,'_',1);
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=h.source_job AND lease_generation=h.source_generation FOR SHARE;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=h.source_job AND lease_generation=h.source_generation FOR SHARE;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=h.source_job FOR SHARE;
 IF NOT FOUND OR j.state<>'ACCEPTED' OR j.generation<>h.source_generation OR j.draft_sha256 IS DISTINCT FROM h.output_sha256 THEN RETURN 'MISSING'; END IF;
 SELECT * INTO d FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=h.receipt_id AND job_subject=sub AND job_key=h.source_job
  AND generation=h.source_generation AND actor_role=role_value AND actor_id=j.producer AND kind=k AND provenance='AGENT_ARTIFACT' AND digest=h.output_sha256;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 IF g.fixture_only OR g.role<>role_value OR g.worker_actor<>d.actor_id OR NOT g.inputs_reviewed OR g.version<>'w10-v1' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
  OR NOT ((role_value='A01' AND g.skill='marketing-competitor-profiling' AND g.skill_sha256='29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2' AND g.envelope_sha256='e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853') OR
 (role_value='A02' AND g.skill='marketing-customer-research' AND g.skill_sha256='afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0' AND g.envelope_sha256='d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c') OR
 (role_value='A13' AND g.skill='marketing-attribution' AND g.skill_sha256='e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80' AND g.envelope_sha256='3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da') OR
 (role_value='A14' AND g.skill='marketing-analytics' AND g.skill_sha256='2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7' AND g.envelope_sha256='ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169')) THEN RETURN 'MISSING'; END IF;
 IF NOT g.active OR NOT g.kill_switch_clear OR d.issued_at<=clock_timestamp()-interval '24 hours' THEN RETURN 'EXPIRED'; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=sub AND job_id=h.source_job;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.output_sha256 IS DISTINCT FROM d.digest OR a.worker_actor<>d.actor_id
 OR a.lease_generation<>g.lease_generation OR a.authority_sha256<>g.authority_sha256 OR a.reservation_id<>g.reservation_id THEN RETURN 'MISSING'; END IF;
 IF p.authority_sha256<>a.authority_sha256 OR p.request_sha256<>a.request_sha256 OR p.model<>g.model THEN RETURN 'MISSING'; END IF;
 IF NOT p.active OR NOT snapshot_v1.artifact_actor_role(t,d.actor_id,role_value) THEN RETURN 'EXPIRED'; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u
 USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=h.source_job AND x.request_sha256=a.request_sha256
 AND x.payload_sha256=p.payload_sha256 AND x.configuration_sha256=p.configuration_sha256
 AND u.reply_sha256=a.raw_reply_sha256 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd) THEN RETURN 'MISSING'; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=sub AND z.job_id=h.source_job
 AND z.lease_generation=h.source_generation AND z.worker_actor=d.actor_id AND z.stage='PRECOMMIT' AND z.state='REVIEW_PENDING'
 AND z.request_sha256=a.request_sha256 AND z.output_sha256=d.digest)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=sub AND z.job_id=h.source_job
 AND z.lease_generation=h.source_generation AND z.worker_actor=d.actor_id AND z.stage='FINISH' AND z.state='REVIEW_PENDING'
 AND z.request_sha256=a.request_sha256 AND z.output_sha256=d.digest) THEN RETURN 'MISSING'; END IF;
 SELECT r.* INTO verdict FROM snapshot_v1.artifact_receipt r WHERE r.tenant_id=t AND r.job_subject=sub AND r.job_key=h.source_job AND r.generation=h.source_generation
  AND r.actor_id=j.reviewer AND r.actor_role='A15' AND r.kind='A15_exact_artifact_verdict' AND r.provenance='INDEPENDENT_VERDICT'
  AND r.target_id=d.receipt_id AND r.target_sha256=d.digest AND r.target_producer=d.actor_id AND r.verdict='PASS';
 IF NOT FOUND OR verdict.actor_id=d.actor_id THEN RETURN 'MISSING'; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=verdict.evidence_id AND job_subject=sub AND job_key=h.source_job
  AND generation=h.source_generation AND actor_role='EVIDENCE' AND provenance='VERIFIED_TEST_EVIDENCE' AND target_id=d.receipt_id
  AND target_sha256=d.digest AND target_producer=d.actor_id AND actor_id NOT IN (d.actor_id,verdict.actor_id);
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 IF NOT snapshot_v1.artifact_actor_role(t,verdict.actor_id,'A15') OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE') THEN RETURN 'EXPIRED'; END IF;
 -- No derived A13 availability if GA4 lineage has been revoked or stale.
 IF role_value='A13' THEN
  PERFORM set_config('smarton.draft_subject',sub,true);PERFORM set_config('smarton.draft_worker',d.actor_id,true);
  IF NOT snapshot_v1.a13_derived_source_lineage_current(t,sub,h.source_job,d.actor_id,h.source_generation,d.digest) THEN RETURN 'EXPIRED'; END IF;
 END IF;
 -- Mandatory independent current-source evidence: no legacy acceptance or historical synthetic role shortcut.
 IF role_value IN ('A01','A02','A14') THEN
   PERFORM set_config('smarton.review_subject',sub,true);
   IF role_value='A01' AND NOT EXISTS(SELECT 1 FROM snapshot_v1.a02a14_review_a01_source(t,sub,h.source_job,h.source_generation,h.receipt_id))
      THEN RETURN 'EXPIRED'; END IF;
   IF role_value IN ('A02','A14') AND NOT snapshot_v1.gm_a02_a14_handoff_current(t,sub,jk,k)
      THEN RETURN 'EXPIRED'; END IF;
 END IF;
 RETURN 'READY';
 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_worker_handoff_status(t text,sub text,jk text,k text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h snapshot_v1.gm_evidence_handoff%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text;
 BEGIN
 IF session_user NOT IN ('role_attempt_runtime','gm_promotion_writer') THEN RETURN 'MISSING'; END IF;
 SELECT * INTO h FROM snapshot_v1.gm_evidence_handoff WHERE tenant_id=t AND subject=sub AND job_id=jk AND kind=k;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 role_value:=split_part(k,'_',1);
 SELECT * INTO g FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=h.source_job AND lease_generation=h.source_generation FOR SHARE;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=h.source_job AND lease_generation=h.source_generation FOR SHARE;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=h.source_job FOR SHARE;
 IF NOT FOUND OR j.state<>'ACCEPTED' OR j.generation<>h.source_generation OR j.draft_sha256 IS DISTINCT FROM h.output_sha256 THEN RETURN 'MISSING'; END IF;
 SELECT * INTO d FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=h.receipt_id AND job_subject=sub AND job_key=h.source_job
  AND generation=h.source_generation AND actor_role=role_value AND actor_id=j.producer AND kind=k AND provenance='AGENT_ARTIFACT' AND digest=h.output_sha256;
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 IF g.fixture_only OR g.role<>role_value OR g.worker_actor<>d.actor_id OR NOT g.inputs_reviewed OR g.version<>'w10-v1' OR g.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
  OR NOT ((role_value='A01' AND g.skill='marketing-competitor-profiling' AND g.skill_sha256='29a785da19c30370bc92b130dfd34d4ecad9e7179d3cc273397f27748f9bd0f2' AND g.envelope_sha256='e1db9917571e6bc312e05cd02a44ff1c329bbcae1682def73aa69392ec136853') OR
 (role_value='A02' AND g.skill='marketing-customer-research' AND g.skill_sha256='afdf15204775c7c39ada0bfc6807b9f65d93b88c955a11a15765c3563b3eb8c0' AND g.envelope_sha256='d8d492684333b4df3c2b14c4e45ca4c5d0c0146dbd5a66cacb3786158b78df3c') OR
 (role_value='A13' AND g.skill='marketing-attribution' AND g.skill_sha256='e03faf68887e6758a2affd8d1ddf7562a0f93053f5abbb40cb9dc86436d15e80' AND g.envelope_sha256='3005fec3f095017f181c6c244e1e560ecd14ffb12d923114478706600a9709da') OR
 (role_value='A14' AND g.skill='marketing-analytics' AND g.skill_sha256='2016d068fcaed52bb876eacee72cbc0fba91b72d4832fc51e50d229175a1a7c7' AND g.envelope_sha256='ce0d8ce9f5d2fe81658804841b18348b920227a9c5ef290122373501d1a3d169')) THEN RETURN 'MISSING'; END IF;
 IF NOT g.active OR NOT g.kill_switch_clear OR d.issued_at<=clock_timestamp()-interval '24 hours' THEN RETURN 'EXPIRED'; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=sub AND job_id=h.source_job;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.output_sha256 IS DISTINCT FROM d.digest OR a.worker_actor<>d.actor_id
 OR a.lease_generation<>g.lease_generation OR a.authority_sha256<>g.authority_sha256 OR a.reservation_id<>g.reservation_id THEN RETURN 'MISSING'; END IF;
 IF p.authority_sha256<>a.authority_sha256 OR p.request_sha256<>a.request_sha256 OR p.model<>g.model THEN RETURN 'MISSING'; END IF;
 IF NOT p.active OR NOT snapshot_v1.artifact_actor_role(t,d.actor_id,role_value) THEN RETURN 'EXPIRED'; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u
 USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=h.source_job AND x.request_sha256=a.request_sha256
 AND x.payload_sha256=p.payload_sha256 AND x.configuration_sha256=p.configuration_sha256
 AND u.reply_sha256=a.raw_reply_sha256 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd) THEN RETURN 'MISSING'; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=sub AND z.job_id=h.source_job
 AND z.lease_generation=h.source_generation AND z.worker_actor=d.actor_id AND z.stage='PRECOMMIT' AND z.state='REVIEW_PENDING'
 AND z.request_sha256=a.request_sha256 AND z.output_sha256=d.digest)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=sub AND z.job_id=h.source_job
 AND z.lease_generation=h.source_generation AND z.worker_actor=d.actor_id AND z.stage='FINISH' AND z.state='REVIEW_PENDING'
 AND z.request_sha256=a.request_sha256 AND z.output_sha256=d.digest) THEN RETURN 'MISSING'; END IF;
 SELECT r.* INTO verdict FROM snapshot_v1.artifact_receipt r WHERE r.tenant_id=t AND r.job_subject=sub AND r.job_key=h.source_job AND r.generation=h.source_generation
  AND r.actor_id=j.reviewer AND r.actor_role='A15' AND r.kind='A15_exact_artifact_verdict' AND r.provenance='INDEPENDENT_VERDICT'
  AND r.target_id=d.receipt_id AND r.target_sha256=d.digest AND r.target_producer=d.actor_id AND r.verdict='PASS';
 IF NOT FOUND OR verdict.actor_id=d.actor_id THEN RETURN 'MISSING'; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND receipt_id=verdict.evidence_id AND job_subject=sub AND job_key=h.source_job
  AND generation=h.source_generation AND actor_role='EVIDENCE' AND provenance='VERIFIED_TEST_EVIDENCE' AND target_id=d.receipt_id
  AND target_sha256=d.digest AND target_producer=d.actor_id AND actor_id NOT IN (d.actor_id,verdict.actor_id);
 IF NOT FOUND THEN RETURN 'MISSING'; END IF;
 IF NOT snapshot_v1.artifact_actor_role(t,verdict.actor_id,'A15') OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE') THEN RETURN 'EXPIRED'; END IF;
 -- No derived A13 availability if GA4 lineage has been revoked or stale.
 IF role_value='A13' THEN
  PERFORM set_config('smarton.draft_subject',sub,true);PERFORM set_config('smarton.draft_worker',d.actor_id,true);
  IF NOT snapshot_v1.gm_worker_a13_lineage_current(t,sub,h.source_job,d.actor_id,h.source_generation,d.digest) THEN RETURN 'EXPIRED'; END IF;
 END IF;
 -- Mandatory independent current-source evidence: no legacy acceptance or historical synthetic role shortcut.
 IF role_value IN ('A01','A02','A14') THEN
   PERFORM set_config('smarton.review_subject',sub,true);
   IF role_value='A01' AND NOT EXISTS(SELECT 1 FROM snapshot_v1.a02a14_review_a01_source(t,sub,h.source_job,h.source_generation,h.receipt_id))
      THEN RETURN 'EXPIRED'; END IF;
   IF role_value IN ('A02','A14') AND NOT snapshot_v1.gm_a02_a14_handoff_current(t,sub,jk,k)
      THEN RETURN 'EXPIRED'; END IF;
 END IF;
 RETURN 'READY';
 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.a13_derived_source_lineage_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('gm_readiness_reader','a14_aggregate_approver','a14_aggregate_reader','gm_input_reader','gm_hold_writer','gm_evidence_approver')
 OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS NULL OR sub IS DISTINCT FROM nullif(current_setting('smarton.draft_subject',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.draft_worker',true),'')
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR gen IS NULL OR gen NOT BETWEEN 1 AND 2
 OR digest IS NULL OR digest !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 SELECT x.* INTO l FROM snapshot_v1.a13_ga4_lineage x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk
 AND x.lease_generation=gen AND x.worker_actor=worker AND x.output_sha256=digest;
 IF NOT FOUND THEN RETURN false; END IF;
 -- Same replacement insertion advisory lock as 015/022. Lock order:
 -- exact source binding, then connector grant, then caller's membership/queue.
 PERFORM snapshot_v1.ga4_scope_lock(t,sub,l.account);
 SELECT x.* INTO b FROM snapshot_v1.ga4_live_binding x WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account
 AND x.grant_generation=l.grant_generation AND x.binding_generation=l.binding_generation AND x.binding_sha256=l.binding_sha256 FOR SHARE;
 IF NOT FOUND OR NOT b.active THEN RETURN false; END IF;
 SELECT x.* INTO g FROM snapshot_v1.connector_grant x WHERE x.tenant_id=t AND x.subject=sub AND x.source='ga4_firebase'
 AND x.account=l.account AND x.generation=l.grant_generation FOR SHARE;
 IF NOT FOUND OR NOT g.active OR g.scope<>'property:read:sessions' THEN RETURN false; END IF;
 SELECT x.* INTO o FROM snapshot_v1.ga4_live_observation x JOIN snapshot_v1.ga4_live_ok ok
 ON (ok.tenant_id,ok.subject,ok.receipt_sha256)=(x.tenant_id,x.subject,x.receipt_sha256)
 WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account AND x.receipt_sha256=l.source_receipt_sha256
 AND x.grant_generation=l.grant_generation AND x.binding_generation=l.binding_generation AND x.binding_sha256=l.binding_sha256 AND ok.decision='OK';
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name=b.time_zone) THEN RETURN false; END IF;
 instant:=clock_timestamp();
 RETURN b.expires_at>instant AND g.expires_at>extract(epoch FROM instant)
 AND g.generation IS NOT DISTINCT FROM (SELECT max(x.generation) FROM snapshot_v1.connector_grant x
  WHERE x.tenant_id=t AND x.subject=sub AND x.source='ga4_firebase' AND x.account=l.account)
 AND b.binding_generation IS NOT DISTINCT FROM (SELECT max(x.binding_generation) FROM snapshot_v1.ga4_live_binding x
  WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account AND x.grant_generation=g.generation)
 AND o.as_of<=extract(epoch FROM instant) AND o.as_of>extract(epoch FROM instant)-172800
 AND o.day IS NOT DISTINCT FROM ((to_timestamp(o.as_of) AT TIME ZONE b.time_zone)::date-1);
 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.seal_gm_evidence(t text,sub text,jk text,approved_sha256 text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE actual text; b snapshot_v1.gm_evidence_bundle%ROWTYPE; k text;
 BEGIN
 IF session_user<>'gm_evidence_approver' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS DISTINCT FROM nullif(current_setting('smarton.gm_subject',true),'') OR approved_sha256 !~ '^[a-f0-9]{64}$' THEN RETURN false; END IF;
 actual:=snapshot_v1.gm_bundle_digest(t,sub,jk);
 IF actual IS NULL OR actual IS DISTINCT FROM approved_sha256 THEN RETURN false; END IF;
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=t AND subject=sub AND job_id=jk FOR SHARE;
 IF NOT FOUND OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<=clock_timestamp()
 OR profile_v1.gm_pinned_status(t,'brand',b.brand_version,b.brand_sha256)<>'READY'
 OR profile_v1.gm_pinned_status(t,'goal',b.goal_version,b.goal_sha256)<>'READY' THEN RETURN false; END IF;
 PERFORM set_config('smarton.review_subject',sub,true);
 FOREACH k IN ARRAY ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report'] LOOP
   IF snapshot_v1.gm_handoff_status(t,sub,jk,k)<>'READY' THEN RETURN false; END IF;
 END LOOP;
 INSERT INTO snapshot_v1.gm_evidence_seal(tenant_id,subject,job_id,bundle_sha256) VALUES(t,sub,jk,actual)
 ON CONFLICT DO NOTHING;
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.gm_evidence_seal s WHERE s.tenant_id=t AND s.subject=sub AND s.job_id=jk AND s.bundle_sha256=actual);
 END; $fn$;
DO $pin$ DECLARE p record; BEGIN
 FOR p IN SELECT * FROM (VALUES
 ('snapshot_v1.a02a14_review_a01_bind(text,text)','a771141ef48cf763bc51c9a95b4a31142d396d8d0d6b5431db2362fa8f046013'),
 ('snapshot_v1.a02_review_sources_current(text,text,text,text,bigint,text,bigint,text)','276cddbf494d2133d273e821746093a5056fc2244cd542e1c4d919e85d6e039e'),
 ('snapshot_v1.a14_review_ga4_current(text,text,text,text,bigint,text)','3151d63e59cebf07fea0c89d01462fe1d58d5b31764c5c4dd5509a1cacfba6df'),
 ('snapshot_v1.a14_review_aggregate_source(text,text,text,bigint)','25791a8b728de42081e6cd5648a92ce560166c5a98b87874c00a9d460d76ae77'),
 ('snapshot_v1.a14_review_source_rows(text,text,text,text,bigint,text,bigint,text)','eaadbfa52add4e3ec065514c3b45bdd9fbfae3035b565a28418380191b702b66'),
 ('snapshot_v1.review_a02_a14_rows(text,text,text,bigint,text,text)','891c72eb0625731d4e6af58c3112106cf44fe124370046064e67a59dd80f2b72'),
 ('snapshot_v1.gm_a02_a14_handoff_current(text,text,text,text)','72f43e1de54a12e5a717587be8719e00ba650b7828418eb1aeb556126fbc836a'),
 ('snapshot_v1.gm_handoff_status(text,text,text,text)','d73a737992aa57233e213edc42192dabdbef85d5bfa427a131e923ddbb36ef7f'),
 ('snapshot_v1.gm_worker_handoff_status(text,text,text,text)','d81423ccfdda382961bfd57dab692ca6fc4c7f34feaa524033a056e469851b6f'),
 ('snapshot_v1.a13_derived_source_lineage_current(text,text,text,text,bigint,text)','b5a567192de343bc08e8391497f26cefd0a4b361e0b24cd83837f36a72e2cf80'),
 ('profile_v1.gm_pinned_status(text,text,bigint,text)','51296a80f845091c9f48c13f34e8ef0469c5ab89741cd9f96a50ce135b592d23'),
 ('snapshot_v1.seal_gm_evidence(text,text,text,text)','c08658301d2a7a120e6a87274c5da9d6adff94ca716e3393a611a5ac9f6d9995')
 ) AS expected(signature,sha) LOOP
 IF NOT EXISTS(SELECT 1 FROM pg_proc x WHERE x.oid=to_regprocedure(p.signature)
 AND encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=p.sha
 AND pg_get_userbyid(x.proowner)=CASE WHEN p.signature LIKE 'profile_v1.%' THEN 'profile_owner' ELSE 'snapshot_owner' END)
 THEN RAISE EXCEPTION '048 final drift: %',p.signature; END IF;
 END LOOP;
END $pin$;

REVOKE ALL ON FUNCTION snapshot_v1.a02a14_review_a01_bind(text,text), snapshot_v1.a02_review_sources_current(text,text,text,text,bigint,text,bigint,text), snapshot_v1.a14_review_ga4_current(text,text,text,text,bigint,text), snapshot_v1.a14_review_aggregate_source(text,text,text,bigint), snapshot_v1.a14_review_source_rows(text,text,text,text,bigint,text,bigint,text), snapshot_v1.review_a02_a14_rows(text,text,text,bigint,text,text), snapshot_v1.gm_a02_a14_handoff_current(text,text,text,text), snapshot_v1.gm_handoff_status(text,text,text,text), snapshot_v1.gm_worker_handoff_status(text,text,text,text), snapshot_v1.a13_derived_source_lineage_current(text,text,text,text,bigint,text), snapshot_v1.seal_gm_evidence(text,text,text,text) FROM PUBLIC;
RESET ROLE;
COMMIT;
