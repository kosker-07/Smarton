-- 067 after exact 051/054/059; only sanitized current customer projection.
BEGIN;SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $pin$ DECLARE p record; BEGIN
 FOR p IN SELECT * FROM (VALUES
 ('profile_v1.gm_final_gm_pinned_status(text,text,bigint,text)','4fc1a794151e45bc85728d97852bcfc6df7451e736e9736ed479ee8dc5b2f8e9'),
('profile_v1.gm_final_payload(text,text,bigint,text)','d92620abda07f29627830d2a1fea1fcec40a90ec2cfbf1c21204a975ec8add73'),
('snapshot_v1.gm_final_a02a14_review_a01_bind(text,text)','7c312714de21f8a904d91ee40765c20ad6cd5e7a5c6ee580c52ac64c3e3cf65c'),
('snapshot_v1.gm_final_a02_review_sources_current(text,text,text,text,bigint,text,bigint,text)','5d4e4392fef679a1c4bd69ea08fb0e80d05421763009cc89b9849e0303258d5a'),
('snapshot_v1.gm_final_a14_review_ga4_current(text,text,text,text,bigint,text)','8f12db49b7fc51824cc1b8ee49516cbcb376359de7531328cc18bdd3f9fd7868'),
('snapshot_v1.gm_final_a14_review_aggregate_source(text,text,text,bigint)','a0cb5b99d5c7e0d4643e368e162eee0a775a2060dbd9ce0d815e9ac9c1af2c44'),
('snapshot_v1.gm_final_a14_review_source_rows(text,text,text,text,bigint,text,bigint,text)','54b37e32ae00d0820c7f74866b879ff4ff055082892492e402c5b5379b339be4'),
('snapshot_v1.gm_final_review_a02_a14_rows(text,text,text,bigint,text,text)','ad33b69be54fdf36b6d6c96ece130b6d4c4ba70d4b74cf86039a835a6a0b968b'),
('snapshot_v1.gm_final_gm_a02_a14_handoff_current(text,text,text,text)','f64fc842e62b7ff8485371bfd760424f6ecd94a587fba67547f680db8bce3dc1'),
('snapshot_v1.gm_final_a13_derived_source_lineage_current(text,text,text,text,bigint,text)','8f12db49b7fc51824cc1b8ee49516cbcb376359de7531328cc18bdd3f9fd7868'),
('snapshot_v1.gm_final_gm_handoff_status(text,text,text,text)','f86676bf17e5b71b160c17c240302eb60beaf49a0040276ecb7329ac8e1107c6'),
('snapshot_v1.gm_final_gm_worker_bundle_digest(text,text,text)','09e12c7b734083839c86cc430c69ffaac0432217c294ea326cd50aeb20d0e7d7'),
('snapshot_v1.gm_final_source_rows(text,text,text,bigint,text)','b7ba337182895604c672af31978a42330735497c219529e28727b537f65892f4')
 ) AS expected(signature,sha) LOOP
 IF NOT EXISTS(SELECT 1 FROM pg_proc x WHERE x.oid=to_regprocedure(p.signature) AND encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=p.sha
 AND pg_get_userbyid(x.proowner)=CASE WHEN p.signature LIKE 'profile_v1.%' THEN 'profile_owner' ELSE 'snapshot_owner' END)
 THEN RAISE EXCEPTION '067 exact prior059 drift: %',p.signature; END IF;
 END LOOP;
 END $pin$;
DO $pol$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['gm_hold_approval','gm_hold_binding','gm_evidence_bundle','gm_evidence_handoff','gm_evidence_seal','gm_output_source'] LOOP
  EXECUTE format($q$CREATE POLICY gm_draft_content_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner
   USING(session_user IN ('gm_customer_draft_writer','gm_customer_draft_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),''))$q$,tab);
 IF tab IN ('gm_hold_approval','gm_evidence_bundle') THEN
  EXECUTE format($q$CREATE POLICY gm_draft_content_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner
   USING(session_user IN ('gm_customer_draft_writer','gm_customer_draft_reader') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.gm_subject',true),'')) WITH CHECK(false)$q$,tab);
 END IF;END LOOP;
END $pol$;
CREATE POLICY gm_draft_content_owner_read ON snapshot_v1.owner_monthly_spend_policy FOR SELECT TO snapshot_owner USING(session_user IN ('gm_customer_draft_writer','gm_customer_draft_reader'));
CREATE POLICY gm_draft_content_owner_lock ON snapshot_v1.owner_monthly_spend_policy FOR UPDATE TO snapshot_owner USING(session_user IN ('gm_customer_draft_writer','gm_customer_draft_reader')) WITH CHECK(false);
CREATE POLICY gm_draft_content_allocation_read ON snapshot_v1.tenant_model_allocation FOR SELECT TO snapshot_owner USING(session_user IN ('gm_customer_draft_writer','gm_customer_draft_reader'));
DO $pol$ DECLARE tab text; col text; f text; BEGIN
 FOREACH tab IN ARRAY ARRAY['a02_source_approval','a02_source_snapshot','a02_source_revocation','a01_public_derived','a01_public_derived_consent','a01_public_derived_revoke','a01_output_source','a01_public_approval','a01_public_snapshot','a01_public_revocation','a02_output_source','a14_output_source','a14_history_approval','a14_history_snapshot','a14_history_revocation','a13_validated_aggregate','a14_aggregate_handoff','a14_source_seal','queue_job','queue_grant','artifact_receipt','role_attempt','role_attempt_grant','role_attempt_audit','production_provider_approval','production_dispatch','production_usage_receipt','a13_ga4_lineage','ga4_live_binding','ga4_live_observation','ga4_live_ok','connector_grant','membership'] LOOP
 IF to_regclass('snapshot_v1.'||tab) IS NULL THEN RAISE EXCEPTION '048 required source table missing: %',tab; END IF;
 col:=CASE WHEN tab='artifact_receipt' THEN 'job_subject' ELSE 'subject' END;
 f:=CASE WHEN tab='membership' THEN '' ELSE format(' AND %I=current_setting(''smarton.review_subject'',true)',col) END;
 IF tab='connector_grant' THEN f:=f||' AND source=''ga4_firebase'''; END IF;
 EXECUTE format($q$CREATE POLICY gm_draft_content_lineage_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN ('gm_customer_draft_writer','gm_customer_draft_reader') AND tenant_id=current_setting('smarton.tenant',true)%s)$q$,tab,f);
 IF tab IN ('queue_job','queue_grant','role_attempt_grant','production_provider_approval','ga4_live_binding','connector_grant','membership') THEN
 EXECUTE format($q$CREATE POLICY gm_draft_content_lineage_lock ON snapshot_v1.%I FOR UPDATE TO snapshot_owner USING(session_user IN ('gm_customer_draft_writer','gm_customer_draft_reader') AND tenant_id=current_setting('smarton.tenant',true)%s) WITH CHECK(false)$q$,tab,f);
 END IF;
 END LOOP;
END $pol$;


RESET ROLE;SET LOCAL ROLE profile_owner;
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['profile','revocation','approval','approval_use'] LOOP
 EXECUTE format($q$CREATE POLICY gm_draft_content_profile_read ON profile_v1.%I FOR SELECT TO profile_owner
 USING(session_user IN ('gm_customer_draft_writer','gm_customer_draft_reader') AND tenant_id=nullif(current_setting('smarton.gm_profile_tenant',true),''))$q$,tab);
 END LOOP;
END $p$;
CREATE OR REPLACE FUNCTION profile_v1.gm_final_gm_pinned_status(t text,k text,v bigint,h text) RETURNS text
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE p profile_v1.profile%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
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
CREATE OR REPLACE FUNCTION profile_v1.gm_final_payload(t text,k text,v bigint,h text) RETURNS bytea
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE p profile_v1.profile%ROWTYPE; BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') OR profile_v1.gm_final_gm_pinned_status(t,k,v,h)<>'READY' THEN RETURN NULL; END IF;
 SELECT * INTO p FROM profile_v1.profile WHERE tenant_id=t AND kind=k AND version=v AND payload_sha256=h;
 IF NOT FOUND OR p.valid_until<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN convert_to(p.payload::text,'UTF8'); END;$fn$;

RESET ROLE;SET LOCAL ROLE snapshot_owner;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_a02a14_review_a01_bind(t text,s text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader')
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a01_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 RETURN FOUND AND q.active AND q.expires_at>clock_timestamp();
 END;$fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_a02_review_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_source_approval%ROWTYPE; v snapshot_v1.a02_source_snapshot%ROWTYPE;
 d snapshot_v1.a01_public_derived%ROWTYPE; c snapshot_v1.a01_public_derived_consent%ROWTYPE; src record;
 ids text[]; rid text; seen text[]:=ARRAY[]::text[]; n bigint; expires bigint:=253402300799; captured bigint; m snapshot_v1.membership%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; derived_ids text[];
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader')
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
 SELECT * INTO src FROM snapshot_v1.gm_final_a02a14_review_a01_source(t,s,d.source_job,d.source_generation,d.source_artifact_id);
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
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_a14_review_ga4_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader')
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
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_a14_review_aggregate_source(t text,sub text,jk text,gen bigint) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text:='A13'; l snapshot_v1.a13_ga4_lineage%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR sub IS DISTINCT FROM nullif(current_setting('smarton.aggregate_subject',true),'') THEN RETURN NULL; END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.draft_subject',sub,true); PERFORM set_config('smarton.draft_worker',l.worker_actor,true);
 IF NOT snapshot_v1.gm_final_a14_review_ga4_current(t,sub,jk,l.worker_actor,gen,l.output_sha256) THEN RETURN NULL; END IF;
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
  IF NOT snapshot_v1.gm_final_a14_review_ga4_current(t,sub,jk,d.actor_id,gen,d.digest) THEN RETURN NULL; END IF;
 END IF;
 SELECT * INTO o FROM snapshot_v1.ga4_live_observation WHERE tenant_id=t AND subject=sub AND receipt_sha256=l.source_receipt_sha256;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('schemaVersion',1,'kind','A13_validated_aggregates','metric','sessions','total',o.total,
 'propertyLocalDate',to_char(o.day,'YYYY-MM-DD'),'observedAtEpoch',o.as_of,'sourceReceiptSHA256',encode(l.source_receipt_sha256,'hex'),
 'sourceArtifactSHA256',d.digest,'independentVerdictSHA256',verdict.digest,'verifiedTestSHA256',proof.digest);

 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_a14_review_source_rows(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,producer_id text,content bytea,valid_until bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a14_history_approval%ROWTYPE;v snapshot_v1.a14_history_snapshot%ROWTYPE; x snapshot_v1.a14_history_approval%ROWTYPE;
 v2 snapshot_v1.a14_history_snapshot%ROWTYPE; h snapshot_v1.a14_aggregate_handoff%ROWTYPE; d snapshot_v1.a13_validated_aggregate%ROWTYPE;
 l snapshot_v1.a13_ga4_lineage%ROWTYPE; m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE;
 qq snapshot_v1.queue_grant%ROWTYPE; sr snapshot_v1.artifact_receipt%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 cg snapshot_v1.connector_grant%ROWTYPE; obs snapshot_v1.ga4_live_observation%ROWTYPE;
 p jsonb; n bigint; expiry bigint;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader')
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
 p:=snapshot_v1.gm_final_a14_review_aggregate_source(t,s,h.source_job,h.source_generation);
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
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_review_a02_a14_rows(t text,s text,j text,g bigint,k text,parent_id text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,content bytea,valid_until bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; p snapshot_v1.artifact_receipt%ROWTYPE; r snapshot_v1.role_attempt_grant%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; prov snapshot_v1.production_provider_approval%ROWTYPE; exp bigint; role_value text; n bigint;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader')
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
  exp:=snapshot_v1.gm_final_a02_review_sources_current(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256);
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
  exp:=snapshot_v1.gm_final_a14_review_sources_current(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256);
  IF exp IS NULL THEN RETURN; END IF;
  IF (SELECT count(*) FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.artifact_receipt_id=parent_id)<>3
  OR (SELECT count(DISTINCT x.source_sha256) FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g)<>3
  OR EXISTS(SELECT 1 FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g
    AND NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_final_a14_review_source_rows(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256) z WHERE (z.source_kind,z.receipt_id,z.digest)=(x.source_kind,x.source_receipt_id,x.source_sha256))) THEN RETURN; END IF;
  RETURN QUERY SELECT z.source_kind,z.receipt_id,z.digest,z.content,exp
    FROM snapshot_v1.gm_final_a14_review_source_rows(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256) z;
 END IF;
 END;$fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_gm_a02_a14_handoff_current(t text,s text,jk text,k text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h record;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') OR k NOT IN ('A02_market_matrix','A14_performance_report')
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.gm_subject',true),'') THEN RETURN false; END IF;
 SELECT * INTO h FROM snapshot_v1.gm_evidence_handoff WHERE tenant_id=t AND subject=s AND job_id=jk AND kind=k;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM set_config('smarton.review_subject',s,true);
 RETURN snapshot_v1.gm_final_a02_a14_accepted_current(t,s,h.source_job,h.source_generation,k,h.receipt_id);
 END;$fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_a13_derived_source_lineage_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader')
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
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_gm_handoff_status(t text,sub text,jk text,k text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h snapshot_v1.gm_evidence_handoff%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') THEN RETURN 'MISSING'; END IF;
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
  IF NOT snapshot_v1.gm_final_a13_derived_source_lineage_current(t,sub,h.source_job,d.actor_id,h.source_generation,d.digest) THEN RETURN 'EXPIRED'; END IF;
 END IF;
 -- Mandatory independent current-source evidence: no legacy acceptance or historical synthetic role shortcut.
 IF role_value IN ('A01','A02','A14') THEN
   PERFORM set_config('smarton.review_subject',sub,true);
   IF role_value='A01' AND NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_final_a02a14_review_a01_source(t,sub,h.source_job,h.source_generation,h.receipt_id))
      THEN RETURN 'EXPIRED'; END IF;
   IF role_value IN ('A02','A14') AND NOT snapshot_v1.gm_final_gm_a02_a14_handoff_current(t,sub,jk,k)
      THEN RETURN 'EXPIRED'; END IF;
 END IF;
 RETURN 'READY';
 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_gm_worker_bundle_digest(t text,sub text,jk text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE b snapshot_v1.gm_evidence_bundle%ROWTYPE; handoffs jsonb; n bigint;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') THEN RETURN NULL; END IF;
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=t AND subject=sub AND job_id=jk FOR SHARE;
 IF NOT FOUND OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<=clock_timestamp() THEN RETURN NULL; END IF;
 SELECT count(*),jsonb_agg(jsonb_build_array(x.kind,x.source_job,x.source_generation,x.receipt_id,x.output_sha256) ORDER BY x.kind)
 INTO n,handoffs FROM snapshot_v1.gm_evidence_handoff x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk;
 IF n<>4 THEN RETURN NULL; END IF;
 RETURN encode(sha256(convert_to(jsonb_build_array('gm-seal-v1',b.tenant_id,b.subject,b.job_id,b.worker_actor,b.scope_grant_id,b.brand_version,b.brand_sha256,
 b.goal_version,b.goal_sha256,to_char(b.period_start,'YYYY-MM-DD'),b.owner_cap_minor,b.server_receipt_sha256,b.customer_cap_minor,
 extract(epoch FROM b.expires_at),handoffs)::text,'UTF8')),'hex');
 END; $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.gm_final_source_rows(t text,s text,j text,g bigint,digest_value text)
 RETURNS TABLE(kind text,input_id text,digest text,source_job text,source_generation bigint,producer text,content bytea,proof_base text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE;b snapshot_v1.gm_evidence_bundle%ROWTYPE;ha snapshot_v1.gm_hold_approval%ROWTYPE;
 r snapshot_v1.role_attempt_grant%ROWTYPE; a snapshot_v1.role_attempt%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 op snapshot_v1.owner_monthly_spend_policy%ROWTYPE;v snapshot_v1.customer_api_vault%ROWTYPE;receipt snapshot_v1.artifact_receipt%ROWTYPE;
 grant_row snapshot_v1.queue_grant%ROWTYPE;src text;seal text;brand bytea;goals bytea;cap_contents bytea;refs jsonb;tuple_sha text;proof_sha text;
 total numeric;alloc bigint;
 BEGIN
 IF session_user NOT IN ('gm_final_review_writer','gm_final_status_reader','gm_final_source_reader','gm_customer_draft_writer','gm_customer_draft_reader') OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.gm_subject',true),'')
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 PERFORM set_config('smarton.review_subject',s,true);
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.kind<>'strategy_draft' OR q.state NOT IN ('REVIEW_PENDING','ACCEPTED') OR q.generation<>g OR q.draft_sha256 IS DISTINCT FROM digest_value
 OR q.producer IS NULL OR q.producer=s OR (q.state='REVIEW_PENDING' AND q.deadline<=clock_timestamp()) THEN RETURN; END IF;
 SELECT * INTO grant_row FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT grant_row.active OR grant_row.expires_at<=clock_timestamp() OR NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=s AND m.active AND m.member_role='viewer') THEN RETURN; END IF;
 SELECT * INTO receipt FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND receipt_id='draft-'||digest_value;
 IF NOT FOUND OR receipt.digest<>digest_value OR receipt.actor_id<>q.producer OR receipt.actor_role<>'GM' OR receipt.kind<>'GM_strategy' OR receipt.provenance<>'AGENT_ARTIFACT'
 OR NOT snapshot_v1.artifact_actor_role(t,q.producer,'GM') OR receipt.issued_at<=clock_timestamp()-interval '24 hours' THEN RETURN; END IF;
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=t AND subject=s AND job_id=j FOR SHARE;
 IF NOT FOUND OR b.worker_actor<>q.producer OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<=clock_timestamp() THEN RETURN; END IF;
 seal:=snapshot_v1.gm_final_gm_worker_bundle_digest(t,s,j);
 IF seal IS NULL OR NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_evidence_seal x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.bundle_sha256=seal) THEN RETURN; END IF;
 SELECT x.* INTO ha FROM snapshot_v1.gm_hold_approval x JOIN snapshot_v1.gm_hold_binding y USING(tenant_id,subject,job_id,generation,reservation_id)
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g FOR SHARE OF x;
 IF NOT FOUND OR ha.worker_actor<>q.producer OR ha.seal_sha<>seal OR ha.scope_id<>b.scope_grant_id THEN RETURN; END IF;
 SELECT * INTO r FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=s AND job_id=j AND lease_generation=g FOR SHARE;
 IF NOT FOUND OR NOT r.active OR r.fixture_only OR NOT r.inputs_reviewed OR NOT r.kill_switch_clear OR r.worker_actor<>q.producer OR r.role<>'GM'
 OR r.skill<>'marketing-marketing-plan' OR r.version<>'w10-v1' OR r.route<>'gpt-primary' OR r.policy_version<>'gm-strategy-v2'
 OR r.skill_sha256<>'ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30'
 OR r.envelope_sha256<>'50dd64b8c88ac309446222538095f4b490a8e9e75b8528fc004f3d35f2a024ca'
 OR r.manifest_sha256<>'a63320d824449adb0dd7541e9dc50cf41d77a4304c7397ee51c480371587d590'
 OR (r.authority_sha256,r.role_job_sha256,r.scope_grant_id,r.scope_generation,r.reservation_id,r.model,r.reserved_microusd)
 IS DISTINCT FROM (ha.authority_sha,ha.job_sha,ha.scope_id,ha.scope_generation,ha.reservation_id,ha.model,ha.amount*10000) THEN RETURN; END IF;
 SELECT * INTO a FROM snapshot_v1.role_attempt WHERE tenant_id=t AND subject=s AND job_id=j;
 IF NOT FOUND OR a.state<>'REVIEW_PENDING' OR a.finished_at IS NULL OR a.output_sha256 IS DISTINCT FROM receipt.digest OR a.lease_generation<>g
 OR a.worker_actor<>r.worker_actor OR a.authority_sha256<>r.authority_sha256 OR a.reservation_id<>r.reservation_id OR a.idempotency_key<>r.idempotency_key THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=s AND job_id=j AND lease_generation=g FOR SHARE;
 IF NOT FOUND OR NOT p.active OR (p.authority_sha256,p.model,p.request_sha256,p.configuration_sha256,p.credential_ref,p.owner_cap_microusd)
 IS DISTINCT FROM (ha.authority_sha,ha.model,a.request_sha256,ha.config_sha,ha.credential_ref,ha.provider_owner_ceiling_microusd) THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch x JOIN snapshot_v1.production_usage_receipt u USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.request_sha256=a.request_sha256
 AND x.configuration_sha256=p.configuration_sha256 AND x.payload_sha256=p.payload_sha256 AND u.reply_sha256=a.raw_reply_sha256
 AND u.input_tokens=a.input_tokens AND u.output_tokens=a.output_tokens AND u.cost_microusd=a.cost_microusd
 AND u.input_tokens<=x.approved_input_tokens AND u.output_tokens<=x.max_output_tokens AND u.cost_microusd<=least(x.quoted_ceiling_microusd,x.owner_cap_microusd,x.reserved_microusd)) THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.lease_generation=g AND z.worker_actor=r.worker_actor AND z.stage='PRECOMMIT' AND z.state='REVIEW_PENDING' AND z.request_sha256=a.request_sha256 AND z.output_sha256=receipt.digest)
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_audit z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.lease_generation=g AND z.worker_actor=r.worker_actor AND z.stage='FINISH' AND z.state='REVIEW_PENDING' AND z.request_sha256=a.request_sha256 AND z.output_sha256=receipt.digest) THEN RETURN; END IF;
 SELECT * INTO op FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=b.period_start FOR SHARE;
 IF NOT FOUND OR op.server_charge_minor IS NULL OR op.cap_minor<>b.owner_cap_minor OR op.server_receipt_sha256 IS DISTINCT FROM b.server_receipt_sha256 THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
 IF NOT FOUND OR NOT v.active OR v.monthly_cap_minor IS DISTINCT FROM b.customer_cap_minor THEN RETURN; END IF;
 SELECT coalesce(sum(allocation_minor::numeric),0),max(allocation_minor) FILTER(WHERE tenant_id=t) INTO total,alloc FROM snapshot_v1.tenant_model_allocation WHERE period_start=b.period_start;
 IF alloc IS DISTINCT FROM b.customer_cap_minor OR total+op.server_charge_minor>op.cap_minor THEN RETURN; END IF;
 FOREACH src IN ARRAY ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report'] LOOP
 IF snapshot_v1.gm_final_gm_handoff_status(t,s,j,src)<>'READY' THEN RETURN; END IF;
 END LOOP;
 brand:=profile_v1.gm_final_payload(t,'brand',b.brand_version,b.brand_sha256);
 goals:=profile_v1.gm_final_payload(t,'goal',b.goal_version,b.goal_sha256);
 IF brand IS NULL OR goals IS NULL OR encode(sha256(brand),'hex')<>b.brand_sha256 OR encode(sha256(goals),'hex')<>b.goal_sha256 THEN RETURN; END IF;
 cap_contents:=convert_to(jsonb_build_object('goals',convert_from(goals,'UTF8')::jsonb,'currency','USD','owner_cap_minor',b.owner_cap_minor,'customer_cap_minor',b.customer_cap_minor,'measured_server_charge_minor',op.server_charge_minor,'period_start',to_char(b.period_start,'YYYY-MM-DD'),'goal_version',b.goal_version)::text,'UTF8');
 SELECT jsonb_agg(z.val ORDER BY (z.val->>0) COLLATE "C") INTO refs FROM jsonb_array_elements(
 (SELECT jsonb_agg(jsonb_build_array(x.kind,x.receipt_id,x.output_sha256)) FROM snapshot_v1.gm_evidence_handoff x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j)
 ||jsonb_build_array(jsonb_build_array('versioned_brand_facts','brand-v'||b.brand_version||'-'||b.brand_sha256,b.brand_sha256),
 jsonb_build_array('approved_goals_caps','goals-v'||b.goal_version||'-'||encode(sha256(cap_contents),'hex'),encode(sha256(cap_contents),'hex')))) z(val);
 IF refs IS NULL OR jsonb_array_length(refs)<>6 THEN RETURN; END IF;
 tuple_sha:=encode(sha256(convert_to(refs::text,'UTF8')),'hex');
 IF tuple_sha<>ha.source_tuple_sha OR (SELECT count(*) FROM snapshot_v1.gm_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g)<>6
 OR EXISTS(SELECT 1 FROM snapshot_v1.gm_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND
 (x.artifact_receipt_id<>receipt.receipt_id OR x.seal_sha256<>seal OR x.source_tuple_sha256<>tuple_sha OR NOT (refs @> jsonb_build_array(jsonb_build_array(x.source_kind,x.source_id,x.source_sha256))))) THEN RETURN; END IF;
 proof_sha:=encode(sha256(convert_to('gm-final-review-v1:'||receipt.digest||':'||seal||':'||tuple_sha||':'||r.authority_sha256||':'||p.request_sha256||':'||p.payload_sha256||':'||p.configuration_sha256||':'||a.raw_reply_sha256,'UTF8')),'hex');
 RETURN QUERY SELECT z.val->>0,z.val->>1,z.val->>2,h.source_job::text,h.source_generation,ar.actor_id::text,
 CASE z.val->>0 WHEN 'versioned_brand_facts' THEN brand WHEN 'approved_goals_caps' THEN cap_contents ELSE NULL END,proof_sha
 FROM jsonb_array_elements(refs) z(val)
 LEFT JOIN snapshot_v1.gm_evidence_handoff h ON h.tenant_id=t AND h.subject=s AND h.job_id=j AND h.kind=z.val->>0
 LEFT JOIN snapshot_v1.artifact_receipt ar ON ar.tenant_id=t AND ar.receipt_id=h.receipt_id;
 END;$fn$;
DO $pin$ DECLARE p record; BEGIN
 FOR p IN SELECT * FROM (VALUES
 ('profile_v1.gm_final_gm_pinned_status(text,text,bigint,text)','50cc648238fa249ad3d6889fb9aa811bd3ca607429f07b4189925044dd01419d'),
('profile_v1.gm_final_payload(text,text,bigint,text)','faf0a16514e577ff464faeb1dc38e87d65bbc8ad0312b733966f895a5c39c796'),
('snapshot_v1.gm_final_a02a14_review_a01_bind(text,text)','88baab961089137bcfc16156dfc449cd8e8b71052afad44fc4d84ba2f08ef593'),
('snapshot_v1.gm_final_a02_review_sources_current(text,text,text,text,bigint,text,bigint,text)','e65f7bd9831e2129ff8111db2ff58065dc2c5fdc2d3df172824ee98e674cf350'),
('snapshot_v1.gm_final_a14_review_ga4_current(text,text,text,text,bigint,text)','d5099166af8e830eebc2d3cbe490617106ceb461d22fba337576ae46ed3a1432'),
('snapshot_v1.gm_final_a14_review_aggregate_source(text,text,text,bigint)','0b4e3eeaa250cde26f06062a55678d5130c98ecb693199f96625453fc6f0eb15'),
('snapshot_v1.gm_final_a14_review_source_rows(text,text,text,text,bigint,text,bigint,text)','32b14f3f5282d5282093bd75b5f5f4ba1f246228e38059e846745d5f418362e8'),
('snapshot_v1.gm_final_review_a02_a14_rows(text,text,text,bigint,text,text)','ae8443d5a57bb80e6fdf4f99bc9f23ed41576d48f14d428e325884d40793d0ea'),
('snapshot_v1.gm_final_gm_a02_a14_handoff_current(text,text,text,text)','670f4f47d06776d93f366705bb153975448c9d59e6cce97ba8ef1b54dc690b8b'),
('snapshot_v1.gm_final_a13_derived_source_lineage_current(text,text,text,text,bigint,text)','d5099166af8e830eebc2d3cbe490617106ceb461d22fba337576ae46ed3a1432'),
('snapshot_v1.gm_final_gm_handoff_status(text,text,text,text)','4b43fbe22d69df529654383a459a6a3ed6502046bd65ceaa269530dcbb473a19'),
('snapshot_v1.gm_final_gm_worker_bundle_digest(text,text,text)','f5a687292e7460f4dd15dc0ec6c64f529dc7e942d46b9ac053f7317c5893110b'),
('snapshot_v1.gm_final_source_rows(text,text,text,bigint,text)','ff422fcf37d6f905767fd1263dc3a3e6f542e7fe2cc81d95c32c48d6e929e964')
 ) AS expected(signature,sha) LOOP
 IF NOT EXISTS(SELECT 1 FROM pg_proc x WHERE x.oid=to_regprocedure(p.signature) AND encode(sha256(convert_to(x.prosrc,'UTF8')),'hex')=p.sha
 AND pg_get_userbyid(x.proowner)=CASE WHEN p.signature LIKE 'profile_v1.%' THEN 'profile_owner' ELSE 'snapshot_owner' END)
 THEN RAISE EXCEPTION '067 helper after drift: %',p.signature; END IF;
 END LOOP;
 END $pin$;
CREATE TABLE snapshot_v1.gm_customer_draft_projection(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id text NOT NULL,generation bigint NOT NULL,
 artifact_sha256 text NOT NULL CHECK(artifact_sha256~'^[a-f0-9]{64}$'),reviewer text NOT NULL,
 projection jsonb NOT NULL CHECK(jsonb_typeof(projection)='object' AND octet_length(projection::text)<=16384),
 projection_sha256 bytea NOT NULL CHECK(octet_length(projection_sha256)=32),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.queue_job(tenant_id,subject,request_key)
);
ALTER TABLE snapshot_v1.gm_customer_draft_projection ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.gm_customer_draft_projection FORCE ROW LEVEL SECURITY;
CREATE POLICY gm_draft_projection_read ON snapshot_v1.gm_customer_draft_projection FOR SELECT TO snapshot_owner USING(
 session_user IN ('gm_customer_draft_writer','gm_customer_draft_reader') AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.gm_subject',true));
CREATE POLICY gm_draft_projection_insert ON snapshot_v1.gm_customer_draft_projection FOR INSERT TO snapshot_owner WITH CHECK(
 session_user='gm_customer_draft_writer' AND tenant_id=current_setting('smarton.tenant',true) AND subject=current_setting('smarton.gm_subject',true));
CREATE POLICY gm_draft_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner USING(session_user='gm_customer_draft_reader' AND encode(token_digest,'hex')=current_setting('smarton.gm_draft_session_digest',true));
CREATE POLICY gm_draft_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner USING(session_user='gm_customer_draft_reader' AND encode(token_digest,'hex')=current_setting('smarton.gm_draft_session_digest',true)) WITH CHECK(false);
REVOKE ALL ON snapshot_v1.gm_customer_draft_projection FROM PUBLIC;
-- Exact DTO shape, bounded bilingual text, secrets/links/opaque IDs are rejected.
CREATE FUNCTION snapshot_v1.gm_customer_text_ok(v jsonb,cap int) RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x text;
BEGIN
 IF jsonb_typeof(v) IS DISTINCT FROM 'object' OR NOT (v ?& ARRAY['tr','en']) OR (v-ARRAY['tr','en'])<>'{}'::jsonb THEN RETURN false;END IF;
 FOR x IN SELECT value FROM jsonb_each_text(v) LOOP
 IF x IS NULL OR char_length(x) NOT BETWEEN 1 AND cap OR btrim(x)<>x OR btrim(x)='' OR x~'[[:cntrl:]<>]' OR x~*'(https?://|www\.|[[:alnum:].+_-]+@[[:alnum:].-]+\.[[:alpha:]]{2,}|(sk|bearer)[ _-][[:alnum:]_-]{8,}|AIza[[:alnum:]_-]{12,}|[0-9]{7,}|[a-f0-9]{20,}|[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\.[a-z0-9_-]{10,})' THEN RETURN false;END IF;
 END LOOP;
 RETURN jsonb_typeof(v->'tr')='string' AND jsonb_typeof(v->'en')='string';
END;$f$;
CREATE FUNCTION snapshot_v1.gm_customer_projection_ok(v jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE r jsonb;l jsonb;
BEGIN
 IF jsonb_typeof(v) IS DISTINCT FROM 'object' OR NOT (v ?& ARRAY['objective','recommendations','limitations']) OR (v-ARRAY['objective','recommendations','limitations'])<>'{}'::jsonb OR octet_length(v::text)>16384 OR NOT snapshot_v1.gm_customer_text_ok(v->'objective',280) OR jsonb_typeof(v->'recommendations') IS DISTINCT FROM 'array' OR jsonb_typeof(v->'limitations') IS DISTINCT FROM 'array' THEN RETURN false;END IF;
 IF jsonb_array_length(v->'recommendations') NOT BETWEEN 1 AND 6 OR jsonb_array_length(v->'limitations') NOT BETWEEN 1 AND 4 THEN RETURN false;END IF;
 FOR r IN SELECT value FROM jsonb_array_elements(v->'recommendations') LOOP
 IF jsonb_typeof(r) IS DISTINCT FROM 'object' OR NOT (r ?& ARRAY['title','rationale','channel','proposed_work','metric','horizon','priority']) OR (r-ARRAY['title','rationale','channel','proposed_work','metric','horizon','priority'])<>'{}'::jsonb OR NOT snapshot_v1.gm_customer_text_ok(r->'title',120) OR NOT snapshot_v1.gm_customer_text_ok(r->'rationale',480)
 OR coalesce(r->>'channel','') NOT IN ('website','organic_search','email','organic_social','app_store','research','analytics')
 OR coalesce(r->>'proposed_work','') NOT IN ('research','draft_content','improve_measurement','review_experiment','review_existing_asset')
 OR coalesce(r->>'metric','') NOT IN ('sessions','qualified_leads','conversion_rate','engagement_rate','organic_visibility','retention','not_available')
 OR coalesce(r->>'horizon','') NOT IN ('next_7_days','next_30_days','next_90_days') OR coalesce(r->>'priority','') NOT IN ('high','medium','low') THEN RETURN false;END IF;
 END LOOP;
 FOR l IN SELECT value FROM jsonb_array_elements(v->'limitations') LOOP
 IF NOT snapshot_v1.gm_customer_text_ok(l,240) THEN RETURN false;END IF;END LOOP;
 RETURN true;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_customer_text_ok(jsonb,int),snapshot_v1.gm_customer_projection_ok(jsonb) FROM PUBLIC;
-- Raw bytes may be supplied only by an internal restricted projector, never persisted.
-- Derive projection inside PostgreSQL from SHA-exact independently accepted bytes;
-- a caller cannot substitute free text while retaining the approved artifact digest.
CREATE FUNCTION snapshot_v1.project_gm_customer_draft(t text,s text,j text,g bigint,digest_value text,reviewer_value text,raw bytea)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q snapshot_v1.queue_job%ROWTYPE;doc jsonb;v jsonb;h bytea;
BEGIN
 IF session_user<>'gm_customer_draft_writer' OR t IS NULL OR s IS NULL OR j IS NULL OR g IS NULL OR g NOT IN (1,2) OR reviewer_value IS NULL OR raw IS NULL OR octet_length(raw) NOT BETWEEN 1 AND 65536 OR digest_value IS NULL OR digest_value IS DISTINCT FROM encode(sha256(raw),'hex') OR NOT snapshot_v1.recovery_is_open() OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0' THEN RETURN false;END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.gm_subject',s,true);PERFORM set_config('smarton.review_subject',s,true);
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.reviewer IS DISTINCT FROM reviewer_value OR q.draft_sha256 IS DISTINCT FROM digest_value OR q.generation<>g OR NOT snapshot_v1.gm_final_receipts_current(t,s,j,g,digest_value,reviewer_value) THEN RETURN false;END IF;
 doc:=convert_from(raw,'UTF8')::jsonb;
 IF doc->>'role' IS DISTINCT FROM 'GM' OR doc->>'strategy_state' IS DISTINCT FROM 'DRAFT_REVIEW_REQUIRED' OR doc->'execution_authorized' IS DISTINCT FROM 'false'::jsonb OR jsonb_typeof(doc->'strategy') IS DISTINCT FROM 'object' THEN RETURN false;END IF;
 v:=jsonb_build_object('objective',doc#>'{strategy,objective}','limitations',doc#>'{strategy,limitations}',
 'recommendations',(SELECT jsonb_agg(x.value-'evidence_ids' ORDER BY x.ordinality) FROM jsonb_array_elements(doc#>'{strategy,recommendations}') WITH ORDINALITY x(value,ordinality)));
 IF NOT snapshot_v1.gm_customer_projection_ok(v) OR EXISTS(SELECT 1 FROM snapshot_v1.gm_final_source_rows(t,s,j,g,digest_value) x WHERE char_length(x.input_id)>=8 AND position(x.input_id in v::text)>0) THEN RETURN false;END IF;
 IF NOT snapshot_v1.gm_final_receipts_current(t,s,j,g,digest_value,reviewer_value) THEN RETURN false;END IF;
 h:=sha256(convert_to(v::text,'UTF8'));
 INSERT INTO snapshot_v1.gm_customer_draft_projection(tenant_id,subject,job_id,generation,artifact_sha256,reviewer,projection,projection_sha256) VALUES(t,s,j,g,digest_value,reviewer_value,v,h) ON CONFLICT DO NOTHING;
 RETURN EXISTS(SELECT 1 FROM snapshot_v1.gm_customer_draft_projection p WHERE p.tenant_id=t AND p.subject=s AND p.job_id=j AND p.generation=g AND p.artifact_sha256=digest_value AND p.reviewer=reviewer_value AND p.projection_sha256=h AND p.projection=v);
EXCEPTION WHEN OTHERS THEN RETURN false;
END;$f$;
CREATE FUNCTION snapshot_v1.read_gm_customer_draft(digest_value bytea) RETURNS TABLE(status integer,body jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE ss snapshot_v1.customer_session%ROWTYPE;m snapshot_v1.membership%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;j snapshot_v1.queue_job%ROWTYPE;p snapshot_v1.gm_customer_draft_projection%ROWTYPE;
BEGIN
 IF session_user<>'gm_customer_draft_reader' OR octet_length(digest_value) IS DISTINCT FROM 32 OR NOT snapshot_v1.recovery_is_open() THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 PERFORM set_config('smarton.gm_draft_session_digest',encode(digest_value,'hex'),true);
 PERFORM set_config('smarton.tenant','',true);PERFORM set_config('smarton.gm_subject','',true);PERFORM set_config('smarton.review_subject','',true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=digest_value;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() OR NOT ss.mfa THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 PERFORM set_config('smarton.tenant',ss.tenant_id,true);PERFORM set_config('smarton.gm_subject',ss.subject,true);PERFORM set_config('smarton.review_subject',ss.subject,true);
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=digest_value FOR SHARE;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() OR NOT ss.mfa THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN QUERY SELECT 401,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=ss.tenant_id AND subject=ss.subject FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 403,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND kind='strategy_draft' ORDER BY created_at DESC,request_key DESC LIMIT 1 FOR SHARE;
 IF NOT FOUND OR j.state<>'ACCEPTED' OR j.reviewer IS NULL OR j.draft_sha256 IS NULL OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.kind='strategy_draft' AND x.created_at=j.created_at AND x.request_key<>j.request_key) OR NOT snapshot_v1.gm_final_receipts_current(ss.tenant_id,ss.subject,j.request_key,j.generation,j.draft_sha256,j.reviewer) THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 SELECT * INTO p FROM snapshot_v1.gm_customer_draft_projection x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.job_id=j.request_key AND x.generation=j.generation AND x.artifact_sha256=j.draft_sha256 AND x.reviewer=j.reviewer;
 IF NOT FOUND OR p.projection_sha256 IS DISTINCT FROM sha256(convert_to(p.projection::text,'UTF8')) OR NOT snapshot_v1.gm_customer_projection_ok(p.projection)
 OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.kind='strategy_draft' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>j.request_key))) OR ss.expires_at<=clock_timestamp() OR q.expires_at<=clock_timestamp() OR NOT snapshot_v1.gm_final_receipts_current(ss.tenant_id,ss.subject,j.request_key,j.generation,j.draft_sha256,j.reviewer) THEN RETURN QUERY SELECT 404,'{}'::jsonb;RETURN;END IF;
 RETURN QUERY SELECT 200,jsonb_build_object('kind','GM_FINAL_DRAFT','strategy',p.projection,'generationAuthorized',false,'executionAuthorized',false);
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,bytea),snapshot_v1.read_gm_customer_draft(bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO gm_customer_draft_writer,gm_customer_draft_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,bytea) TO gm_customer_draft_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_gm_customer_draft(bytea) TO gm_customer_draft_reader;
COMMIT;
