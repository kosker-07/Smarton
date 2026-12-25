-- Review-only full canonical source parity under exact shared enrollment.
-- No raw source endpoint, no actual credential read, no provider/hold/claim.
-- Requires exact independent source/custody/profile/witness review proposals.
-- Internal source read helper clones are pinned reviewed definitions with only
-- dedicated session/identity fences and internal calls changed. Existing role
-- functions and exclusive metadata entries remain intact. No table grants.
BEGIN;
DO $pins$ DECLARE q record; got text; BEGIN
 FOR q IN SELECT * FROM (VALUES
 ('snapshot_v1.a02a14_review_a01_bind(text,text)','a771141ef48cf763bc51c9a95b4a31142d396d8d0d6b5431db2362fa8f046013'),
 ('snapshot_v1.a02a14_review_a01_source(text,text,text,bigint,text)','38a8dd711b67a6ad2b6c307fff8ade22aae9d23bbeb506f1d1290e8de7f9911d'),
 ('snapshot_v1.a02_review_sources_current(text,text,text,text,bigint,text,bigint,text)','1e4e425f83dfa98fbb23cb16c3c07b535979a187267c6b384efd38fd00c336d9'),
 ('snapshot_v1.a14_review_ga4_current(text,text,text,text,bigint,text)','2c38e350182f57d146c4abe23abe89bb2fc6f4cb05dfbf64076a8b3d0b6aa290'),
 ('snapshot_v1.a14_review_aggregate_source(text,text,text,bigint)','25791a8b728de42081e6cd5648a92ce560166c5a98b87874c00a9d460d76ae77'),
 ('snapshot_v1.a14_review_source_rows(text,text,text,text,bigint,text,bigint,text)','1b2636e890b7eaee5142777aaf7dadd740631d72dbbf99736503ac974ba5fa8a'),
 ('snapshot_v1.a14_review_sources_current(text,text,text,text,bigint,text,bigint,text)','c145c03d8e6484c7f70d9fb0210f887ab2e98314c5c674a95d66a7049238a19c'),
 ('snapshot_v1.review_a02_a14_rows(text,text,text,bigint,text,text)','bdf6e829d389c7a65044a56b90b544fa9e38111a821153bba20dcd14fc5edec6'),
 ('snapshot_v1.a02_a14_accepted_current(text,text,text,bigint,text,text)','20f6582c4fcd01327447b5e6e26bc909bcd86ca1463a323df1346378900340d5'),
 ('snapshot_v1.gm_a02_a14_handoff_current(text,text,text,text)','72f43e1de54a12e5a717587be8719e00ba650b7828418eb1aeb556126fbc836a'),
 ('snapshot_v1.a13_derived_source_lineage_current(text,text,text,text,bigint,text)','577af27b933087c36289ea6e01ff5950f914778cf18ac9c1610610ddb287e196'),
 ('snapshot_v1.gm_handoff_status(text,text,text,text)','d73a737992aa57233e213edc42192dabdbef85d5bfa427a131e923ddbb36ef7f'),
 ('snapshot_v1.recovery_is_open()','596d913c57d263f4449d615ca277fe5cab0b9897f97bf994c713c693fdebce4e'),
 ('snapshot_v1.artifact_actor_role(text,text,text)','d58ec11c4024a70c488b7f493be6887a75f807ad7c40ce4ccfe118ed22948f3a'),
 ('snapshot_v1.artifact_admitted(text,text,text,bigint)','40292804413bcb7906e17f75714f1afe7ecc4588fec9655e0295e7aef0eb298a'),
 ('snapshot_v1.ga4_scope_lock(text,text,text)','b470f2fb1337da772ee0dd2dc1ca8d27d3bd2aa9583107c1ca1cd5bc202adb75'),
 ('snapshot_v1.a14_history_linked(bytea,bytea,bigint)','69aa840496e3c17f582d277fa968d3ca0dd17877687f157ef2ec8ecaf9413e01'),
 ('snapshot_v1.a14_history_normalized(text,bytea)','8e874191fc826c99ef20d79ce3fc59dee90ba1ff2786171c20e2b6412391e6d3'),
 ('snapshot_v1.role_job_provider(text,text,text,text,bigint)','90c611c2b0da1a85438081ee8e05324c32aae9cda1856cd907dd41476f255d0b'),
 ('snapshot_v1.a13_result_allowed(text,text,text,text,bigint,text,bytea,boolean)','6f67017796e4e9a7e3f3139ec2dad669a042a07badef5b19656095761ae1f514'),
 ('snapshot_v1.a13_feeds(text,text,text,bigint,text,text,text,bigint,text,text)','04af50959598b0c441039d3bc6f8e81be06a3d478231ee348fb220368e700d90'),
 ('snapshot_v1.gm_vault_current(text,text,bigint)','403ba1ac217516eeb29219a45315bd20b6f3c75e4b2f6821f4ceaa57270e330e'),
 ('gm_commitment_v1.profile_scope()','4635553ce8c2c88a66bbbcb35a30da8066f394620e073b169ddeee68316ba426'),
 ('profile_v1.gm_plan_profile_commitments()','fefb2f57433f8ae53932ac79a584106e3baf6ef69638b91877cda49a3a6b69ea'),
 ('profile_v1.gm_plan_locked_profile_payloads()','b682b3559cc7e00c66a8420e2bc5a5e1aa49521ee95ffca885113b415bcb1801'),
 ('gm_witness_v1.locked_source_enrollment()','c21548d403df575dc3c9a016f1fdc920ad89e7d0e8f3bd255e3e80c50daf6cd1')
 ) x(signature,digest) LOOP
 SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') INTO got FROM pg_proc p WHERE p.oid=to_regprocedure(q.signature)
 AND p.proowner=(CASE WHEN q.signature LIKE 'profile_v1.%' THEN 'profile_owner' ELSE 'snapshot_owner' END)::regrole
 AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp';
 IF got IS DISTINCT FROM q.digest THEN RAISE EXCEPTION 'reviewed source helper differs: %',q.signature; END IF;
 END LOOP;
END;$pins$;
CREATE SCHEMA gm_projection_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_projection_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;
CREATE FUNCTION gm_projection_v1.tenant_subject(t text,s text) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE (e.tenant,e.subject)=(t,s))
 $f$;
CREATE FUNCTION gm_projection_v1.target_exact(t text,s text,j text) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE (e.tenant,e.subject,e.job)=(t,s,j))
 $f$;
CREATE FUNCTION gm_projection_v1.source_exact(t text,s text,j text,g bigint,k text) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e CROSS JOIN LATERAL jsonb_array_elements(e.sources) x
 WHERE (e.tenant,e.subject)=(t,s) AND x->>3=j AND (g IS NULL OR x->>4=g::text) AND (k IS NULL OR x->>0=k))
 $f$;
CREATE FUNCTION gm_projection_v1.parent_exact(t text,s text,j text,g bigint,rid text,dig text,actor text) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e CROSS JOIN LATERAL jsonb_array_elements(e.sources) x
 WHERE (e.tenant,e.subject)=(t,s) AND (x->>3,x->>4,x->>1,x->>2,x->>5)=(j,g::text,rid,dig,actor))
 $f$;
CREATE FUNCTION gm_projection_v1.account_exact(t text,s text,a text) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM snapshot_v1.a13_ga4_lineage l WHERE (l.tenant_id,l.subject,l.account)=(t,s,a)
 AND gm_projection_v1.parent_exact(l.tenant_id,l.subject,l.job_id,l.lease_generation,l.artifact_receipt_id,l.output_sha256,l.worker_actor))
 $f$;
CREATE FUNCTION gm_projection_v1.ga4_receipt_exact(t text,s text,r bytea) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM snapshot_v1.a13_ga4_lineage l WHERE (l.tenant_id,l.subject,l.source_receipt_sha256)=(t,s,r)
 AND gm_projection_v1.parent_exact(l.tenant_id,l.subject,l.job_id,l.lease_generation,l.artifact_receipt_id,l.output_sha256,l.worker_actor))
 $f$;
CREATE FUNCTION gm_projection_v1.period_exact(d date) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e JOIN snapshot_v1.gm_evidence_bundle b ON (b.tenant_id,b.subject,b.job_id)=(e.tenant,e.subject,e.job) WHERE b.period_start=d)
 $f$;
CREATE FUNCTION gm_projection_v1.provider_exact(t text,p text) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE (e.tenant,e.provider)=(t,p))
 $f$;
-- Exact row scopes; latest GA4 generations are visible only for the one
-- independently enrolled A13 account; period allocation rows are seen solely
-- for canonical owner-cap aggregate, never exposed to projector.
CREATE POLICY gm_projection_exact_read ON snapshot_v1.role_attempt_grant FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(role_attempt_grant.tenant_id,role_attempt_grant.subject,role_attempt_grant.job_id,role_attempt_grant.lease_generation,NULL));
CREATE POLICY gm_projection_exact_lock ON snapshot_v1.role_attempt_grant FOR UPDATE TO snapshot_owner USING(gm_projection_v1.source_exact(role_attempt_grant.tenant_id,role_attempt_grant.subject,role_attempt_grant.job_id,role_attempt_grant.lease_generation,NULL)) WITH CHECK(false);
CREATE POLICY gm_projection_exact_read ON snapshot_v1.role_attempt FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(role_attempt.tenant_id,role_attempt.subject,role_attempt.job_id,role_attempt.lease_generation,NULL));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.production_dispatch FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(production_dispatch.tenant_id,production_dispatch.subject,production_dispatch.job_id,NULL,NULL));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.production_usage_receipt FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(production_usage_receipt.tenant_id,production_usage_receipt.subject,production_usage_receipt.job_id,NULL,NULL));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.role_attempt_audit FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(role_attempt_audit.tenant_id,role_attempt_audit.subject,role_attempt_audit.job_id,role_attempt_audit.lease_generation,NULL));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.artifact_receipt FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND artifact_receipt.actor_role IN ('A15','EVIDENCE') AND artifact_receipt.provenance IN ('INDEPENDENT_VERDICT','VERIFIED_TEST_EVIDENCE') AND
 gm_projection_v1.parent_exact(artifact_receipt.tenant_id,artifact_receipt.job_subject,artifact_receipt.job_key,artifact_receipt.generation,artifact_receipt.target_id,artifact_receipt.target_sha256,artifact_receipt.target_producer));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE e.tenant=membership.tenant_id AND
 (membership.subject IN (e.subject,e.worker) OR EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>5=membership.subject)
 OR EXISTS(SELECT 1 FROM snapshot_v1.artifact_receipt a WHERE a.tenant_id=e.tenant AND a.job_subject=e.subject AND a.actor_id=membership.subject AND a.actor_role IN ('A15','EVIDENCE')))));
CREATE POLICY gm_projection_exact_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE e.tenant=membership.tenant_id AND
 (membership.subject IN (e.subject,e.worker) OR EXISTS(SELECT 1 FROM jsonb_array_elements(e.sources) x WHERE x->>5=membership.subject)
 OR EXISTS(SELECT 1 FROM snapshot_v1.artifact_receipt a WHERE a.tenant_id=e.tenant AND a.job_subject=e.subject AND a.actor_id=membership.subject AND a.actor_role IN ('A15','EVIDENCE'))))) WITH CHECK(false);
CREATE POLICY gm_projection_exact_read ON snapshot_v1.queue_grant FOR SELECT TO snapshot_owner USING(gm_projection_v1.tenant_subject(queue_grant.tenant_id,queue_grant.subject));
CREATE POLICY gm_projection_exact_lock ON snapshot_v1.queue_grant FOR UPDATE TO snapshot_owner USING(gm_projection_v1.tenant_subject(queue_grant.tenant_id,queue_grant.subject)) WITH CHECK(false);
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a01_output_source FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a01_output_source.tenant_id,a01_output_source.subject,a01_output_source.job_id,a01_output_source.generation,'A01_competitor_profile'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a01_public_approval FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a01_public_approval.tenant_id,a01_public_approval.subject,a01_public_approval.job_id,a01_public_approval.generation,'A01_competitor_profile'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a02_output_source FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a02_output_source.tenant_id,a02_output_source.subject,a02_output_source.job_id,a02_output_source.generation,'A02_market_matrix'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a02_source_approval FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a02_source_approval.tenant_id,a02_source_approval.subject,a02_source_approval.job_id,a02_source_approval.generation,'A02_market_matrix'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a14_output_source FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a14_output_source.tenant_id,a14_output_source.subject,a14_output_source.job_id,a14_output_source.generation,'A14_performance_report'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a14_history_approval FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a14_history_approval.tenant_id,a14_history_approval.subject,a14_history_approval.job_id,a14_history_approval.generation,'A14_performance_report'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a14_source_seal FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a14_source_seal.tenant_id,a14_source_seal.subject,a14_source_seal.job_id,a14_source_seal.generation,'A14_performance_report'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a01_public_snapshot FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM snapshot_v1.a01_public_approval a WHERE (a.tenant_id,a.subject,a.receipt_id)=(a01_public_snapshot.tenant_id,a01_public_snapshot.subject,a01_public_snapshot.receipt_id)));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a01_public_revocation FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM snapshot_v1.a01_public_approval a WHERE (a.tenant_id,a.subject,a.receipt_id)=(a01_public_revocation.tenant_id,a01_public_revocation.subject,a01_public_revocation.receipt_id)));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a02_source_snapshot FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM snapshot_v1.a02_source_approval a WHERE (a.tenant_id,a.subject,a.receipt_id)=(a02_source_snapshot.tenant_id,a02_source_snapshot.subject,a02_source_snapshot.receipt_id)));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a02_source_revocation FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM snapshot_v1.a02_source_approval a WHERE (a.tenant_id,a.subject,a.receipt_id)=(a02_source_revocation.tenant_id,a02_source_revocation.subject,a02_source_revocation.receipt_id)));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a14_history_snapshot FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM snapshot_v1.a14_history_approval a WHERE (a.tenant_id,a.subject,a.receipt_id)=(a14_history_snapshot.tenant_id,a14_history_snapshot.subject,a14_history_snapshot.receipt_id)));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a14_history_revocation FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM snapshot_v1.a14_history_approval a WHERE (a.tenant_id,a.subject,a.receipt_id)=(a14_history_revocation.tenant_id,a14_history_revocation.subject,a14_history_revocation.receipt_id)));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a01_public_derived FOR SELECT TO snapshot_owner USING(gm_projection_v1.parent_exact(a01_public_derived.tenant_id,a01_public_derived.subject,a01_public_derived.source_job,a01_public_derived.source_generation,a01_public_derived.source_artifact_id,a01_public_derived.source_artifact_sha256,a01_public_derived.source_producer));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a01_public_derived_consent FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a01_public_derived_consent.tenant_id,a01_public_derived_consent.subject,a01_public_derived_consent.target_job,a01_public_derived_consent.target_generation,'A02_market_matrix'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a01_public_derived_revoke FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a01_public_derived_revoke.tenant_id,a01_public_derived_revoke.subject,a01_public_derived_revoke.target_job,a01_public_derived_revoke.target_generation,'A02_market_matrix'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a14_aggregate_handoff FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a14_aggregate_handoff.tenant_id,a14_aggregate_handoff.subject,a14_aggregate_handoff.target_job,NULL,'A14_performance_report') AND gm_projection_v1.source_exact(a14_aggregate_handoff.tenant_id,a14_aggregate_handoff.subject,a14_aggregate_handoff.source_job,a14_aggregate_handoff.source_generation,'A13_attribution_evidence'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a13_validated_aggregate FOR SELECT TO snapshot_owner USING(gm_projection_v1.source_exact(a13_validated_aggregate.tenant_id,a13_validated_aggregate.subject,a13_validated_aggregate.source_job,a13_validated_aggregate.source_generation,'A13_attribution_evidence'));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.a13_ga4_lineage FOR SELECT TO snapshot_owner USING(gm_projection_v1.parent_exact(a13_ga4_lineage.tenant_id,a13_ga4_lineage.subject,a13_ga4_lineage.job_id,a13_ga4_lineage.lease_generation,a13_ga4_lineage.artifact_receipt_id,a13_ga4_lineage.output_sha256,a13_ga4_lineage.worker_actor));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.ga4_live_binding FOR SELECT TO snapshot_owner USING(gm_projection_v1.account_exact(ga4_live_binding.tenant_id,ga4_live_binding.subject,ga4_live_binding.account));
CREATE POLICY gm_projection_exact_lock ON snapshot_v1.ga4_live_binding FOR UPDATE TO snapshot_owner USING(gm_projection_v1.account_exact(ga4_live_binding.tenant_id,ga4_live_binding.subject,ga4_live_binding.account)) WITH CHECK(false);
CREATE POLICY gm_projection_exact_read ON snapshot_v1.connector_grant FOR SELECT TO snapshot_owner USING(connector_grant.source='ga4_firebase' AND gm_projection_v1.account_exact(connector_grant.tenant_id,connector_grant.subject,connector_grant.account));
CREATE POLICY gm_projection_exact_lock ON snapshot_v1.connector_grant FOR UPDATE TO snapshot_owner USING(connector_grant.source='ga4_firebase' AND gm_projection_v1.account_exact(connector_grant.tenant_id,connector_grant.subject,connector_grant.account)) WITH CHECK(false);
CREATE POLICY gm_projection_exact_read ON snapshot_v1.ga4_live_observation FOR SELECT TO snapshot_owner USING(gm_projection_v1.ga4_receipt_exact(ga4_live_observation.tenant_id,ga4_live_observation.subject,ga4_live_observation.receipt_sha256));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.ga4_live_ok FOR SELECT TO snapshot_owner USING(gm_projection_v1.ga4_receipt_exact(ga4_live_ok.tenant_id,ga4_live_ok.subject,ga4_live_ok.receipt_sha256));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.tenant_model_allocation FOR SELECT TO snapshot_owner USING(gm_projection_v1.period_exact(tenant_model_allocation.period_start));
CREATE POLICY gm_projection_exact_read ON snapshot_v1.customer_api_vault FOR SELECT TO snapshot_owner USING(gm_projection_v1.provider_exact(customer_api_vault.tenant_id,'openai'));
CREATE POLICY gm_projection_exact_lock ON snapshot_v1.customer_api_vault FOR UPDATE TO snapshot_owner USING(gm_projection_v1.provider_exact(customer_api_vault.tenant_id,'openai')) WITH CHECK(false);
CREATE POLICY gm_projection_exact_read ON snapshot_v1.deepseek_vault FOR SELECT TO snapshot_owner USING(gm_projection_v1.provider_exact(deepseek_vault.tenant_id,'deepseek'));
CREATE POLICY gm_projection_exact_lock ON snapshot_v1.deepseek_vault FOR UPDATE TO snapshot_owner USING(gm_projection_v1.provider_exact(deepseek_vault.tenant_id,'deepseek')) WITH CHECK(false);
CREATE FUNCTION gm_projection_v1.a02a14_review_a01_bind(t text,s text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.tenant_subject(t,s) THEN RETURN false; END IF;
 IF session_user<>'gm_plan_projector'
 OR t IS NULL OR octet_length(t) NOT BETWEEN 1 AND 256 OR s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.a01_subject',s,true);
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 RETURN FOUND AND q.active AND q.expires_at>clock_timestamp();
 END;$fn$;
CREATE FUNCTION gm_projection_v1.a02a14_review_a01_source(t text,s text,j text,g bigint,parent_id text)
 RETURNS TABLE(summary bytea,expiry bigint,producer text,review_id text,review_sha text,review_actor text,proof_id text,proof_sha text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; p snapshot_v1.artifact_receipt%ROWTYPE; verdict snapshot_v1.artifact_receipt%ROWTYPE;
 proof snapshot_v1.artifact_receipt%ROWTYPE; m snapshot_v1.membership%ROWTYPE; link snapshot_v1.a01_output_source%ROWTYPE;
 a snapshot_v1.a01_public_approval%ROWTYPE; v snapshot_v1.a01_public_snapshot%ROWTYPE; n bigint; captured bigint; rid text;
 ids text[]; shas text[]:=ARRAY[]::text[]; kinds text[]:=ARRAY[]::text[]; observations jsonb:='[]'::jsonb; expires bigint:=253402300799;
 expected_proof text; expected_verdict text; doc jsonb;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.source_exact(t,s,j,g,'A01_competitor_profile') THEN RETURN; END IF;
 IF NOT gm_projection_v1.a02a14_review_a01_bind(t,s) OR j IS NULL OR j !~ '^[A-Za-z0-9_-]{1,64}$'
 OR g IS NULL OR g NOT BETWEEN 1 AND 2 OR parent_id IS NULL OR parent_id !~ '^draft-[a-f0-9]{64}$' THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>g OR q.producer IS NULL OR q.reviewer IS NULL OR q.producer=q.reviewer THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND receipt_id=parent_id;
 IF NOT FOUND OR p.provenance<>'AGENT_ARTIFACT' OR p.actor_role<>'A01' OR p.kind<>'A01_competitor_profile'
 OR p.digest IS DISTINCT FROM q.draft_sha256 OR p.actor_id IS DISTINCT FROM q.producer THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=p.actor_id FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_A01' THEN RETURN; END IF;
 SELECT * INTO verdict FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g
 AND target_id=p.receipt_id AND provenance='INDEPENDENT_VERDICT' AND kind='A15_exact_artifact_verdict' AND actor_role='A15'
 AND target_sha256=p.digest AND target_producer=p.actor_id AND actor_id=q.reviewer AND snapshot_v1.artifact_receipt.verdict='PASS';
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=verdict.actor_id FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_reviewer_A15' OR verdict.actor_id=p.actor_id THEN RETURN; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g
 AND receipt_id=verdict.evidence_id AND provenance='VERIFIED_TEST_EVIDENCE' AND kind='exact_test_evidence'
 AND actor_role='EVIDENCE' AND target_id=p.receipt_id AND target_sha256=p.digest AND target_producer=p.actor_id;
 IF NOT FOUND OR proof.actor_id=verdict.actor_id OR proof.actor_id=p.actor_id THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=proof.actor_id FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_evidence' THEN RETURN; END IF;
 SELECT array_agg(x.source_receipt_id ORDER BY x.source_receipt_id) INTO ids FROM snapshot_v1.a01_output_source x
 WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.artifact_receipt_id=parent_id;
 IF cardinality(ids) IS DISTINCT FROM 2 THEN RETURN; END IF;
 FOREACH rid IN ARRAY ids LOOP
   PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid,270101));
   SELECT * INTO link FROM snapshot_v1.a01_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g
    AND x.artifact_receipt_id=parent_id AND x.source_receipt_id=rid;
   IF NOT FOUND OR link.source_kind=ANY(kinds) THEN RETURN; END IF;
   SELECT * INTO a FROM snapshot_v1.a01_public_approval x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR (a.job_id,a.worker_actor,a.generation,a.kind,a.normalized_sha256) IS DISTINCT FROM
      (j,p.actor_id::text,g,link.source_kind,link.source_sha256)
   OR a.provider IS DISTINCT FROM snapshot_v1.role_job_provider('A01',t,s,j,g)
   OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_revocation x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid) THEN RETURN; END IF;
   SELECT * INTO v FROM snapshot_v1.a01_public_snapshot x WHERE x.tenant_id=t AND x.subject=s AND x.receipt_id=rid;
   IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>a.normalized_sha256 THEN RETURN; END IF;
   doc:=convert_from(v.content,'UTF8')::jsonb;
   captured:=(doc->>'capturedAtUtcEpoch')::bigint;n:=floor(extract(epoch FROM clock_timestamp()));
   IF captured>n OR captured<n-604800 OR a.consent_until<=n THEN RETURN; END IF;
   expires:=least(expires,a.consent_until,captured+604800);
   kinds:=array_append(kinds,v.kind);shas:=array_append(shas,v.normalized_sha256);
   -- Only approved typed source records, never the model's free text.
   observations:=observations||jsonb_build_array(jsonb_build_object('kind',v.kind,'sourceReceiptId',rid,'sourceSha256',v.normalized_sha256,
      'sourceUrl',doc->>'sourceUrl','capturedAtUtcEpoch',captured,'observation',doc->>'observation','channel',doc->>'channel'));
 END LOOP;
 IF NOT ('dated_public_source_snapshot'=ANY(kinds) AND 'lawful_ad_library_observations'=ANY(kinds)) THEN RETURN; END IF;
 expected_proof:=encode(sha256(convert_to('a01-public-content-v1:'||p.digest||':'||shas[1]||':'||shas[2],'UTF8')),'hex');
 expected_verdict:=encode(sha256(convert_to('a01-public-review-pass-v1:'||p.digest||':'||proof.digest||':'||verdict.actor_id,'UTF8')),'hex');
 IF proof.digest<>expected_proof OR verdict.digest<>expected_verdict OR expires<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN QUERY SELECT convert_to(jsonb_build_object('schema',1,'kind','A01_public_competitor_profile','parentArtifactSha256',p.digest,
   'independentReviewSha256',verdict.digest,'sourceObservations',observations,'audience','adult_general_only',
   'classification','public_observations_only','executionAuthorized',false)::text,'UTF8'),
   expires,p.actor_id::text,verdict.receipt_id,verdict.digest,verdict.actor_id::text,proof.receipt_id,proof.digest;
 END;$fn$;
CREATE FUNCTION gm_projection_v1.a02_review_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a02_source_approval%ROWTYPE; v snapshot_v1.a02_source_snapshot%ROWTYPE;
 d snapshot_v1.a01_public_derived%ROWTYPE; c snapshot_v1.a01_public_derived_consent%ROWTYPE; src record;
 ids text[]; rid text; seen text[]:=ARRAY[]::text[]; n bigint; expires bigint:=253402300799; captured bigint; m snapshot_v1.membership%ROWTYPE;
 q snapshot_v1.queue_job%ROWTYPE; derived_ids text[];
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.source_exact(t,s,j,g,'A02_market_matrix') THEN RETURN NULL; END IF;
 IF session_user<>'gm_plan_projector'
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
       IS DISTINCT FROM (j,w,g,scope_id,scope_gen,job_sha,snapshot_v1.role_job_provider('A02',t,s,j,g))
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
 SELECT * INTO src FROM gm_projection_v1.a02a14_review_a01_source(t,s,d.source_job,d.source_generation,d.source_artifact_id);
 IF NOT FOUND OR src.summary IS DISTINCT FROM d.content OR src.review_id<>d.review_receipt_id OR src.review_sha<>d.review_sha256
 OR src.proof_id<>d.proof_receipt_id OR src.proof_sha<>d.proof_sha256 OR src.producer<>d.source_producer THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||s||':'||rid||':'||j||':'||g,310101));
 SELECT x.* INTO c FROM snapshot_v1.a01_public_derived_consent x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid AND x.target_job=j AND x.target_generation=g;
 IF NOT FOUND OR (c.target_worker,c.scope_id,c.scope_generation,c.role_job_sha256,c.digest,c.provider)
 IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,d.digest,snapshot_v1.role_job_provider('A02',t,s,j,g))
 OR EXISTS(SELECT 1 FROM snapshot_v1.a01_public_derived_revoke x WHERE x.tenant_id=t AND x.subject=s AND x.derived_id=rid AND x.target_job=j AND x.target_generation=g) THEN RETURN NULL; END IF;
 SELECT x.* INTO q FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=s AND x.request_key=j FOR SHARE;
 IF NOT FOUND OR q.predecessor IS DISTINCT FROM d.source_job THEN RETURN NULL; END IF;
 expires:=least(expires,c.expires_epoch,src.expiry);
 IF expires<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN expires;
 END;$fn$;
CREATE FUNCTION gm_projection_v1.a14_review_ga4_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.source_exact(t,sub,jk,gen,'A13_attribution_evidence') THEN RETURN false; END IF;
 IF session_user<>'gm_plan_projector'
 OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS NULL OR sub IS DISTINCT FROM nullif(current_setting('smarton.draft_subject',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.draft_worker',true),'')
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR gen IS NULL OR gen NOT BETWEEN 1 AND 2
 OR digest IS NULL OR digest !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 SELECT x.* INTO l FROM snapshot_v1.a13_ga4_lineage x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk
 AND x.lease_generation=gen AND x.worker_actor=worker AND x.output_sha256=digest;
 IF NOT FOUND OR snapshot_v1.a13_result_allowed(t,sub,jk,worker,gen,l.account,l.source_receipt_sha256,false) IS DISTINCT FROM true THEN RETURN false; END IF;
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
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.known_time_zone z WHERE z.name=b.time_zone COLLATE "C" AND (clock_timestamp() AT TIME ZONE z.name) IS NOT NULL) THEN RETURN false; END IF;
 instant:=clock_timestamp();
 RETURN b.expires_at>instant AND g.expires_at>extract(epoch FROM instant)
 AND g.generation IS NOT DISTINCT FROM (SELECT max(x.generation) FROM snapshot_v1.connector_grant x
  WHERE x.tenant_id=t AND x.subject=sub AND x.source='ga4_firebase' AND x.account=l.account)
 AND b.binding_generation IS NOT DISTINCT FROM (SELECT max(x.binding_generation) FROM snapshot_v1.ga4_live_binding x
  WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account AND x.grant_generation=g.generation)
 AND o.as_of<=extract(epoch FROM instant) AND o.as_of>extract(epoch FROM instant)-172800
 AND o.day IS NOT DISTINCT FROM ((to_timestamp(o.as_of) AT TIME ZONE b.time_zone)::date-1);
 END; $fn$;
CREATE FUNCTION gm_projection_v1.a14_review_aggregate_source(t text,sub text,jk text,gen bigint) RETURNS jsonb
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text:='A13'; l snapshot_v1.a13_ga4_lineage%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.source_exact(t,sub,jk,gen,'A13_attribution_evidence') THEN RETURN NULL; END IF;
 IF session_user<>'gm_plan_projector' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR sub IS DISTINCT FROM nullif(current_setting('smarton.aggregate_subject',true),'') THEN RETURN NULL; END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM set_config('smarton.draft_subject',sub,true); PERFORM set_config('smarton.draft_worker',l.worker_actor,true);
 IF NOT gm_projection_v1.a14_review_ga4_current(t,sub,jk,l.worker_actor,gen,l.output_sha256) THEN RETURN NULL; END IF;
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
  IF NOT gm_projection_v1.a14_review_ga4_current(t,sub,jk,d.actor_id,gen,d.digest) THEN RETURN NULL; END IF;
 END IF;
 SELECT * INTO o FROM snapshot_v1.ga4_live_observation WHERE tenant_id=t AND subject=sub AND receipt_sha256=l.source_receipt_sha256;
 IF NOT FOUND THEN RETURN NULL; END IF;
 RETURN jsonb_build_object('schemaVersion',1,'kind','A13_validated_aggregates','metric','sessions','total',o.total,
 'propertyLocalDate',to_char(o.day,'YYYY-MM-DD'),'observedAtEpoch',o.as_of,'sourceReceiptSHA256',encode(l.source_receipt_sha256,'hex'),
 'sourceArtifactSHA256',d.digest,'independentVerdictSHA256',verdict.digest,'verifiedTestSHA256',proof.digest);

 END; $fn$;
CREATE FUNCTION gm_projection_v1.a14_review_source_rows(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,producer_id text,content bytea,valid_until bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE a snapshot_v1.a14_history_approval%ROWTYPE;v snapshot_v1.a14_history_snapshot%ROWTYPE; x snapshot_v1.a14_history_approval%ROWTYPE;
 v2 snapshot_v1.a14_history_snapshot%ROWTYPE; h snapshot_v1.a14_aggregate_handoff%ROWTYPE; d snapshot_v1.a13_validated_aggregate%ROWTYPE;
 l snapshot_v1.a13_ga4_lineage%ROWTYPE; m snapshot_v1.membership%ROWTYPE; q snapshot_v1.queue_job%ROWTYPE;
 qq snapshot_v1.queue_grant%ROWTYPE; sr snapshot_v1.artifact_receipt%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 cg snapshot_v1.connector_grant%ROWTYPE; obs snapshot_v1.ga4_live_observation%ROWTYPE;
 p jsonb; n bigint; expiry bigint;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.source_exact(t,s,j,g,'A14_performance_report') THEN RETURN; END IF;
 IF session_user<>'gm_plan_projector'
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
 IF NOT FOUND OR (a.worker_actor,a.scope_grant_id,a.scope_generation,a.job_sha256,a.provider) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,snapshot_v1.role_job_provider('A14',t,s,j,g)) THEN RETURN; END IF;
 SELECT * INTO x FROM snapshot_v1.a14_history_approval z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=j AND z.generation=g AND z.kind='experiment_definitions';
 IF NOT FOUND OR (x.worker_actor,x.scope_grant_id,x.scope_generation,x.job_sha256,x.provider) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha,snapshot_v1.role_job_provider('A14',t,s,j,g)) THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.a14_history_revocation z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_id IN (a.receipt_id,x.receipt_id)) THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.a14_history_snapshot z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_id=a.receipt_id;
 IF NOT FOUND OR v.kind<>a.kind OR v.normalized_sha256<>a.normalized_sha256 OR encode(sha256(v.content),'hex')<>a.normalized_sha256 THEN RETURN; END IF;
 SELECT * INTO v2 FROM snapshot_v1.a14_history_snapshot z WHERE z.tenant_id=t AND z.subject=s AND z.receipt_id=x.receipt_id;
 IF NOT FOUND OR v2.kind<>x.kind OR v2.normalized_sha256<>x.normalized_sha256 OR encode(sha256(v2.content),'hex')<>x.normalized_sha256 THEN RETURN; END IF;
 n:=floor(extract(epoch FROM clock_timestamp()));
 IF least(a.consent_until,x.consent_until)<=n OR NOT snapshot_v1.a14_history_linked(v.content,v2.content,n) THEN RETURN; END IF;
 SELECT * INTO h FROM snapshot_v1.a14_aggregate_handoff z WHERE z.tenant_id=t AND z.subject=s AND z.target_job=j AND z.worker_actor=w;
 IF NOT FOUND OR h.expires_at<=clock_timestamp() THEN RETURN; END IF;
 p:=gm_projection_v1.a14_review_aggregate_source(t,s,h.source_job,h.source_generation);
 IF p IS NULL THEN RETURN; END IF;
 SELECT * INTO d FROM snapshot_v1.a13_validated_aggregate z WHERE z.tenant_id=t AND z.subject=s AND z.source_job=h.source_job AND z.source_generation=h.source_generation AND z.digest=h.digest;
 IF NOT FOUND OR d.payload IS DISTINCT FROM p OR encode(sha256(convert_to(d.payload::text,'UTF8')),'hex')<>h.digest THEN RETURN; END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage z WHERE z.tenant_id=t AND z.subject=s AND z.job_id=h.source_job AND z.lease_generation=h.source_generation;
 IF NOT FOUND OR l.output_sha256 IS DISTINCT FROM p->>'sourceArtifactSHA256'
 OR snapshot_v1.a13_feeds(t,s,h.source_job,h.source_generation,l.output_sha256,'A14',j,g,
    (SELECT z.model FROM snapshot_v1.a14_hold_approval z WHERE (z.tenant_id,z.subject,z.job_id,z.generation)=(t,s,j,g)),NULL) IS DISTINCT FROM true THEN RETURN; END IF;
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
CREATE FUNCTION gm_projection_v1.a14_review_sources_current(t text,s text,j text,w text,g bigint,scope_id text,scope_gen bigint,job_sha text)
 RETURNS bigint LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE z snapshot_v1.a14_source_seal%ROWTYPE;actual record;seen integer:=0;expiry bigint:=253402300799;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.source_exact(t,s,j,g,'A14_performance_report') THEN RETURN NULL; END IF;
 -- Materialization verifies exact caller/GUC and acquires all current source
 -- locks before checking sealed metadata; no source can be replaced under it.
 FOR actual IN SELECT * FROM gm_projection_v1.a14_review_source_rows(t,s,j,w,g,scope_id,scope_gen,job_sha) LOOP
 IF seen=0 THEN
  SELECT * INTO z FROM snapshot_v1.a14_source_seal k WHERE k.tenant_id=t AND k.subject=s AND k.job_id=j AND k.generation=g;
  IF NOT FOUND OR (z.worker_actor,z.scope_id,z.scope_generation,z.job_sha) IS DISTINCT FROM (w,scope_id,scope_gen,job_sha) THEN RETURN NULL; END IF;
 END IF;
 IF (actual.source_kind='campaign_receipts' AND (actual.receipt_id,actual.digest) IS DISTINCT FROM (z.campaign_id,z.campaign_sha))
 OR (actual.source_kind='experiment_definitions' AND (actual.receipt_id,actual.digest) IS DISTINCT FROM (z.experiment_id,z.experiment_sha))
 OR (actual.source_kind='A13_validated_aggregates' AND (actual.digest,actual.producer_id) IS DISTINCT FROM (z.aggregate_digest,z.aggregate_producer)) THEN RETURN NULL; END IF;
 expiry:=least(expiry,actual.valid_until);seen:=seen+1;END LOOP;
 IF seen<>3 OR expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN NULL; END IF;
 RETURN expiry;
 END;$fn$;
CREATE FUNCTION gm_projection_v1.review_a02_a14_rows(t text,s text,j text,g bigint,k text,parent_id text)
 RETURNS TABLE(source_kind text,receipt_id text,digest text,content bytea,valid_until bigint)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE; p snapshot_v1.artifact_receipt%ROWTYPE; r snapshot_v1.role_attempt_grant%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; prov snapshot_v1.production_provider_approval%ROWTYPE; exp bigint; role_value text; n bigint;
 kinds text[]; ids text[]; digests text[]; contents bytea[];
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.source_exact(t,s,j,g,k) THEN RETURN; END IF;
 IF session_user<>'gm_plan_projector'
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
  exp:=gm_projection_v1.a02_review_sources_current(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256);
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
  exp:=gm_projection_v1.a14_review_sources_current(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256);
  IF exp IS NULL THEN RETURN; END IF;
  -- Read the source rows once. sources_current above already holds every source
  -- lock until commit; 048 evaluated the same function four more times here.
  SELECT array_agg(z.source_kind),array_agg(z.receipt_id),array_agg(z.digest),array_agg(z.content) INTO kinds,ids,digests,contents
   FROM gm_projection_v1.a14_review_source_rows(t,s,j,p.actor_id,g,r.scope_grant_id,r.scope_generation,r.role_job_sha256) z;
  IF cardinality(kinds) IS DISTINCT FROM 3 THEN RETURN; END IF;
  IF (SELECT count(*) FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g AND x.artifact_receipt_id=parent_id)<>3
  OR (SELECT count(DISTINCT x.source_sha256) FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g)<>3
  OR EXISTS(SELECT 1 FROM snapshot_v1.a14_output_source x WHERE x.tenant_id=t AND x.subject=s AND x.job_id=j AND x.generation=g
    AND NOT EXISTS(SELECT 1 FROM unnest(kinds,ids,digests) z(source_kind,receipt_id,digest) WHERE (z.source_kind,z.receipt_id,z.digest)=(x.source_kind,x.source_receipt_id,x.source_sha256))) THEN RETURN; END IF;
  RETURN QUERY SELECT z.source_kind,z.receipt_id,z.digest,z.content,exp
    FROM unnest(kinds,ids,digests,contents) z(source_kind,receipt_id,digest,content);
 END IF;
 END;$fn$;
CREATE FUNCTION gm_projection_v1.a02_a14_accepted_current(t text,s text,j text,g bigint,k text,parent_id text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE q snapshot_v1.queue_job%ROWTYPE;p snapshot_v1.artifact_receipt%ROWTYPE;verdict snapshot_v1.artifact_receipt%ROWTYPE;proof snapshot_v1.artifact_receipt%ROWTYPE;
 source_hashes text[]; expected_proof text; expected_pass text;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.source_exact(t,s,j,g,k) THEN RETURN false; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>g OR q.producer=q.reviewer THEN RETURN false; END IF;
 SELECT * INTO p FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND receipt_id=parent_id;
 IF NOT FOUND OR p.kind<>k OR p.digest<>q.draft_sha256 THEN RETURN false; END IF;
 SELECT array_agg(z.digest ORDER BY z.receipt_id) INTO source_hashes FROM gm_projection_v1.review_a02_a14_rows(t,s,j,g,k,parent_id) z
 WHERE z.digest=encode(sha256(z.content),'hex') AND z.valid_until>extract(epoch FROM clock_timestamp());
 IF cardinality(source_hashes) IS DISTINCT FROM 3 THEN RETURN false; END IF;
 SELECT x.* INTO verdict FROM snapshot_v1.artifact_receipt x WHERE x.tenant_id=t AND x.job_subject=s AND x.job_key=j AND x.generation=g
 AND x.target_id=p.receipt_id AND x.target_sha256=p.digest AND x.target_producer=p.actor_id AND x.provenance='INDEPENDENT_VERDICT'
 AND x.kind='A15_exact_artifact_verdict' AND x.actor_role='A15' AND x.actor_id=q.reviewer AND x.verdict='PASS';
 IF NOT FOUND OR verdict.actor_id=p.actor_id OR NOT snapshot_v1.artifact_actor_role(t,verdict.actor_id,'A15') THEN RETURN false; END IF;
 SELECT * INTO proof FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND receipt_id=verdict.evidence_id
 AND target_id=p.receipt_id AND target_sha256=p.digest AND target_producer=p.actor_id AND provenance='VERIFIED_TEST_EVIDENCE' AND actor_role='EVIDENCE' AND kind='exact_test_evidence';
 IF NOT FOUND OR proof.actor_id IN (p.actor_id,verdict.actor_id) OR NOT snapshot_v1.artifact_actor_role(t,proof.actor_id,'EVIDENCE') THEN RETURN false; END IF;
 expected_proof:=encode(sha256(convert_to('role-source-content-v1:'||k||':'||p.digest||':'||array_to_string(source_hashes,':'),'UTF8')),'hex');
 expected_pass:=encode(sha256(convert_to('role-source-review-pass-v1:'||p.digest||':'||proof.digest||':'||verdict.actor_id,'UTF8')),'hex');
 RETURN proof.digest=expected_proof AND verdict.digest=expected_pass;
 END;$fn$;
CREATE FUNCTION gm_projection_v1.gm_a02_a14_handoff_current(t text,s text,jk text,k text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h record;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.target_exact(t,s,jk) THEN RETURN false; END IF;
 IF session_user<>'gm_plan_projector' OR k NOT IN ('A02_market_matrix','A14_performance_report')
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.gm_subject',true),'') THEN RETURN false; END IF;
 SELECT * INTO h FROM snapshot_v1.gm_evidence_handoff WHERE tenant_id=t AND subject=s AND job_id=jk AND kind=k;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM set_config('smarton.review_subject',s,true);
 RETURN gm_projection_v1.a02_a14_accepted_current(t,s,h.source_job,h.source_generation,k,h.receipt_id);
 END;$fn$;
CREATE FUNCTION gm_projection_v1.a13_derived_source_lineage_current(t text,sub text,jk text,worker text,gen bigint,digest text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE l snapshot_v1.a13_ga4_lineage%ROWTYPE; b snapshot_v1.ga4_live_binding%ROWTYPE;
 g snapshot_v1.connector_grant%ROWTYPE; o snapshot_v1.ga4_live_observation%ROWTYPE; instant timestamptz;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.source_exact(t,sub,jk,gen,'A13_attribution_evidence') THEN RETURN false; END IF;
 IF session_user<>'gm_plan_projector'
 OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS NULL OR sub IS DISTINCT FROM nullif(current_setting('smarton.draft_subject',true),'')
 OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.draft_worker',true),'')
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR gen IS NULL OR gen NOT BETWEEN 1 AND 2
 OR digest IS NULL OR digest !~ '^[a-f0-9]{64}$' OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 SELECT x.* INTO l FROM snapshot_v1.a13_ga4_lineage x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk
 AND x.lease_generation=gen AND x.worker_actor=worker AND x.output_sha256=digest;
 IF NOT FOUND OR snapshot_v1.a13_result_allowed(t,sub,jk,worker,gen,l.account,l.source_receipt_sha256,true) IS DISTINCT FROM true THEN RETURN false; END IF;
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
 IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM snapshot_v1.known_time_zone z WHERE z.name=b.time_zone COLLATE "C" AND (clock_timestamp() AT TIME ZONE z.name) IS NOT NULL) THEN RETURN false; END IF;
 instant:=clock_timestamp();
 RETURN b.expires_at>instant AND g.expires_at>extract(epoch FROM instant)
 AND g.generation IS NOT DISTINCT FROM (SELECT max(x.generation) FROM snapshot_v1.connector_grant x
  WHERE x.tenant_id=t AND x.subject=sub AND x.source='ga4_firebase' AND x.account=l.account)
 AND b.binding_generation IS NOT DISTINCT FROM (SELECT max(x.binding_generation) FROM snapshot_v1.ga4_live_binding x
  WHERE x.tenant_id=t AND x.subject=sub AND x.account=l.account AND x.grant_generation=g.generation)
 AND o.as_of<=extract(epoch FROM instant) AND o.as_of>extract(epoch FROM instant)-172800
 AND o.day IS NOT DISTINCT FROM ((to_timestamp(o.as_of) AT TIME ZONE b.time_zone)::date-1);
 END; $fn$;
CREATE FUNCTION gm_projection_v1.gm_handoff_status(t text,sub text,jk text,k text) RETURNS text
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE h snapshot_v1.gm_evidence_handoff%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE; d snapshot_v1.artifact_receipt%ROWTYPE;
 a snapshot_v1.role_attempt%ROWTYPE; g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 verdict snapshot_v1.artifact_receipt%ROWTYPE; proof snapshot_v1.artifact_receipt%ROWTYPE; role_value text;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_projection_v1.target_exact(t,sub,jk) THEN RETURN 'MISSING'; END IF;
 IF session_user<>'gm_plan_projector' THEN RETURN 'MISSING'; END IF;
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
  IF NOT gm_projection_v1.a13_derived_source_lineage_current(t,sub,h.source_job,d.actor_id,h.source_generation,d.digest) THEN RETURN 'EXPIRED'; END IF;
 END IF;
 -- Mandatory independent current-source evidence: no legacy acceptance or historical synthetic role shortcut.
 IF role_value IN ('A01','A02','A14') THEN
   PERFORM set_config('smarton.review_subject',sub,true);
   IF role_value='A01' AND NOT EXISTS(SELECT 1 FROM gm_projection_v1.a02a14_review_a01_source(t,sub,h.source_job,h.source_generation,h.receipt_id))
      THEN RETURN 'EXPIRED'; END IF;
   IF role_value IN ('A02','A14') AND NOT gm_projection_v1.gm_a02_a14_handoff_current(t,sub,jk,k)
      THEN RETURN 'EXPIRED'; END IF;
 END IF;
 RETURN 'READY';
 END; $fn$;
-- Profile parity still holds exact canonical profile owner advisory locks.
-- Old public profile_parity first takes its unchanged exclusive metadata gate;
-- new shared projection calls the same profile owner digest helper while
-- profile_scope selects the equally exact internal shared gate based on
-- actual server lock mode. No raw helper grant added.
CREATE OR REPLACE FUNCTION gm_commitment_v1.profile_scope() RETURNS TABLE(
 enrollment_sha text,profile_tenant text,brand_version bigint,brand_sha text,goal_version bigint,goal_sha text,
 owner_cap bigint,customer_cap bigint,server_charge bigint,period_value date,expiry bigint,
 expected_brand text,expected_goals text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE e gm_commitment_v1.enrollment%ROWTYPE; b snapshot_v1.gm_evidence_bundle%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; g record; v1 jsonb; v2 jsonb;
 BEGIN
 IF session_user<>'gm_plan_projector' THEN RETURN; END IF;
 -- Actual lock mode selects equally scoped metadata proof; no lock is authority.
 IF EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid=726485108::oid AND l.objsubid=1)
 AND NOT EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.locktype='advisory' AND l.mode='ExclusiveLock' AND l.granted AND l.classid=0::oid AND l.objid=726485108::oid AND l.objsubid=1)
 THEN SELECT * INTO g FROM gm_witness_v1.locked_source_enrollment();
 ELSE SELECT * INTO g FROM gm_commitment_v1.locked_enrollment(); END IF;
 IF NOT FOUND OR g.source_access_authorized IS DISTINCT FROM false THEN RETURN; END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR gm_commitment_v1.enrollment_sha(e)<>g.enrollment_sha256 THEN RETURN; END IF;
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle x WHERE (x.tenant_id,x.subject,x.job_id)=(e.tenant,e.subject,e.job) FOR SHARE;
 IF NOT FOUND OR NOT b.active OR b.expires_at<to_timestamp(e.expiry) THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy x WHERE x.period_start=b.period_start FOR SHARE;
 IF NOT FOUND OR p.server_charge_minor IS NULL OR b.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
 OR p.cap_minor<>b.owner_cap_minor OR p.server_receipt_sha256 IS DISTINCT FROM b.server_receipt_sha256 THEN RETURN; END IF;
 SELECT x INTO v1 FROM jsonb_array_elements(e.sources) x WHERE x->>0='versioned_brand_facts';
 SELECT x INTO v2 FROM jsonb_array_elements(e.sources) x WHERE x->>0='approved_goals_caps';
 IF v1 IS NULL OR v2 IS NULL OR v1->>2<>b.brand_sha256
 OR v1->>1<>'brand-v'||b.brand_version||'-'||b.brand_sha256
 OR v2->>1<>'goals-v'||b.goal_version||'-'||(v2->>2)
 OR e.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN QUERY SELECT g.enrollment_sha256,e.tenant,b.brand_version,b.brand_sha256,b.goal_version,b.goal_sha256,
 b.owner_cap_minor,b.customer_cap_minor,p.server_charge_minor,b.period_start,e.expiry,v1->>2,v2->>2;
 END;$fn$;
CREATE FUNCTION gm_projection_v1.source_parity() RETURNS TABLE(
 enrollment_sha256 text,seal_sha256 text,source_tuple_sha256 text,brand_sha256 text,goals_caps_sha256 text,
 expires_at bigint,canonical_sources_current boolean,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE g record; later record;e gm_commitment_v1.enrollment%ROWTYPE;b snapshot_v1.gm_evidence_bundle%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE;m snapshot_v1.membership%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;
 r snapshot_v1.role_attempt_grant%ROWTYPE; x jsonb; v record; seen integer:=0; until_value bigint; alloc bigint; total numeric; ga4_until bigint; original_consent bigint;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_witness_v1.role_ok(session_user) OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 SELECT * INTO g FROM gm_witness_v1.locked_source_enrollment();
 IF NOT FOUND OR g.source_access_authorized IS DISTINCT FROM false THEN RETURN; END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR gm_commitment_v1.enrollment_sha(e)<>g.enrollment_sha256 THEN RETURN; END IF;
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle z WHERE (z.tenant_id,z.subject,z.job_id)=(e.tenant,e.subject,e.job) FOR SHARE;
 IF NOT FOUND OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<to_timestamp(e.expiry) THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy z WHERE z.period_start=b.period_start FOR SHARE;
 IF NOT FOUND OR p.server_charge_minor IS NULL OR b.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
 OR p.cap_minor<>b.owner_cap_minor OR p.server_receipt_sha256 IS DISTINCT FROM b.server_receipt_sha256 THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership z WHERE (z.tenant_id,z.subject)=(e.tenant,e.subject) FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership z WHERE (z.tenant_id,z.subject)=(e.tenant,e.worker) FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_GM' THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant z WHERE (z.tenant_id,z.subject)=(e.tenant,e.subject) FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<to_timestamp(e.expiry) THEN RETURN; END IF;
 IF snapshot_v1.gm_vault_current(e.tenant,e.model,b.customer_cap_minor) IS DISTINCT FROM true THEN RETURN; END IF;
 SELECT coalesce(sum(z.allocation_minor::numeric),0),max(z.allocation_minor) FILTER(WHERE z.tenant_id=e.tenant) INTO total,alloc FROM snapshot_v1.tenant_model_allocation z WHERE z.period_start=b.period_start;
 IF alloc IS DISTINCT FROM b.customer_cap_minor OR total+p.server_charge_minor>p.cap_minor THEN RETURN; END IF;
 PERFORM set_config('smarton.gm_subject',e.subject,true);
 FOR x IN SELECT z FROM jsonb_array_elements(e.sources) z WHERE z->>0 LIKE 'A%' ORDER BY z->>0 LOOP
  IF gm_projection_v1.gm_handoff_status(e.tenant,e.subject,e.job,x->>0)<>'READY' THEN RETURN; END IF;
  SELECT * INTO r FROM snapshot_v1.role_attempt_grant z WHERE (z.tenant_id,z.subject,z.job_id,z.lease_generation)=(e.tenant,e.subject,x->>3,(x->>4)::bigint) FOR SHARE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM set_config('smarton.review_subject',e.subject,true);
  IF x->>0='A01_competitor_profile' THEN
   SELECT y.expiry INTO until_value FROM gm_projection_v1.a02a14_review_a01_source(e.tenant,e.subject,x->>3,(x->>4)::bigint,x->>1) y;
  ELSIF x->>0='A02_market_matrix' THEN
   until_value:=gm_projection_v1.a02_review_sources_current(e.tenant,e.subject,x->>3,x->>5,(x->>4)::bigint,r.scope_grant_id,r.scope_generation,r.role_job_sha256);
  ELSIF x->>0='A14_performance_report' THEN
   until_value:=gm_projection_v1.a14_review_sources_current(e.tenant,e.subject,x->>3,x->>5,(x->>4)::bigint,r.scope_grant_id,r.scope_generation,r.role_job_sha256);
  ELSIF x->>0='A13_attribution_evidence' THEN
   IF snapshot_v1.a13_feeds(e.tenant,e.subject,x->>3,(x->>4)::bigint,x->>2,'GM',e.job,e.generation,e.model,NULL) IS DISTINCT FROM true THEN RETURN; END IF;
   SELECT least(floor(extract(epoch FROM gb.expires_at))::bigint,cg.expires_at,o.as_of+172800) INTO ga4_until
    FROM snapshot_v1.a13_ga4_lineage l JOIN snapshot_v1.ga4_live_binding gb ON (gb.tenant_id,gb.subject,gb.account,gb.grant_generation,gb.binding_generation,gb.binding_sha256)=(l.tenant_id,l.subject,l.account,l.grant_generation,l.binding_generation,l.binding_sha256)
    JOIN snapshot_v1.connector_grant cg ON (cg.tenant_id,cg.subject,cg.account,cg.source,cg.generation)=(l.tenant_id,l.subject,l.account,'ga4_firebase',l.grant_generation)
    JOIN snapshot_v1.ga4_live_observation o ON (o.tenant_id,o.subject,o.account,o.receipt_sha256)=(l.tenant_id,l.subject,l.account,l.source_receipt_sha256)
    WHERE (l.tenant_id,l.subject,l.job_id,l.lease_generation,l.output_sha256)=(e.tenant,e.subject,x->>3,(x->>4)::bigint,x->>2);
   SELECT c.consent_until INTO original_consent FROM snapshot_v1.a13_provider_consent c WHERE (c.tenant_id,c.subject,c.job_id,c.generation)=(e.tenant,e.subject,x->>3,(x->>4)::bigint);
   IF ga4_until IS NULL OR original_consent IS NULL THEN RETURN; END IF;
   until_value:=least(ga4_until,original_consent);
  ELSE RETURN; END IF;
  IF until_value IS NULL OR until_value<e.expiry THEN RETURN; END IF;
  seen:=seen+1;
 END LOOP;
 IF seen<>4 THEN RETURN; END IF;
 SELECT * INTO v FROM profile_v1.gm_plan_profile_commitments();
 IF NOT FOUND OR v.enrollment_sha<>g.enrollment_sha256 OR v.expires_at<>g.expires_at THEN RETURN; END IF;
 SELECT * INTO later FROM gm_witness_v1.locked_source_enrollment();
 IF NOT FOUND OR (later.enrollment_sha256,later.seal_sha256,later.source_tuple_sha256,later.expires_at) IS DISTINCT FROM (g.enrollment_sha256,g.seal_sha256,g.source_tuple_sha256,g.expires_at)
 OR e.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 -- All canonical source checks under same shared source tx. Still NO raw
 -- read or storage authority: actual broker/custodian channel and owner
 -- exact final dispatch plan remain separate gates.
 RETURN QUERY SELECT g.enrollment_sha256,g.seal_sha256,g.source_tuple_sha256,v.brand_sha256,v.goals_caps_sha256,g.expires_at,true,false,false;
 END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_projection_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_projection_v1 TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_projection_v1.source_parity() TO gm_plan_projector;
RESET ROLE;
COMMIT;
