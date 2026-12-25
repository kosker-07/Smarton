-- Additive A14 hold-only proof of current form-2 A13 GA4 receipt.
-- Install after ga4_answer_stream_v1, ga4_setup_proof_v1 and A14 manifest hold bridge.
-- No caller privilege expansion, no result consent minted, no provider authority.
BEGIN;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['ga4_live_request_form','ga4_live_setup_proof'] LOOP
  EXECUTE format('CREATE POLICY manifest_a14_exact_form2_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''a14_hold_writer'' AND tenant_id=nullif(current_setting(''smarton.run_tenant'',true),'''') AND subject=nullif(current_setting(''smarton.request_subject'',true),'''') AND encode(receipt_sha256,''hex'')=nullif(current_setting(''smarton.manifest_a14_ga4_receipt'',true),''''))',tab);
 END LOOP;
END $p$;
CREATE POLICY manifest_a14_exact_credential_read ON snapshot_v1.ga4_live_credential FOR SELECT TO snapshot_owner USING(session_user='a14_hold_writer' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND account=nullif(current_setting('smarton.manifest_a14_ga4_account',true),'') AND grant_generation::text=nullif(current_setting('smarton.manifest_a14_ga4_grant',true),'') AND binding_generation::text=nullif(current_setting('smarton.manifest_a14_ga4_binding',true),''));
CREATE POLICY manifest_a14_exact_credential_lock ON snapshot_v1.ga4_live_credential FOR UPDATE TO snapshot_owner USING(session_user='a14_hold_writer' AND tenant_id=nullif(current_setting('smarton.run_tenant',true),'') AND subject=nullif(current_setting('smarton.request_subject',true),'') AND account=nullif(current_setting('smarton.manifest_a14_ga4_account',true),'') AND grant_generation::text=nullif(current_setting('smarton.manifest_a14_ga4_grant',true),'') AND binding_generation::text=nullif(current_setting('smarton.manifest_a14_ga4_binding',true),'')) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.manifest_a14_latest_ga4_fence() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE h snapshot_v1.a14_aggregate_handoff%ROWTYPE;l snapshot_v1.a13_ga4_lineage%ROWTYPE;
 b snapshot_v1.ga4_live_binding%ROWTYPE;o snapshot_v1.ga4_live_observation%ROWTYPE;
 f snapshot_v1.ga4_live_request_form%ROWTYPE;p snapshot_v1.ga4_live_setup_proof%ROWTYPE;
 v snapshot_v1.ga4_live_credential%ROWTYPE;approval snapshot_v1.a14_hold_approval%ROWTYPE;
BEGIN
 IF session_user<>'a14_hold_writer' THEN RETURN NEW;END IF;
 PERFORM set_config('smarton.run_tenant',NEW.tenant_id,true);PERFORM set_config('smarton.request_subject',NEW.subject,true);
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.customer_strategy_manifest_a14_plan x WHERE (x.tenant_id,x.subject,x.job_id)=(NEW.tenant_id,NEW.subject,NEW.job_id)) THEN RETURN NEW;END IF;
 -- The earlier manifest_a14_hold_binding_fence and canonical reserve already proved the exact source seal,
 -- independent result consent, accepted A13 artifact and current GA4 scope/binding/grant under locks.
 SELECT * INTO approval FROM snapshot_v1.a14_hold_approval x WHERE (x.tenant_id,x.subject,x.job_id,x.generation,x.reservation_id)=(NEW.tenant_id,NEW.subject,NEW.job_id,NEW.generation,NEW.reservation_id);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 form2 hold approval missing' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.tenant',NEW.tenant_id,true);PERFORM set_config('smarton.a14_history_subject',NEW.subject,true);PERFORM set_config('smarton.aggregate_subject',NEW.subject,true);
 SELECT * INTO h FROM snapshot_v1.a14_aggregate_handoff x WHERE (x.tenant_id,x.subject,x.target_job,x.worker_actor)=(NEW.tenant_id,NEW.subject,NEW.job_id,approval.worker_actor);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 form2 handoff missing' USING ERRCODE='42501';END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation)=(NEW.tenant_id,NEW.subject,h.source_job,h.source_generation);
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 form2 lineage missing' USING ERRCODE='42501';END IF;
 -- This is the same exact GA4 scope lock as canonical lineage and credential insertion.
 PERFORM snapshot_v1.ga4_scope_lock(NEW.tenant_id,NEW.subject,l.account);
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding x WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation,x.binding_sha256)=(NEW.tenant_id,NEW.subject,l.account,l.grant_generation,l.binding_generation,l.binding_sha256) FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT b.active THEN RAISE EXCEPTION 'manifest A14 form2 binding missing' USING ERRCODE='42501';END IF;
 SELECT x.* INTO o FROM snapshot_v1.ga4_live_observation x JOIN snapshot_v1.ga4_live_ok k USING(tenant_id,subject,receipt_sha256) WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation,x.binding_sha256,x.receipt_sha256)=(NEW.tenant_id,NEW.subject,l.account,l.grant_generation,l.binding_generation,l.binding_sha256,l.source_receipt_sha256) AND k.decision='OK';
 IF NOT FOUND THEN RAISE EXCEPTION 'manifest A14 form2 receipt missing' USING ERRCODE='42501';END IF;
 PERFORM set_config('smarton.manifest_a14_ga4_receipt',encode(l.source_receipt_sha256,'hex'),true);
 PERFORM set_config('smarton.manifest_a14_ga4_account',l.account,true);
 PERFORM set_config('smarton.manifest_a14_ga4_grant',l.grant_generation::text,true);
 PERFORM set_config('smarton.manifest_a14_ga4_binding',l.binding_generation::text,true);
 SELECT * INTO f FROM snapshot_v1.ga4_live_request_form x WHERE (x.tenant_id,x.subject,x.receipt_sha256)=(NEW.tenant_id,NEW.subject,l.source_receipt_sha256);
 IF NOT FOUND OR f.form<>2 THEN RAISE EXCEPTION 'manifest A14 form2 request missing' USING ERRCODE='42501';END IF;
 SELECT * INTO p FROM snapshot_v1.ga4_live_setup_proof x WHERE (x.tenant_id,x.subject,x.receipt_sha256)=(NEW.tenant_id,NEW.subject,l.source_receipt_sha256);
 IF NOT FOUND OR p.observed_at>o.as_of OR p.observed_at<o.as_of-120 OR p.request_sha256 IS DISTINCT FROM sha256(convert_to(format('GET https://analyticsadmin.googleapis.com/v1beta/properties/%s/dataStreams/%s',b.property_id,b.stream_id),'UTF8')) THEN RAISE EXCEPTION 'manifest A14 form2 setup proof invalid' USING ERRCODE='42501';END IF;
 SELECT * INTO v FROM snapshot_v1.ga4_live_credential x WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation)=(NEW.tenant_id,NEW.subject,l.account,l.grant_generation,l.binding_generation) ORDER BY x.credential_generation DESC LIMIT 1 FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT v.active OR (v.credential_generation,v.credential_sha256,v.property_id,v.stream_id) IS DISTINCT FROM (f.credential_generation,f.credential_sha256,b.property_id,b.stream_id)
 OR v.expires_at<=clock_timestamp() OR greatest(approval.lease_until,approval.grant_expiry,approval.reservation_expiry)>floor(extract(epoch FROM v.expires_at))::bigint THEN RAISE EXCEPTION 'manifest A14 form2 credential changed' USING ERRCODE='42501';END IF;
 IF o.receipt_sha256 IS DISTINCT FROM sha256(convert_to(jsonb_build_array('ga4-stream-proven-1',NEW.tenant_id,NEW.subject,o.account,o.grant_generation,o.binding_generation,encode(o.binding_sha256,'hex'),b.property_id,b.stream_id,b.platform,encode(o.request_sha256,'hex'),encode(o.response_sha256,'hex'),to_char(o.day,'YYYY-MM-DD'),o.as_of,o.total,encode(f.credential_sha256,'hex'),f.credential_generation,encode(p.request_sha256,'hex'),encode(p.response_sha256,'hex'),p.observed_at,'OK')::text,'UTF8')) THEN RAISE EXCEPTION 'manifest A14 form2 receipt proof mismatch' USING ERRCODE='42501';END IF;
 RETURN NEW;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.manifest_a14_latest_ga4_fence() FROM PUBLIC;
CREATE TRIGGER manifest_a14_latest_ga4_fence BEFORE INSERT ON snapshot_v1.a14_hold_binding FOR EACH ROW EXECUTE FUNCTION snapshot_v1.manifest_a14_latest_ga4_fence();
COMMIT;
