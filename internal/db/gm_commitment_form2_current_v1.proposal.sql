-- Review-only managed-source form2 prerequisite for the exact independent
-- GM enrollment. Legacy canonical source_parity() and old manual fixture
-- remain unchanged; callers requiring managed GA4 proof must additionally
-- require this result. No manifest/provider/hold/raw access authorization.
BEGIN;
DO $pre$ BEGIN
 IF to_regprocedure('gm_witness_v1.locked_source_enrollment()') IS NULL
 OR to_regprocedure('gm_projection_v1.a13_derived_source_lineage_current(text,text,text,text,bigint,text)') IS NULL
 OR to_regclass('snapshot_v1.ga4_live_request_form') IS NULL
 OR to_regclass('snapshot_v1.ga4_live_setup_proof') IS NULL
 OR to_regclass('snapshot_v1.ga4_live_credential') IS NULL
 THEN RAISE EXCEPTION 'reviewed GM source parity and form2 tables required'; END IF;
END;$pre$;
CREATE SCHEMA gm_form2_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_form2_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;
CREATE FUNCTION gm_form2_v1.binding_exact(t text,s text,a text,g bigint,bg bigint) RETURNS boolean
 LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT session_user='gm_plan_projector' AND EXISTS(SELECT 1 FROM snapshot_v1.a13_ga4_lineage l WHERE
 (l.tenant_id,l.subject,l.account,l.grant_generation,l.binding_generation)=(t,s,a,g,bg)
 AND gm_projection_v1.parent_exact(l.tenant_id,l.subject,l.job_id,l.lease_generation,l.artifact_receipt_id,l.output_sha256,l.worker_actor))
 $f$;
CREATE POLICY gm_form2_exact_read ON snapshot_v1.ga4_live_request_form FOR SELECT TO snapshot_owner
 USING(gm_projection_v1.ga4_receipt_exact(ga4_live_request_form.tenant_id,ga4_live_request_form.subject,ga4_live_request_form.receipt_sha256));
CREATE POLICY gm_form2_exact_read ON snapshot_v1.ga4_live_setup_proof FOR SELECT TO snapshot_owner
 USING(gm_projection_v1.ga4_receipt_exact(ga4_live_setup_proof.tenant_id,ga4_live_setup_proof.subject,ga4_live_setup_proof.receipt_sha256));
-- All generations of the ONE exact enrolled account/grant/binding tuple are
-- visible internally to determine latest generation, not to expose credentials.
CREATE POLICY gm_form2_exact_read ON snapshot_v1.ga4_live_credential FOR SELECT TO snapshot_owner
 USING(gm_form2_v1.binding_exact(ga4_live_credential.tenant_id,ga4_live_credential.subject,ga4_live_credential.account,ga4_live_credential.grant_generation,ga4_live_credential.binding_generation));
CREATE POLICY gm_form2_exact_lock ON snapshot_v1.ga4_live_credential FOR UPDATE TO snapshot_owner
 USING(gm_form2_v1.binding_exact(ga4_live_credential.tenant_id,ga4_live_credential.subject,ga4_live_credential.account,ga4_live_credential.grant_generation,ga4_live_credential.binding_generation)) WITH CHECK(false);
CREATE FUNCTION gm_form2_v1.current() RETURNS TABLE(
 enrollment_sha256 text,expires_at bigint,form2_current boolean,source_access_authorized boolean,storage_read_authorized boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 DECLARE g record;e gm_commitment_v1.enrollment%ROWTYPE;src jsonb;l snapshot_v1.a13_ga4_lineage%ROWTYPE;
 b snapshot_v1.ga4_live_binding%ROWTYPE;o snapshot_v1.ga4_live_observation%ROWTYPE;f snapshot_v1.ga4_live_request_form%ROWTYPE;
 p snapshot_v1.ga4_live_setup_proof%ROWTYPE;v record;
 BEGIN
 IF session_user<>'gm_plan_projector' OR NOT gm_witness_v1.role_ok(session_user) THEN RETURN; END IF;
 SELECT * INTO g FROM gm_witness_v1.locked_source_enrollment();
 IF NOT FOUND OR g.source_access_authorized IS DISTINCT FROM false THEN RETURN; END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton FOR SHARE;
 IF NOT FOUND OR gm_commitment_v1.enrollment_sha(e)<>g.enrollment_sha256 THEN RETURN; END IF;
 SELECT z INTO src FROM jsonb_array_elements(e.sources) z WHERE z->>0='A13_attribution_evidence';
 IF src IS NULL THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',e.tenant,true);PERFORM set_config('smarton.draft_subject',e.subject,true);PERFORM set_config('smarton.draft_worker',src->>5,true);
 IF gm_projection_v1.a13_derived_source_lineage_current(e.tenant,e.subject,src->>3,src->>5,(src->>4)::bigint,src->>2) IS DISTINCT FROM true THEN RETURN; END IF;
 SELECT * INTO l FROM snapshot_v1.a13_ga4_lineage x WHERE (x.tenant_id,x.subject,x.job_id,x.lease_generation,x.worker_actor,x.output_sha256,x.artifact_receipt_id)
 =(e.tenant,e.subject,src->>3,(src->>4)::bigint,src->>5,src->>2,src->>1);
 IF NOT FOUND THEN RETURN; END IF;
 -- Same canonical GA4 replacement/credential generation advisory lock as
 -- managed A13/A14. Current lineage already holds binding/grant rows.
 PERFORM snapshot_v1.ga4_scope_lock(e.tenant,e.subject,l.account);
 SELECT * INTO b FROM snapshot_v1.ga4_live_binding x WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation,x.binding_sha256)
 =(e.tenant,e.subject,l.account,l.grant_generation,l.binding_generation,l.binding_sha256) FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT b.active THEN RETURN; END IF;
 SELECT x.* INTO o FROM snapshot_v1.ga4_live_observation x JOIN snapshot_v1.ga4_live_ok z USING(tenant_id,subject,receipt_sha256)
 WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation,x.binding_sha256,x.receipt_sha256)
 =(e.tenant,e.subject,l.account,l.grant_generation,l.binding_generation,l.binding_sha256,l.source_receipt_sha256) AND z.decision='OK';
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO f FROM snapshot_v1.ga4_live_request_form x WHERE (x.tenant_id,x.subject,x.receipt_sha256)=(e.tenant,e.subject,l.source_receipt_sha256);
 IF NOT FOUND OR f.form<>2 THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.ga4_live_setup_proof x WHERE (x.tenant_id,x.subject,x.receipt_sha256)=(e.tenant,e.subject,l.source_receipt_sha256);
 IF NOT FOUND OR p.observed_at>o.as_of OR p.observed_at<o.as_of-120
 OR p.request_sha256 IS DISTINCT FROM sha256(convert_to(format('GET https://analyticsadmin.googleapis.com/v1beta/properties/%s/dataStreams/%s',b.property_id,b.stream_id),'UTF8')) THEN RETURN; END IF;
 SELECT x.credential_generation,x.credential_sha256,x.property_id,x.stream_id,x.active,x.expires_at INTO v
 FROM snapshot_v1.ga4_live_credential x WHERE (x.tenant_id,x.subject,x.account,x.grant_generation,x.binding_generation)
 =(e.tenant,e.subject,l.account,l.grant_generation,l.binding_generation) ORDER BY x.credential_generation DESC LIMIT 1 FOR SHARE NOWAIT;
 IF NOT FOUND OR NOT v.active OR (v.credential_generation,v.credential_sha256,v.property_id,v.stream_id)
 IS DISTINCT FROM (f.credential_generation,f.credential_sha256,b.property_id,b.stream_id)
 OR v.expires_at<=clock_timestamp() OR floor(extract(epoch FROM v.expires_at))::bigint<e.expiry THEN RETURN; END IF;
 IF o.receipt_sha256 IS DISTINCT FROM sha256(convert_to(jsonb_build_array('ga4-stream-proven-1',e.tenant,e.subject,o.account,o.grant_generation,o.binding_generation,
 encode(o.binding_sha256,'hex'),b.property_id,b.stream_id,b.platform,encode(o.request_sha256,'hex'),encode(o.response_sha256,'hex'),to_char(o.day,'YYYY-MM-DD'),o.as_of,o.total,
 encode(f.credential_sha256,'hex'),f.credential_generation,encode(p.request_sha256,'hex'),encode(p.response_sha256,'hex'),p.observed_at,'OK')::text,'UTF8')) THEN RETURN; END IF;
 IF e.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN; END IF;
 RETURN QUERY SELECT g.enrollment_sha256,e.expiry,true,false,false;
 END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_form2_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_form2_v1 TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_form2_v1.current() TO gm_plan_projector;
RESET ROLE;
COMMIT;
