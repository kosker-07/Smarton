-- 032 review-only scoped proof. No reserve, claim, request, permit, dispatch, network or queue mutation.
-- The only new role capability is a narrow digest-only sibling of exact 029 input materialization.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE FUNCTION snapshot_v1.gm_scoped_input_proof(t text,sub text,jk text,w text,scope_id text,expected_generation bigint,phase text)
 RETURNS TABLE(seal_sha256 text,source_tuple_sha256 text,expires_at bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE b snapshot_v1.gm_evidence_bundle%ROWTYPE; m snapshot_v1.membership%ROWTYPE; j snapshot_v1.queue_job%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;
 p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; v snapshot_v1.customer_api_vault%ROWTYPE; alloc bigint; total numeric;
 g snapshot_v1.gm_evidence_handoff%ROWTYPE; a snapshot_v1.artifact_receipt%ROWTYPE; src text; brand bytea; goals bytea; cap_contents bytea; expiry bigint; brand_exp bigint; goal_exp bigint; source_exp bigint; ga4_exp bigint; sealed_sha text; refs jsonb; full_refs jsonb;
 BEGIN
 IF session_user<>'gm_input_reader' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR sub IS NULL OR sub !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR w IS NULL OR w !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR jk IS NULL OR jk !~ '^[A-Za-z0-9_-]{1,64}$' OR scope_id IS NULL OR scope_id !~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'
 OR phase IS NULL OR phase NOT IN ('PLANNED','RUNNING') OR expected_generation IS NULL OR expected_generation NOT BETWEEN 1 AND 2 OR w IS DISTINCT FROM nullif(current_setting('smarton.gm_worker',true),'') OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 PERFORM set_config('smarton.gm_subject',sub,true);
 SELECT * INTO b FROM snapshot_v1.gm_evidence_bundle WHERE tenant_id=t AND subject=sub AND job_id=jk FOR SHARE;
 IF NOT FOUND OR b.worker_actor<>w OR b.scope_grant_id<>scope_id OR NOT b.active OR NOT b.model_input_authorized OR b.expires_at<=clock_timestamp() THEN RETURN; END IF;
 sealed_sha:=snapshot_v1.gm_bundle_digest(t,sub,jk);
 IF sealed_sha IS NULL OR NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_evidence_seal s WHERE s.tenant_id=t AND s.subject=sub AND s.job_id=jk AND s.bundle_sha256=sealed_sha) THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=b.period_start FOR SHARE;
 IF NOT FOUND OR p.server_charge_minor IS NULL OR b.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
 OR p.cap_minor<>b.owner_cap_minor OR p.server_receipt_sha256 IS DISTINCT FROM b.server_receipt_sha256 THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'viewer' THEN RETURN; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=w FOR SHARE;
 IF NOT FOUND OR NOT m.active OR m.member_role<>'artifact_producer_GM' THEN RETURN; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RETURN; END IF;
 SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR SHARE;
 IF NOT FOUND OR j.kind<>'strategy_draft' OR j.deadline<=clock_timestamp()
 OR (phase='PLANNED' AND (j.state<>'PLANNED' OR j.generation+1<>expected_generation
  OR j.lease_owner IS NOT NULL OR j.lease_until IS NOT NULL OR (j.retry_at IS NOT NULL AND j.retry_at>clock_timestamp())))
 OR (phase='RUNNING' AND (j.state<>'RUNNING' OR j.generation<>expected_generation OR j.lease_owner IS DISTINCT FROM w OR j.lease_until IS NULL OR j.lease_until<=clock_timestamp())) THEN RETURN; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=sub AND x.kind='strategy_draft' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>jk))) THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
 IF NOT FOUND OR NOT v.active OR v.monthly_cap_minor IS DISTINCT FROM b.customer_cap_minor THEN RETURN; END IF;
 SELECT coalesce(sum(allocation_minor::numeric),0),max(allocation_minor) FILTER(WHERE tenant_id=t) INTO total,alloc FROM snapshot_v1.tenant_model_allocation WHERE period_start=b.period_start;
 IF alloc IS DISTINCT FROM b.customer_cap_minor OR total+p.server_charge_minor>p.cap_minor THEN RETURN; END IF;
 -- Do not disclose even one payload until all four accepted source receipts
 -- and both current approved profile versions match the same bundle.
 FOREACH src IN ARRAY ARRAY['A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report'] LOOP
  IF snapshot_v1.gm_handoff_status(t,sub,jk,src)<>'READY' THEN RETURN; END IF;
 END LOOP;
 brand:=profile_v1.gm_pinned_payload(t,'brand',b.brand_version,b.brand_sha256);
 goals:=profile_v1.gm_pinned_payload(t,'goal',b.goal_version,b.goal_sha256);
 IF brand IS NULL OR goals IS NULL OR encode(sha256(brand),'hex')<>b.brand_sha256 OR encode(sha256(goals),'hex')<>b.goal_sha256 THEN RETURN; END IF;
 cap_contents:=convert_to(jsonb_build_object('goals',convert_from(goals,'UTF8')::jsonb,'currency','USD','owner_cap_minor',b.owner_cap_minor,
  'customer_cap_minor',b.customer_cap_minor,'measured_server_charge_minor',p.server_charge_minor,'period_start',to_char(b.period_start,'YYYY-MM-DD'),
  'goal_version',b.goal_version)::text,'UTF8');
 brand_exp:=profile_v1.gm_pinned_expiry(t,'brand',b.brand_version,b.brand_sha256);
 goal_exp:=profile_v1.gm_pinned_expiry(t,'goal',b.goal_version,b.goal_sha256);
 SELECT min(floor(extract(epoch FROM a0.issued_at+interval '24 hours'))::bigint) INTO source_exp
 FROM snapshot_v1.gm_evidence_handoff s JOIN snapshot_v1.artifact_receipt a0 ON a0.tenant_id=s.tenant_id AND a0.receipt_id=s.receipt_id
 WHERE s.tenant_id=t AND s.subject=sub AND s.job_id=jk;
 SELECT least(floor(extract(epoch FROM gb.expires_at))::bigint,cg.expires_at,o.as_of+172800) INTO ga4_exp
 FROM snapshot_v1.gm_evidence_handoff s JOIN snapshot_v1.a13_ga4_lineage l ON l.tenant_id=s.tenant_id AND l.subject=s.subject AND l.job_id=s.source_job AND l.lease_generation=s.source_generation AND l.output_sha256=s.output_sha256
 JOIN snapshot_v1.ga4_live_binding gb ON gb.tenant_id=l.tenant_id AND gb.subject=l.subject AND gb.account=l.account AND gb.grant_generation=l.grant_generation AND gb.binding_generation=l.binding_generation AND gb.binding_sha256=l.binding_sha256
 JOIN snapshot_v1.connector_grant cg ON cg.tenant_id=l.tenant_id AND cg.subject=l.subject AND cg.account=l.account AND cg.source='ga4_firebase' AND cg.generation=l.grant_generation
 JOIN snapshot_v1.ga4_live_observation o ON o.tenant_id=l.tenant_id AND o.subject=l.subject AND o.account=l.account AND o.receipt_sha256=l.source_receipt_sha256
 WHERE s.tenant_id=t AND s.subject=sub AND s.job_id=jk AND s.kind='A13_attribution_evidence';
 IF brand_exp IS NULL OR goal_exp IS NULL OR source_exp IS NULL OR ga4_exp IS NULL THEN RETURN; END IF;
 expiry:=least(floor(extract(epoch FROM least(b.expires_at,q.expires_at,j.deadline,CASE WHEN phase='RUNNING' THEN j.lease_until ELSE j.deadline END)))::bigint,brand_exp,goal_exp,source_exp,ga4_exp);
 IF expiry<=extract(epoch FROM clock_timestamp()) OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=sub AND x.kind='strategy_draft' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>jk))) THEN RETURN; END IF;
 -- The two committed versioned-profile descriptors and four exact
 -- handoff descriptors are hashed in deterministic kind order. No payload
 -- or private receipt metadata is disclosed by this proof function.
 SELECT jsonb_agg(jsonb_build_array(x.kind,x.receipt_id,x.output_sha256) ORDER BY x.kind) INTO refs
 FROM snapshot_v1.gm_evidence_handoff x WHERE x.tenant_id=t AND x.subject=sub AND x.job_id=jk;
 IF refs IS NULL OR jsonb_array_length(refs)<>4 THEN RETURN; END IF;
 SELECT jsonb_agg(z.val ORDER BY (z.val->>0) COLLATE "C") INTO full_refs FROM jsonb_array_elements(
 refs||jsonb_build_array(jsonb_build_array('versioned_brand_facts','brand-v'||b.brand_version||'-'||b.brand_sha256,b.brand_sha256),
 jsonb_build_array('approved_goals_caps','goals-v'||b.goal_version||'-'||encode(sha256(cap_contents),'hex'),encode(sha256(cap_contents),'hex')))) AS z(val);
 IF jsonb_array_length(full_refs)<>6 THEN RETURN; END IF;
 RETURN QUERY SELECT sealed_sha,encode(sha256(convert_to(full_refs::text,'UTF8')),'hex'),expiry;
 END; $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_scoped_input_proof(text,text,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.gm_scoped_input_proof(text,text,text,text,text,bigint,text) TO gm_input_reader;
COMMIT;
