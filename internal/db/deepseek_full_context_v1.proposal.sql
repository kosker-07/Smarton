-- Additive private proposal, applied only after deepseek_strategy_v1.proposal.sql.
-- NO canonical ledger registration, no activation, no provider call.
-- Only deepseek-flash + GM + gpt-primary may admit the full 1048576 token context.
-- Every other model keeps the canonical 100000 limit.
-- Worst case: ceil((1048576*300000 + 4096*1200000)/1000000) = 319488 micro-USD.
-- An earlier DeepSeek dispatch would default to 'openai'. Forced row security hides
-- such rows from the owner, so foreign key validation alone does not stop this.
-- Force is lifted for these four locked tables inside this transaction only; the
-- explicit check below refuses, and everything rolls back. Nothing is relabelled.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
LOCK TABLE snapshot_v1.production_provider_approval,snapshot_v1.production_dispatch,snapshot_v1.production_usage_receipt,snapshot_v1.deepseek_dispatch_binding IN ACCESS EXCLUSIVE MODE;
ALTER TABLE snapshot_v1.production_provider_approval NO FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.production_dispatch NO FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.production_usage_receipt NO FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_dispatch_binding NO FORCE ROW LEVEL SECURITY;
DO $check$
 BEGIN
 IF EXISTS(SELECT 1 FROM snapshot_v1.deepseek_dispatch_binding) OR EXISTS(
  SELECT 1 FROM snapshot_v1.production_dispatch d JOIN snapshot_v1.production_provider_approval p USING(tenant_id,subject,job_id)
  WHERE p.model='deepseek-flash') THEN RAISE EXCEPTION 'prior deepseek dispatch requires reviewed migration'; END IF;
 END;
$check$;
ALTER TABLE snapshot_v1.role_attempt_grant DROP CONSTRAINT role_attempt_grant_max_input_tokens_check;
ALTER TABLE snapshot_v1.role_attempt_grant ADD CONSTRAINT provider_context_limit CHECK(
 (model<>'deepseek-flash' AND max_input_tokens BETWEEN 1 AND 100000)
 OR (NOT fixture_only AND model='deepseek-flash' AND role='GM' AND route='gpt-primary' AND policy_version='gm-strategy-v2'
  AND max_input_tokens BETWEEN 1 AND 1048576 AND max_output_tokens<=4096));
-- The approval marker is derived from the approved model and cannot be supplied.
ALTER TABLE snapshot_v1.production_provider_approval ADD COLUMN provider text NOT NULL
 GENERATED ALWAYS AS (CASE WHEN model='deepseek-flash' THEN 'deepseek' ELSE 'openai' END) STORED;
ALTER TABLE snapshot_v1.production_provider_approval DROP CONSTRAINT production_provider_approval_approved_input_tokens_check;
ALTER TABLE snapshot_v1.production_provider_approval ADD CONSTRAINT provider_context_limit CHECK(
 approved_input_tokens BETWEEN 1 AND 100000 OR (model='deepseek-flash' AND approved_input_tokens BETWEEN 1 AND 1048576));
ALTER TABLE snapshot_v1.production_provider_approval ADD CONSTRAINT approval_provider_identity
 UNIQUE(tenant_id,subject,job_id,lease_generation,request_sha256,payload_sha256,configuration_sha256,provider);
ALTER TABLE snapshot_v1.production_dispatch ADD COLUMN provider text NOT NULL DEFAULT 'openai' CHECK(provider IN ('openai','deepseek'));
ALTER TABLE snapshot_v1.production_dispatch DROP CONSTRAINT production_dispatch_approved_input_tokens_check;
ALTER TABLE snapshot_v1.production_dispatch ADD CONSTRAINT provider_context_limit CHECK(
 (provider='openai' AND approved_input_tokens BETWEEN 1 AND 100000)
 OR (provider='deepseek' AND approved_input_tokens BETWEEN 1 AND 1048576 AND max_output_tokens<=4096));
ALTER TABLE snapshot_v1.production_dispatch ADD CONSTRAINT dispatch_provider_identity
 UNIQUE(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,provider);
ALTER TABLE snapshot_v1.deepseek_dispatch_binding ADD COLUMN provider text NOT NULL DEFAULT 'deepseek' CHECK(provider='deepseek');
ALTER TABLE snapshot_v1.deepseek_dispatch_binding ADD CONSTRAINT exact_provider_dispatch
 FOREIGN KEY(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,provider)
 REFERENCES snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,provider);
ALTER TABLE snapshot_v1.deepseek_dispatch_binding ADD CONSTRAINT exact_provider_approval
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation,request_sha256,payload_sha256,configuration_sha256,provider)
 REFERENCES snapshot_v1.production_provider_approval(tenant_id,subject,job_id,lease_generation,request_sha256,payload_sha256,configuration_sha256,provider);
ALTER TABLE snapshot_v1.production_usage_receipt ADD COLUMN provider text NOT NULL DEFAULT 'openai' CHECK(provider IN ('openai','deepseek'));
ALTER TABLE snapshot_v1.production_usage_receipt DROP CONSTRAINT production_usage_receipt_input_tokens_check;
ALTER TABLE snapshot_v1.production_usage_receipt ADD CONSTRAINT provider_context_limit CHECK(
 (provider='openai' AND input_tokens BETWEEN 1 AND 100000)
 OR (provider='deepseek' AND input_tokens BETWEEN 1 AND 1048576 AND output_tokens<=4096 AND input_tokens+output_tokens<=1048576));
ALTER TABLE snapshot_v1.production_usage_receipt ADD CONSTRAINT exact_provider_dispatch
 FOREIGN KEY(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,provider)
 REFERENCES snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,provider);
ALTER TABLE snapshot_v1.production_provider_approval FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.production_dispatch FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.production_usage_receipt FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_dispatch_binding FORCE ROW LEVEL SECURITY;
CREATE FUNCTION snapshot_v1.provider_dispatch_guard() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_provider_approval p
  WHERE (p.tenant_id,p.subject,p.job_id,p.request_sha256,p.payload_sha256,p.configuration_sha256,p.provider)=
  (NEW.tenant_id,NEW.subject,NEW.job_id,NEW.request_sha256,NEW.payload_sha256,NEW.configuration_sha256,NEW.provider))
 THEN RAISE EXCEPTION 'dispatch provider unconfirmed'; END IF;
 RETURN NEW;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.provider_dispatch_guard() FROM PUBLIC;
CREATE TRIGGER provider_dispatch_guard BEFORE INSERT ON snapshot_v1.production_dispatch
 FOR EACH ROW EXECUTE FUNCTION snapshot_v1.provider_dispatch_guard();
CREATE FUNCTION snapshot_v1.provider_marker_immutable() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF NEW.provider IS DISTINCT FROM OLD.provider THEN RAISE EXCEPTION 'provider marker immutable'; END IF;
 RETURN NEW;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.provider_marker_immutable() FROM PUBLIC;
CREATE TRIGGER provider_marker_immutable BEFORE UPDATE ON snapshot_v1.production_dispatch
 FOR EACH ROW EXECUTE FUNCTION snapshot_v1.provider_marker_immutable();
CREATE TRIGGER provider_marker_immutable BEFORE UPDATE ON snapshot_v1.production_usage_receipt
 FOR EACH ROW EXECUTE FUNCTION snapshot_v1.provider_marker_immutable();
-- Same body as deepseek_strategy_v1; only the explicit provider value is added.
CREATE OR REPLACE FUNCTION snapshot_v1.consume_deepseek_dispatch_base(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model<>'deepseek-flash' OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.expires_at<=clock_timestamp() OR p.request_sha256 IS DISTINCT FROM request_hash OR p.payload_sha256 IS DISTINCT FROM payload_hash
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
    AND a.worker_actor=worker AND a.lease_generation=gen AND a.request_sha256=request_hash AND a.state='PRESEND') THEN RETURN; END IF;
 INSERT INTO snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,
   approved_input_tokens,max_output_tokens,quoted_ceiling_microusd,owner_cap_microusd,reserved_microusd,provider)
 VALUES(t,sub,jk,request_hash,payload_hash,p.configuration_sha256,p.approved_input_tokens,g.max_output_tokens,
   ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million+g.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000)::bigint,
   p.owner_cap_microusd,g.reserved_microusd,'deepseek') ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
COMMIT;
