-- Additive private proposal; NO canonical ledger registration or auto activation.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
ALTER TABLE snapshot_v1.role_attempt_grant DROP CONSTRAINT exact_fixture_or_production_model;
ALTER TABLE snapshot_v1.role_attempt_grant ADD CONSTRAINT exact_fixture_or_production_model
 CHECK((fixture_only AND model='gpt-fixture-only') OR (NOT fixture_only AND
 ((model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture') OR
 (model='deepseek-flash' AND role='GM' AND route='gpt-primary' AND policy_version='gm-strategy-v2'))));
ALTER TABLE snapshot_v1.production_provider_approval DROP CONSTRAINT production_provider_approval_model_check;
ALTER TABLE snapshot_v1.production_provider_approval DROP CONSTRAINT production_provider_approval_credential_ref_check;
ALTER TABLE snapshot_v1.production_provider_approval ADD CONSTRAINT exact_provider_model_ref CHECK(
 (model ~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' AND model !~ '^gpt-fixture' AND credential_ref ~ '^ref-[A-Za-z0-9_-]{1,90}$')
 OR (model='deepseek-flash' AND credential_ref ~ '^deepseek-ref-[a-f0-9]{32}$' AND input_rate_microusd_per_million=300000 AND output_rate_microusd_per_million=1200000));
CREATE TABLE snapshot_v1.deepseek_vault_admin_grant (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,subject),FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
ALTER TABLE snapshot_v1.deepseek_vault_admin_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_vault_admin_grant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.deepseek_vault_admin_grant TO snapshot_owner,vault_admin_issuer,vault_admin_revoker
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY active_insert ON snapshot_v1.deepseek_vault_admin_grant AS RESTRICTIVE FOR INSERT TO vault_admin_issuer WITH CHECK(active);
CREATE POLICY revoke_only ON snapshot_v1.deepseek_vault_admin_grant AS RESTRICTIVE FOR UPDATE TO vault_admin_revoker USING(active) WITH CHECK(NOT active);
REVOKE ALL ON snapshot_v1.deepseek_vault_admin_grant FROM PUBLIC;
GRANT INSERT ON snapshot_v1.deepseek_vault_admin_grant TO vault_admin_issuer;
GRANT SELECT,UPDATE(active) ON snapshot_v1.deepseek_vault_admin_grant TO vault_admin_revoker;
CREATE TABLE snapshot_v1.deepseek_vault (
 tenant_id snapshot_v1.label PRIMARY KEY REFERENCES snapshot_v1.tenant(tenant_id),
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 9007199254740991),
 key_ref text UNIQUE CHECK(key_ref ~ '^deepseek-ref-[a-f0-9]{32}$'),
 encryption_key_version text CHECK(encryption_key_version ~ '^[A-Za-z0-9_-]{1,64}$'),
 nonce bytea CHECK(octet_length(nonce)=12),ciphertext bytea CHECK(octet_length(ciphertext) BETWEEN 36 AND 1024),
 active boolean NOT NULL,monthly_cap_minor bigint CHECK(monthly_cap_minor BETWEEN 1 AND 9007199254740991),
 CHECK((active AND key_ref IS NOT NULL AND encryption_key_version IS NOT NULL AND nonce IS NOT NULL AND ciphertext IS NOT NULL AND monthly_cap_minor IS NOT NULL)
 OR (NOT active AND key_ref IS NULL AND encryption_key_version IS NULL AND nonce IS NULL AND ciphertext IS NULL AND monthly_cap_minor IS NULL))
);
CREATE FUNCTION snapshot_v1.deepseek_vault_rotate_guard() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.generation<>OLD.generation+1 OR (NEW.active AND NEW.key_ref IS NOT DISTINCT FROM OLD.key_ref)
 OR (NOT NEW.active AND NOT OLD.active)
 THEN RAISE EXCEPTION 'deepseek rotation requires new generation and ref'; END IF;
 RETURN NEW;
 END;
 $fn$;
 REVOKE ALL ON FUNCTION snapshot_v1.deepseek_vault_rotate_guard() FROM PUBLIC;
 CREATE TRIGGER deepseek_vault_rotate_guard BEFORE UPDATE ON snapshot_v1.deepseek_vault FOR EACH ROW EXECUTE FUNCTION snapshot_v1.deepseek_vault_rotate_guard();
CREATE TABLE snapshot_v1.deepseek_execution_configuration (
 tenant_id snapshot_v1.label NOT NULL REFERENCES snapshot_v1.tenant(tenant_id),
 configuration_sha256 text NOT NULL CHECK(configuration_sha256 ~ '^[a-f0-9]{64}$'),
 tokenizer_sha256 text NOT NULL CHECK(tokenizer_sha256 ~ '^[a-f0-9]{64}$'),
 pricing_sha256 text NOT NULL CHECK(pricing_sha256 ~ '^[a-f0-9]{64}$'),
 rate_version text NOT NULL CHECK(rate_version='deepseek-peak-2026-12-24'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,configuration_sha256)
);
ALTER TABLE snapshot_v1.deepseek_execution_configuration ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_execution_configuration FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.deepseek_execution_configuration TO snapshot_owner,production_provider_approver,production_provider_revoker
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY active_insert ON snapshot_v1.deepseek_execution_configuration AS RESTRICTIVE FOR INSERT TO production_provider_approver WITH CHECK(active AND expires_at>clock_timestamp() AND expires_at<=clock_timestamp()+interval '24 hours');
CREATE POLICY revoke_only ON snapshot_v1.deepseek_execution_configuration AS RESTRICTIVE FOR UPDATE TO production_provider_revoker USING(active) WITH CHECK(NOT active);
REVOKE ALL ON snapshot_v1.deepseek_execution_configuration FROM PUBLIC;
GRANT INSERT ON snapshot_v1.deepseek_execution_configuration TO production_provider_approver;
GRANT SELECT,UPDATE(active) ON snapshot_v1.deepseek_execution_configuration TO production_provider_revoker;
CREATE TABLE snapshot_v1.deepseek_approval (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL,
 credential_generation bigint NOT NULL CHECK(credential_generation BETWEEN 1 AND 9007199254740991),
 evidence_sha256 text[] NOT NULL CHECK(cardinality(evidence_sha256) BETWEEN 1 AND 64 AND array_position(evidence_sha256,NULL) IS NULL),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.production_provider_approval(tenant_id,subject,job_id,lease_generation)
);
CREATE TABLE snapshot_v1.deepseek_dispatch_binding (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,lease_generation bigint NOT NULL,
 request_sha256 text NOT NULL,payload_sha256 text NOT NULL,configuration_sha256 text NOT NULL,
 tokenizer_sha256 text NOT NULL CHECK(tokenizer_sha256 ~ '^[a-f0-9]{64}$'),pricing_sha256 text NOT NULL CHECK(pricing_sha256 ~ '^[a-f0-9]{64}$'),
 rate_version text NOT NULL CHECK(rate_version='deepseek-peak-2026-12-24'),
 PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,lease_generation) REFERENCES snapshot_v1.deepseek_approval(tenant_id,subject,job_id,lease_generation),
 FOREIGN KEY(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 REFERENCES snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
);
ALTER TABLE snapshot_v1.deepseek_dispatch_binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_dispatch_binding FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.deepseek_dispatch_binding TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
REVOKE ALL ON snapshot_v1.deepseek_dispatch_binding FROM PUBLIC;
CREATE TABLE snapshot_v1.deepseek_presend (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 request_sha256 text NOT NULL,payload_sha256 text NOT NULL,configuration_sha256 text NOT NULL,
 PRIMARY KEY(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 REFERENCES snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
);
ALTER TABLE snapshot_v1.deepseek_vault ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_vault FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_approval ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_approval FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_presend ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_presend FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.deepseek_vault TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY tenant_boundary ON snapshot_v1.deepseek_approval TO snapshot_owner,production_provider_approver,production_provider_revoker
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY active_insert ON snapshot_v1.deepseek_approval AS RESTRICTIVE FOR INSERT TO production_provider_approver WITH CHECK(active);
CREATE POLICY revoke_only ON snapshot_v1.deepseek_approval AS RESTRICTIVE FOR UPDATE TO production_provider_revoker USING(active) WITH CHECK(NOT active);
CREATE POLICY tenant_boundary ON snapshot_v1.deepseek_presend TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
REVOKE ALL ON snapshot_v1.deepseek_vault,snapshot_v1.deepseek_approval,snapshot_v1.deepseek_presend FROM PUBLIC;
GRANT INSERT ON snapshot_v1.deepseek_approval TO production_provider_approver;
GRANT SELECT,UPDATE(active) ON snapshot_v1.deepseek_approval TO production_provider_revoker;
CREATE TABLE snapshot_v1.deepseek_vault_audit (
 tenant_id snapshot_v1.label NOT NULL REFERENCES snapshot_v1.tenant(tenant_id),
 actor_digest bytea NOT NULL CHECK(octet_length(actor_digest)=32),
 operation text NOT NULL CHECK(operation IN ('rotate','revoke')),
 generation bigint NOT NULL CHECK(generation>=1),recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE snapshot_v1.deepseek_vault_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.deepseek_vault_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.deepseek_vault_audit TO snapshot_owner,vault_audit_reviewer
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),'')) WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
REVOKE ALL ON snapshot_v1.deepseek_vault_audit FROM PUBLIC;
GRANT SELECT ON snapshot_v1.deepseek_vault_audit TO vault_audit_reviewer;
CREATE FUNCTION snapshot_v1.deepseek_admin_active(t text,s text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.deepseek_vault_admin_grant%ROWTYPE;
 BEGIN
 IF NOT snapshot_v1.vault_admin_active(t,s) THEN RETURN false; END IF;
 SELECT * INTO g FROM snapshot_v1.deepseek_vault_admin_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 RETURN FOUND AND g.active AND g.expires_at>clock_timestamp();
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.deepseek_admin_active(text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.deepseek_admin_generation(t text,s text) RETURNS bigint
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE v snapshot_v1.deepseek_vault%ROWTYPE;
 BEGIN
 IF NOT snapshot_v1.deepseek_admin_active(t,s) THEN RETURN NULL; END IF;
 SELECT * INTO v FROM snapshot_v1.deepseek_vault WHERE tenant_id=t;
 RETURN coalesce(v.generation,0);
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.deepseek_admin_generation(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.deepseek_admin_generation(text,text) TO vault_writer;
CREATE FUNCTION snapshot_v1.deepseek_admin_write(t text,s text,op text,expected_gen bigint,ref_value text,version_value text,nonce_value bytea,cipher_value bytea,cap_value bigint,actor_hash bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE v snapshot_v1.deepseek_vault%ROWTYPE; ov snapshot_v1.customer_api_vault%ROWTYPE; p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; b snapshot_v1.budget%ROWTYPE;
 month_value date:=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date; old_alloc bigint; others numeric; allocated numeric;
 BEGIN
 IF op IS NULL OR op NOT IN ('rotate','revoke') OR expected_gen IS NULL OR expected_gen NOT BETWEEN 0 AND 9007199254740990 OR actor_hash IS NULL OR octet_length(actor_hash)<>32 OR NOT snapshot_v1.deepseek_admin_active(t,s) THEN RETURN false; END IF;
 IF op='rotate' AND (ref_value IS NULL OR version_value IS NULL OR nonce_value IS NULL OR cipher_value IS NULL OR cap_value IS NULL OR cap_value NOT BETWEEN 1 AND 9007199254740991) THEN RETURN false; END IF;
 IF op='revoke' AND (ref_value IS NOT NULL OR version_value IS NOT NULL OR nonce_value IS NOT NULL OR cipher_value IS NOT NULL OR cap_value IS NOT NULL) THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t,172017));
 SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=month_value FOR UPDATE;
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind='operating' AND period_start=month_value AND currency='USD' FOR SHARE;
 SELECT * INTO ov FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
 SELECT * INTO v FROM snapshot_v1.deepseek_vault WHERE tenant_id=t FOR UPDATE;
 IF coalesce(v.generation,0)<>expected_gen OR NOT snapshot_v1.deepseek_admin_active(t,s) THEN RETURN false; END IF;
 IF op='revoke' THEN
   IF v.generation IS NULL OR NOT v.active THEN RETURN false; END IF;
   UPDATE snapshot_v1.deepseek_vault SET generation=expected_gen+1,active=false,key_ref=NULL,encryption_key_version=NULL,nonce=NULL,ciphertext=NULL,monthly_cap_minor=NULL WHERE tenant_id=t;
   IF p.period_start IS NOT NULL THEN
     allocated:=greatest(CASE WHEN ov.active THEN coalesce(ov.monthly_cap_minor,0) ELSE 0 END,coalesce(b.held::numeric+b.settled::numeric,0));
     INSERT INTO snapshot_v1.tenant_model_allocation VALUES(t,month_value,allocated::bigint)
     ON CONFLICT(tenant_id,period_start) DO UPDATE SET allocation_minor=excluded.allocation_minor;
   END IF;
 ELSE
   SELECT coalesce(sum(allocation_minor::numeric) FILTER(WHERE tenant_id<>t),0),coalesce(max(allocation_minor) FILTER(WHERE tenant_id=t),0)
   INTO others,old_alloc FROM snapshot_v1.tenant_model_allocation WHERE period_start=month_value;
   IF p.period_start IS NULL OR p.server_charge_minor IS NULL OR b.period_start IS NULL OR b.cap>cap_value OR b.held::numeric+b.settled::numeric>cap_value
      OR (ov.active AND ov.monthly_cap_minor IS NOT NULL AND ov.monthly_cap_minor<>cap_value)
      OR others+cap_value+p.server_charge_minor>p.cap_minor THEN RETURN false; END IF;
   INSERT INTO snapshot_v1.deepseek_vault VALUES(t,expected_gen+1,ref_value,version_value,nonce_value,cipher_value,true,cap_value)
   ON CONFLICT(tenant_id) DO UPDATE SET generation=excluded.generation,key_ref=excluded.key_ref,encryption_key_version=excluded.encryption_key_version,nonce=excluded.nonce,ciphertext=excluded.ciphertext,active=true,monthly_cap_minor=excluded.monthly_cap_minor;
   INSERT INTO snapshot_v1.tenant_model_allocation VALUES(t,month_value,cap_value)
   ON CONFLICT(tenant_id,period_start) DO UPDATE SET allocation_minor=excluded.allocation_minor;
 END IF;
 INSERT INTO snapshot_v1.deepseek_vault_audit(tenant_id,actor_digest,operation,generation) VALUES(t,actor_hash,op,expected_gen+1);
 IF NOT snapshot_v1.deepseek_admin_active(t,s) THEN RAISE EXCEPTION 'deepseek admin authority expired'; END IF;
 RETURN true;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.deepseek_admin_write(text,text,text,bigint,text,text,bytea,bytea,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.deepseek_admin_write(text,text,text,bigint,text,text,bytea,bytea,bigint,bytea) TO vault_writer;
CREATE OR REPLACE FUNCTION snapshot_v1.vault_admin_write(t text,s text,op text,expected_generation bigint,expected_revision bigint,ref_value text,version_value text,
 nonce_value bytea,cipher_value bytea,cap_value bigint,actor_hash bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE v snapshot_v1.customer_api_vault%ROWTYPE; dv snapshot_v1.deepseek_vault%ROWTYPE; gen bigint; rev bigint; b snapshot_v1.budget%ROWTYPE;
 policy snapshot_v1.owner_monthly_spend_policy%ROWTYPE; month_value date:=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date;
 obligations numeric:=0; total_other numeric:=0; old_alloc bigint:=0; desired bigint:=0;
 BEGIN
 IF op IS NULL OR op NOT IN ('rotate','cap','revoke') OR expected_generation IS NULL OR expected_generation<0 OR expected_revision IS NULL OR expected_revision<0
  OR actor_hash IS NULL OR octet_length(actor_hash)<>32 OR (cap_value IS NOT NULL AND cap_value NOT BETWEEN 1 AND 9007199254740991)
  OR NOT snapshot_v1.vault_admin_active(t,s) THEN RETURN false; END IF;
 IF op='rotate' AND (ref_value IS NULL OR version_value IS NULL OR nonce_value IS NULL OR cipher_value IS NULL) THEN RETURN false; END IF;
 IF op<>'rotate' AND (ref_value IS NOT NULL OR version_value IS NOT NULL OR nonce_value IS NOT NULL OR cipher_value IS NOT NULL) THEN RETURN false; END IF;
 IF op='revoke' AND cap_value IS NOT NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t,172017));
 -- Global owner row serializes all tenant allocation changes.
 SELECT * INTO policy FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=month_value FOR UPDATE;
 SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind='operating' AND period_start=month_value AND currency='USD' FOR SHARE;
 IF FOUND THEN obligations:=b.settled::numeric+b.held::numeric; END IF;
 IF cap_value IS NOT NULL AND obligations>cap_value THEN RETURN false; END IF;
 SELECT * INTO dv FROM snapshot_v1.deepseek_vault WHERE tenant_id=t FOR SHARE;
 IF dv.active AND cap_value IS NOT NULL AND cap_value<>dv.monthly_cap_minor THEN RETURN false; END IF;
 desired:=greatest(coalesce(cap_value,0),CASE WHEN dv.active THEN dv.monthly_cap_minor ELSE 0 END,obligations)::bigint;
 SELECT coalesce(sum(allocation_minor::numeric) FILTER (WHERE tenant_id<>t),0),
        coalesce(max(allocation_minor) FILTER(WHERE tenant_id=t),0)
 INTO total_other,old_alloc FROM snapshot_v1.tenant_model_allocation WHERE period_start=month_value;
 IF cap_value IS NOT NULL AND (policy.period_start IS NULL OR policy.server_charge_minor IS NULL
       OR (total_other+desired+policy.server_charge_minor>policy.cap_minor AND desired>=old_alloc))
   THEN RETURN false; END IF;
 -- Blank cap/revoke must never erase the active DeepSeek shared allocation.
 IF dv.active AND (policy.period_start IS NULL OR policy.server_charge_minor IS NULL
      OR (desired>old_alloc AND total_other+desired+policy.server_charge_minor>policy.cap_minor)) THEN RETURN false; END IF;

 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR UPDATE;
 gen:=coalesce(v.generation,0); rev:=coalesce(v.revision,0);
 IF rev>=9007199254740991 OR gen<>expected_generation OR rev<>expected_revision OR NOT snapshot_v1.vault_admin_active(t,s) THEN RETURN false; END IF;
 rev:=rev+1;
 IF op='rotate' THEN
   IF gen>=9007199254740991 THEN RETURN false; END IF;
   gen:=gen+1;
   INSERT INTO snapshot_v1.customer_api_vault(tenant_id,generation,revision,key_ref,encryption_key_version,nonce,ciphertext,active,monthly_cap_minor)
    VALUES(t,gen,rev,ref_value,version_value,nonce_value,cipher_value,true,cap_value)
    ON CONFLICT (tenant_id) DO UPDATE SET generation=excluded.generation,revision=excluded.revision,key_ref=excluded.key_ref,encryption_key_version=excluded.encryption_key_version,
      nonce=excluded.nonce,ciphertext=excluded.ciphertext,active=true,monthly_cap_minor=excluded.monthly_cap_minor,changed_at=clock_timestamp();
 ELSIF op='cap' THEN
   IF gen=0 OR NOT v.active THEN RETURN false; END IF;
   UPDATE snapshot_v1.customer_api_vault SET revision=rev,monthly_cap_minor=cap_value,changed_at=clock_timestamp() WHERE tenant_id=t;
 ELSE
   IF gen=0 OR NOT v.active OR gen>=9007199254740991 THEN RETURN false; END IF;
   gen:=gen+1;
   UPDATE snapshot_v1.customer_api_vault SET generation=gen,revision=rev,active=false,key_ref=NULL,encryption_key_version=NULL,nonce=NULL,
      ciphertext=NULL,monthly_cap_minor=NULL,changed_at=clock_timestamp() WHERE tenant_id=t;
 END IF;
 IF policy.period_start IS NOT NULL THEN
   INSERT INTO snapshot_v1.tenant_model_allocation(tenant_id,period_start,allocation_minor)
    VALUES(t,month_value,desired) ON CONFLICT(tenant_id,period_start) DO UPDATE SET allocation_minor=excluded.allocation_minor;
 END IF;
 INSERT INTO snapshot_v1.vault_admin_audit(tenant_id,actor_digest,operation,generation) VALUES(t,actor_hash,op,gen);
 IF NOT snapshot_v1.vault_admin_active(t,s) THEN RAISE EXCEPTION 'vault admin authority expired'; END IF;
 RETURN true;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.attempt_current_row(t text,sub text,jk text,worker text,gen bigint)
 RETURNS SETOF snapshot_v1.role_attempt_grant LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE
   r snapshot_v1.role_attempt_grant%ROWTYPE;
   j snapshot_v1.queue_job%ROWTYPE;
   m snapshot_v1.membership%ROWTYPE;
   q snapshot_v1.queue_grant%ROWTYPE;
   h snapshot_v1.reservation%ROWTYPE;
   b snapshot_v1.budget%ROWTYPE;
   o snapshot_v1.outbox%ROWTYPE;
   instant numeric;
   actor_role text;
   p snapshot_v1.production_provider_approval%ROWTYPE;
   v snapshot_v1.customer_api_vault%ROWTYPE;
   dv snapshot_v1.deepseek_vault%ROWTYPE;
   da snapshot_v1.deepseek_approval%ROWTYPE;
   dc snapshot_v1.deepseek_execution_configuration%ROWTYPE;
 BEGIN
   IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
   SELECT * INTO r FROM snapshot_v1.role_attempt_grant WHERE tenant_id=t AND subject=sub AND job_id=jk
    AND worker_actor=worker AND lease_generation=gen FOR SHARE;
   IF NOT FOUND OR NOT r.active OR NOT r.kill_switch_clear OR NOT r.inputs_reviewed THEN RETURN; END IF;
   IF NOT r.fixture_only THEN
      SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
      IF NOT FOUND OR NOT p.active OR p.authority_sha256<>r.authority_sha256 OR p.model<>r.model OR p.expires_at<=clock_timestamp()
       OR p.approved_input_tokens>r.max_input_tokens
       OR ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million + r.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000) > least(r.reserved_microusd,p.owner_cap_microusd)
       THEN RETURN; END IF;
   END IF;
   SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=sub FOR SHARE;
   IF NOT FOUND OR NOT m.active THEN RETURN; END IF;
   actor_role:=CASE WHEN r.role='A15' THEN 'artifact_reviewer_A15' ELSE 'artifact_producer_'||r.role END;
   SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=worker FOR SHARE;
   IF NOT FOUND OR NOT m.active OR m.member_role<>actor_role THEN RETURN; END IF;
   SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
   IF NOT FOUND OR NOT q.active THEN RETURN; END IF;
   SELECT * INTO j FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=sub AND request_key=jk FOR SHARE;
   IF NOT FOUND OR j.state<>'RUNNING' OR j.generation<>gen OR j.lease_owner IS DISTINCT FROM worker
    OR floor(extract(epoch FROM j.deadline))<>r.deadline OR floor(extract(epoch FROM j.lease_until))<>r.lease_until THEN RETURN; END IF;
   IF NOT r.fixture_only AND NOT snapshot_v1.owner_model_cap_current(t) THEN RETURN; END IF;
   SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=r.reservation_id;
   IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD'
    OR h.amount::numeric*10000<>r.reserved_microusd::numeric THEN RETURN; END IF;
   SELECT * INTO b FROM snapshot_v1.budget WHERE tenant_id=t AND kind=h.kind AND period_start=h.period_start AND currency=h.currency FOR SHARE;
   IF NOT FOUND OR b.held<h.amount THEN RETURN; END IF;
   IF NOT r.fixture_only AND r.model='deepseek-flash' THEN
      SELECT * INTO dc FROM snapshot_v1.deepseek_execution_configuration WHERE tenant_id=t AND configuration_sha256=p.configuration_sha256 FOR SHARE;
      IF NOT FOUND OR NOT dc.active OR dc.expires_at<=clock_timestamp() THEN RETURN; END IF;
      SELECT * INTO da FROM snapshot_v1.deepseek_approval WHERE (tenant_id,subject,job_id,lease_generation)=(t,sub,jk,gen) FOR SHARE;
      IF NOT FOUND OR NOT da.active OR da.expires_at<=clock_timestamp() THEN RETURN; END IF;
      SELECT * INTO dv FROM snapshot_v1.deepseek_vault WHERE tenant_id=t FOR SHARE;
      IF NOT FOUND OR NOT dv.active OR dv.key_ref<>p.credential_ref
        OR h.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
        OR b.cap>dv.monthly_cap_minor OR p.owner_cap_microusd::numeric>dv.monthly_cap_minor::numeric*10000
        OR NOT EXISTS(SELECT 1 FROM snapshot_v1.tenant_model_allocation a WHERE a.tenant_id=t AND a.period_start=h.period_start AND a.allocation_minor=dv.monthly_cap_minor)
        OR da.credential_generation<>dv.generation OR da.expires_at<=clock_timestamp()
        OR p.input_rate_microusd_per_million<>300000 OR p.output_rate_microusd_per_million<>1200000
        THEN RETURN; END IF;
   ELSIF NOT r.fixture_only THEN
      SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t FOR SHARE;
      IF NOT FOUND OR NOT v.active OR v.key_ref<>p.credential_ref OR v.monthly_cap_minor IS NULL
        OR h.period_start<>date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
        OR b.cap>v.monthly_cap_minor OR p.owner_cap_microusd::numeric>v.monthly_cap_minor::numeric*10000
        OR NOT EXISTS(SELECT 1 FROM snapshot_v1.tenant_model_allocation a WHERE a.tenant_id=t AND a.period_start=h.period_start AND a.allocation_minor=v.monthly_cap_minor)
        THEN RETURN; END IF;
   END IF;
   SELECT * INTO h FROM snapshot_v1.reservation WHERE tenant_id=t AND request_key=r.reservation_id FOR SHARE;
   IF NOT FOUND OR h.kind<>'operating' OR h.currency<>'USD' OR h.amount::numeric*10000<>r.reserved_microusd::numeric THEN RETURN; END IF;
   SELECT * INTO o FROM snapshot_v1.outbox WHERE tenant_id=t AND request_key=r.reservation_id FOR SHARE;
   IF NOT FOUND OR o.state<>'HELD' THEN RETURN; END IF;
   instant:=extract(epoch FROM clock_timestamp());
   IF instant>=least(r.deadline,r.lease_until,r.grant_expires_at,r.reservation_expires_at,extract(epoch FROM q.expires_at))
     THEN RETURN; END IF;
   IF NOT r.fixture_only AND (p.expires_at<=clock_timestamp() OR (r.model='deepseek-flash' AND (da.expires_at<=clock_timestamp() OR dc.expires_at<=clock_timestamp()))) THEN RETURN; END IF;
   RETURN NEXT r;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.resolve_customer_key_cipher(t text,sub text,jk text,worker text,gen bigint,ref_value text,config_hash text)
 RETURNS TABLE(key_ref text,generation bigint,encryption_key_version text,nonce bytea,ciphertext bytea)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 BEGIN
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model='deepseek-flash' THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR p.credential_ref IS DISTINCT FROM ref_value OR p.configuration_sha256 IS DISTINCT FROM config_hash
 OR NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch d JOIN snapshot_v1.role_attempt a
   USING(tenant_id,subject,job_id,request_sha256)
   WHERE d.tenant_id=t AND d.subject=sub AND d.job_id=jk AND a.state='PRESEND' AND d.configuration_sha256=config_hash
    AND a.lease_generation=gen AND a.worker_actor=worker AND a.authority_sha256=g.authority_sha256
    AND a.reservation_id=g.reservation_id AND a.idempotency_key=g.idempotency_key
    AND d.request_sha256=p.request_sha256 AND d.payload_sha256=p.payload_sha256
    AND p.authority_sha256=g.authority_sha256 AND p.credential_ref=ref_value) THEN RETURN; END IF;
 RETURN QUERY SELECT v.key_ref,v.generation,v.encryption_key_version,v.nonce,v.ciphertext
  FROM snapshot_v1.customer_api_vault v WHERE v.tenant_id=t AND v.active AND v.key_ref=ref_value;
 END;
 $fn$;
CREATE OR REPLACE FUNCTION snapshot_v1.consume_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model='deepseek-flash' OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.expires_at<=clock_timestamp() OR p.request_sha256 IS DISTINCT FROM request_hash OR p.payload_sha256 IS DISTINCT FROM payload_hash
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
    AND a.worker_actor=worker AND a.lease_generation=gen AND a.request_sha256=request_hash AND a.state='PRESEND') THEN RETURN; END IF;
 INSERT INTO snapshot_v1.production_dispatch(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256,
   approved_input_tokens,max_output_tokens,quoted_ceiling_microusd,owner_cap_microusd,reserved_microusd)
 VALUES(t,sub,jk,request_hash,payload_hash,p.configuration_sha256,p.approved_input_tokens,g.max_output_tokens,
   ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million+g.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000)::bigint,
   p.owner_cap_microusd,g.reserved_microusd) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.consume_deepseek_dispatch_base(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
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
   approved_input_tokens,max_output_tokens,quoted_ceiling_microusd,owner_cap_microusd,reserved_microusd)
 VALUES(t,sub,jk,request_hash,payload_hash,p.configuration_sha256,p.approved_input_tokens,g.max_output_tokens,
   ceil((p.approved_input_tokens::numeric*p.input_rate_microusd_per_million+g.max_output_tokens::numeric*p.output_rate_microusd_per_million)/1000000)::bigint,
   p.owner_cap_microusd,g.reserved_microusd) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.consume_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION snapshot_v1.reverify_production_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,input_rate_microusd_per_million bigint,output_rate_microusd_per_million bigint,owner_cap_microusd bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 p snapshot_v1.production_provider_approval%ROWTYPE;
 q snapshot_v1.queue_grant%ROWTYPE;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model='deepseek-flash' OR g.model IS DISTINCT FROM model_value THEN RETURN; END IF;
 SELECT * INTO p FROM snapshot_v1.production_provider_approval WHERE tenant_id=t AND subject=sub AND job_id=jk AND lease_generation=gen FOR SHARE;
 IF NOT FOUND OR NOT p.active OR p.expires_at<=clock_timestamp() OR p.request_sha256 IS DISTINCT FROM request_hash OR p.payload_sha256 IS DISTINCT FROM payload_hash
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
    AND a.worker_actor=worker AND a.lease_generation=gen AND a.request_sha256=request_hash AND a.state='PRESEND') THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch d WHERE d.tenant_id=t AND d.subject=sub AND d.job_id=jk
   AND d.request_sha256=request_hash AND d.payload_sha256=payload_hash AND d.configuration_sha256=p.configuration_sha256)
 THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.reverify_deepseek_dispatch_base(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,model_value text)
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
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.production_dispatch d WHERE d.tenant_id=t AND d.subject=sub AND d.job_id=jk
   AND d.request_sha256=request_hash AND d.payload_sha256=payload_hash AND d.configuration_sha256=p.configuration_sha256)
 THEN RETURN; END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'dispatch fence expired'; END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE tenant_id=t AND subject=sub FOR SHARE;
 IF NOT FOUND OR NOT q.active OR q.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'dispatch queue fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(g.deadline,g.lease_until,g.grant_expires_at,g.reservation_expires_at,floor(extract(epoch FROM p.expires_at))::bigint,floor(extract(epoch FROM q.expires_at))::bigint),p.approved_input_tokens,p.input_rate_microusd_per_million,p.output_rate_microusd_per_million,p.owner_cap_microusd;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.reverify_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text) FROM PUBLIC;

CREATE FUNCTION snapshot_v1.deepseek_dispatch(t text,sub text,jk text,worker text,gen bigint,request_hash text,payload_hash text,presend boolean)
 RETURNS TABLE(credential_ref text,configuration_sha256 text,deadline bigint,approved_input_tokens integer,owner_cap_microusd bigint,evidence_sha256 text[],tokenizer_sha256 text,pricing_sha256 text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE p record; d snapshot_v1.deepseek_approval%ROWTYPE; c snapshot_v1.deepseek_execution_configuration%ROWTYPE;
 BEGIN
 IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true OR presend IS NULL THEN RETURN; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||sub||':'||jk,721204));
 SELECT * INTO d FROM snapshot_v1.deepseek_approval WHERE (tenant_id,subject,job_id,lease_generation)=(t,sub,jk,gen) FOR SHARE;
 IF NOT FOUND OR NOT d.active OR d.expires_at<=clock_timestamp() OR EXISTS(SELECT 1 FROM unnest(d.evidence_sha256) e WHERE e !~ '^[a-f0-9]{64}$') THEN RETURN; END IF;
 IF presend THEN
   SELECT * INTO p FROM snapshot_v1.reverify_deepseek_dispatch_base(t,sub,jk,worker,gen,request_hash,payload_hash,'deepseek-flash');
   IF NOT FOUND THEN RETURN; END IF;
   INSERT INTO snapshot_v1.deepseek_presend VALUES(t,sub,jk,request_hash,payload_hash,p.configuration_sha256) ON CONFLICT DO NOTHING;
   IF NOT FOUND THEN RETURN; END IF;
 ELSE
   SELECT * INTO p FROM snapshot_v1.consume_deepseek_dispatch_base(t,sub,jk,worker,gen,request_hash,payload_hash,'deepseek-flash');
   IF NOT FOUND THEN RETURN; END IF;
 END IF;
 SELECT * INTO c FROM snapshot_v1.deepseek_execution_configuration x WHERE x.tenant_id=t AND x.configuration_sha256=p.configuration_sha256 FOR SHARE;
 IF NOT FOUND OR NOT c.active OR c.expires_at<=clock_timestamp() THEN RAISE EXCEPTION 'deepseek configuration expired'; END IF;
 IF presend THEN
   IF NOT EXISTS(SELECT 1 FROM snapshot_v1.deepseek_dispatch_binding z WHERE (z.tenant_id,z.subject,z.job_id,z.lease_generation,z.request_sha256,z.payload_sha256,z.configuration_sha256,z.tokenizer_sha256,z.pricing_sha256,z.rate_version)=(t,sub,jk,gen,request_hash,payload_hash,p.configuration_sha256,c.tokenizer_sha256,c.pricing_sha256,c.rate_version)) THEN RAISE EXCEPTION 'deepseek binding mismatch'; END IF;
 ELSE
   INSERT INTO snapshot_v1.deepseek_dispatch_binding VALUES(t,sub,jk,gen,request_hash,payload_hash,p.configuration_sha256,c.tokenizer_sha256,c.pricing_sha256,c.rate_version);
 END IF;
 IF d.expires_at<=clock_timestamp() OR NOT EXISTS(SELECT 1 FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen)) THEN RAISE EXCEPTION 'deepseek fence expired'; END IF;
 RETURN QUERY SELECT p.credential_ref,p.configuration_sha256,least(p.deadline,floor(extract(epoch FROM d.expires_at))::bigint,floor(extract(epoch FROM c.expires_at))::bigint),p.approved_input_tokens,p.owner_cap_microusd,d.evidence_sha256,c.tokenizer_sha256,c.pricing_sha256;
 END;
 $fn$;
 REVOKE ALL ON FUNCTION snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean) FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean) TO role_attempt_runtime;
CREATE FUNCTION snapshot_v1.resolve_deepseek_key_cipher(t text,sub text,jk text,worker text,gen bigint,ref_value text,config_hash text)
 RETURNS TABLE(key_ref text,generation bigint,encryption_key_version text,nonce bytea,ciphertext bytea)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE;
 BEGIN
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only OR g.model<>'deepseek-flash' THEN RETURN; END IF;
 RETURN QUERY SELECT v.key_ref,v.generation,v.encryption_key_version,v.nonce,v.ciphertext
 FROM snapshot_v1.deepseek_vault v JOIN snapshot_v1.deepseek_approval d ON d.tenant_id=v.tenant_id AND d.credential_generation=v.generation
 JOIN snapshot_v1.production_provider_approval p ON (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(d.tenant_id,d.subject,d.job_id,d.lease_generation)
 JOIN snapshot_v1.production_dispatch x ON (x.tenant_id,x.subject,x.job_id,x.request_sha256,x.payload_sha256,x.configuration_sha256)=(p.tenant_id,p.subject,p.job_id,p.request_sha256,p.payload_sha256,p.configuration_sha256)
 JOIN snapshot_v1.role_attempt a ON (a.tenant_id,a.subject,a.job_id,a.request_sha256)=(x.tenant_id,x.subject,x.job_id,x.request_sha256)
 WHERE v.tenant_id=t AND v.active AND v.key_ref=ref_value AND p.credential_ref=ref_value AND p.configuration_sha256=config_hash
 AND d.subject=sub AND d.job_id=jk AND d.lease_generation=gen AND d.active AND d.expires_at>clock_timestamp() AND p.active AND p.expires_at>clock_timestamp()
 AND a.state='PRESEND' AND a.worker_actor=worker AND a.lease_generation=gen AND a.authority_sha256=g.authority_sha256
 AND NOT EXISTS(SELECT 1 FROM snapshot_v1.deepseek_presend z WHERE (z.tenant_id,z.subject,z.job_id)=(t,sub,jk));
 END;
 $fn$;
 REVOKE ALL ON FUNCTION snapshot_v1.resolve_deepseek_key_cipher(text,text,text,text,bigint,text,text) FROM PUBLIC;
 GRANT EXECUTE ON FUNCTION snapshot_v1.resolve_deepseek_key_cipher(text,text,text,text,bigint,text,text) TO role_attempt_runtime;
-- Canonical reviewer receipt is reused; DeepSeek only after distinct presend.
-- Conservative peak-rated amount, not invoice settlement; canonical budget
-- receipt/settlement remains separate. Reject a forged under/over estimate.
CREATE FUNCTION snapshot_v1.deepseek_usage_guard() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE matches bigint; provider_model text; provider_generation bigint;
 BEGIN
 IF session_user<>'production_usage_reviewer' THEN RAISE EXCEPTION 'provider receipt authority'; END IF;
 -- role_attempt is deliberately not used: under reviewer session_user its RLS
 -- can hide the row even in SECURITY DEFINER. Dispatch and approval are exact
 -- scoped immutable identity and remain readable to snapshot_owner here.
 SELECT count(*),min(p.model),min(p.lease_generation) INTO matches,provider_model,provider_generation
 FROM snapshot_v1.production_dispatch d JOIN snapshot_v1.production_provider_approval p
 ON (p.tenant_id,p.subject,p.job_id,p.request_sha256,p.payload_sha256,p.configuration_sha256)=
 (d.tenant_id,d.subject,d.job_id,d.request_sha256,d.payload_sha256,d.configuration_sha256)
 WHERE (d.tenant_id,d.subject,d.job_id,d.request_sha256,d.payload_sha256,d.configuration_sha256)=
 (NEW.tenant_id,NEW.subject,NEW.job_id,NEW.request_sha256,NEW.payload_sha256,NEW.configuration_sha256);
 IF matches<>1 OR provider_model IS NULL THEN RAISE EXCEPTION 'provider receipt identity unconfirmed'; END IF;
 IF provider_model='deepseek-flash' THEN
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.deepseek_presend s JOIN snapshot_v1.deepseek_dispatch_binding z
 USING(tenant_id,subject,job_id,request_sha256,payload_sha256,configuration_sha256)
 JOIN snapshot_v1.deepseek_execution_configuration c ON (c.tenant_id,c.configuration_sha256,c.tokenizer_sha256,c.pricing_sha256,c.rate_version)=
 (z.tenant_id,z.configuration_sha256,z.tokenizer_sha256,z.pricing_sha256,z.rate_version)
 WHERE (s.tenant_id,s.subject,s.job_id,s.request_sha256,s.payload_sha256,s.configuration_sha256,z.lease_generation)=
 (NEW.tenant_id,NEW.subject,NEW.job_id,NEW.request_sha256,NEW.payload_sha256,NEW.configuration_sha256,provider_generation))
 OR NEW.cost_microusd<>ceil((NEW.input_tokens::numeric*300000+NEW.output_tokens::numeric*1200000)/1000000)
 THEN RAISE EXCEPTION 'deepseek usage unconfirmed'; END IF;
 END IF;
 RETURN NEW;
 END;
 $fn$;
 REVOKE ALL ON FUNCTION snapshot_v1.deepseek_usage_guard() FROM PUBLIC;
 CREATE TRIGGER deepseek_usage_guard BEFORE INSERT ON snapshot_v1.production_usage_receipt FOR EACH ROW EXECUTE FUNCTION snapshot_v1.deepseek_usage_guard();
COMMIT;
