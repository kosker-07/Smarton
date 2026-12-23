-- Provisional forward-only 017, restack exact 015/016 before canonical acceptance.
BEGIN;
SET LOCAL search_path=pg_catalog,snapshot_v1;
-- Owner total allocation includes measured server charges. USD 100 default
-- is policy only: missing verified server cost means no model spending.
CREATE TABLE snapshot_v1.owner_monthly_spend_policy (
 period_start date PRIMARY KEY CHECK(extract(day FROM period_start)=1),
 cap_minor bigint NOT NULL DEFAULT 10000 CHECK(cap_minor BETWEEN 1 AND 9007199254740991),
 server_charge_minor bigint CHECK(server_charge_minor BETWEEN 0 AND 9007199254740991),
 server_receipt_sha256 text CHECK(server_receipt_sha256 ~ '^[a-f0-9]{64}$'),
 CHECK((server_charge_minor IS NULL)=(server_receipt_sha256 IS NULL))
);
CREATE TABLE snapshot_v1.tenant_model_allocation (
 tenant_id snapshot_v1.label NOT NULL REFERENCES snapshot_v1.tenant(tenant_id),
 period_start date NOT NULL REFERENCES snapshot_v1.owner_monthly_spend_policy(period_start),
 allocation_minor bigint NOT NULL CHECK(allocation_minor BETWEEN 0 AND 9007199254740991),
 PRIMARY KEY(tenant_id,period_start)
);
ALTER TABLE snapshot_v1.owner_monthly_spend_policy ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.owner_monthly_spend_policy FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.tenant_model_allocation ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.tenant_model_allocation FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.owner_monthly_spend_policy TO snapshot_owner,owner_spend_approver
 USING(session_user IN ('owner_spend_approver','vault_writer','role_attempt_runtime'))
 WITH CHECK(session_user='owner_spend_approver');
CREATE POLICY tenant_boundary ON snapshot_v1.tenant_model_allocation TO snapshot_owner
 USING(session_user IN ('vault_writer','role_attempt_runtime'))
 WITH CHECK(session_user='vault_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
REVOKE ALL ON snapshot_v1.owner_monthly_spend_policy,snapshot_v1.tenant_model_allocation FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO owner_spend_approver;
GRANT SELECT,INSERT,UPDATE(cap_minor,server_charge_minor,server_receipt_sha256) ON snapshot_v1.owner_monthly_spend_policy TO owner_spend_approver;
CREATE TABLE snapshot_v1.vault_admin_grant (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,subject),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.customer_api_vault (
 tenant_id snapshot_v1.label PRIMARY KEY REFERENCES snapshot_v1.tenant(tenant_id),
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 9007199254740991),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 key_ref text UNIQUE CHECK(key_ref ~ '^ref-[a-f0-9]{32}$'),
 encryption_key_version text CHECK(encryption_key_version ~ '^[A-Za-z0-9_-]{1,64}$'),
 nonce bytea CHECK(octet_length(nonce)=12),
 ciphertext bytea CHECK(octet_length(ciphertext) BETWEEN 36 AND 1024),
 active boolean NOT NULL,
 monthly_cap_minor bigint CHECK(monthly_cap_minor BETWEEN 1 AND 9007199254740991),
 changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((active AND key_ref IS NOT NULL AND encryption_key_version IS NOT NULL AND nonce IS NOT NULL AND ciphertext IS NOT NULL)
 OR (NOT active AND key_ref IS NULL AND encryption_key_version IS NULL AND nonce IS NULL AND ciphertext IS NULL AND monthly_cap_minor IS NULL))
);
CREATE TABLE snapshot_v1.vault_admin_audit (
 tenant_id snapshot_v1.label NOT NULL REFERENCES snapshot_v1.tenant(tenant_id),
 actor_digest bytea NOT NULL CHECK(octet_length(actor_digest)=32),
 operation text NOT NULL CHECK(operation IN ('rotate','cap','revoke')),
 generation bigint NOT NULL CHECK(generation>=1),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE snapshot_v1.vault_admin_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.vault_admin_grant FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_api_vault ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.customer_api_vault FORCE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.vault_admin_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.vault_admin_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_boundary ON snapshot_v1.vault_admin_grant TO snapshot_owner,vault_admin_issuer,vault_admin_revoker
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY vault_grant_insert ON snapshot_v1.vault_admin_grant AS RESTRICTIVE FOR INSERT TO vault_admin_issuer WITH CHECK(active);
CREATE POLICY vault_grant_revoke ON snapshot_v1.vault_admin_grant AS RESTRICTIVE FOR UPDATE TO vault_admin_revoker USING(active) WITH CHECK(NOT active);
CREATE POLICY tenant_boundary ON snapshot_v1.customer_api_vault TO snapshot_owner
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY tenant_boundary ON snapshot_v1.vault_admin_audit TO snapshot_owner,vault_audit_reviewer
 USING(tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(tenant_id=nullif(current_setting('smarton.tenant',true),''));
-- 016 browser pointer/session remain exact scoped digest locks. No raw cookie.
CREATE POLICY vault_binding_read ON snapshot_v1.browser_session_binding FOR SELECT TO snapshot_owner
 USING(session_user='vault_writer' AND encode(binding_digest,'hex')=current_setting('smarton.vault_binding_digest',true));
CREATE POLICY vault_binding_lock ON snapshot_v1.browser_session_binding FOR UPDATE TO snapshot_owner
 USING(session_user='vault_writer' AND encode(binding_digest,'hex')=current_setting('smarton.vault_binding_digest',true)) WITH CHECK(false);
CREATE POLICY vault_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner
 USING(session_user='vault_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.vault_subject',true),'')
 AND encode(token_digest,'hex')=current_setting('smarton.vault_session_digest',true));
CREATE POLICY vault_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner
 USING(session_user='vault_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.vault_subject',true),'')
 AND encode(token_digest,'hex')=current_setting('smarton.vault_session_digest',true)) WITH CHECK(false);
CREATE POLICY vault_admin_member ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='vault_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.vault_subject',true),''));
CREATE POLICY vault_admin_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='vault_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
 AND subject=nullif(current_setting('smarton.vault_subject',true),'')) WITH CHECK(false);
REVOKE ALL ON snapshot_v1.vault_admin_grant,snapshot_v1.customer_api_vault,snapshot_v1.vault_admin_audit FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO vault_writer,vault_admin_issuer,vault_admin_revoker,vault_audit_reviewer;
GRANT INSERT ON snapshot_v1.vault_admin_grant TO vault_admin_issuer;
GRANT SELECT,UPDATE(active) ON snapshot_v1.vault_admin_grant TO vault_admin_revoker;
GRANT SELECT ON snapshot_v1.vault_admin_audit TO vault_audit_reviewer;

CREATE FUNCTION snapshot_v1.vault_admin_active(t text,s text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.vault_admin_grant%ROWTYPE; m snapshot_v1.membership%ROWTYPE;
 b snapshot_v1.browser_session_binding%ROWTYPE; ss snapshot_v1.customer_session%ROWTYPE;
 binding_hex text:=current_setting('smarton.vault_binding_digest',true);
 session_hex text:=current_setting('smarton.vault_session_digest',true);
 generation_value text:=current_setting('smarton.vault_binding_generation',true);
 BEGIN
 IF session_user<>'vault_writer' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
  OR s IS DISTINCT FROM nullif(current_setting('smarton.vault_subject',true),'') OR t IS NULL OR s IS NULL
  OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 IF binding_hex IS NULL OR binding_hex !~ '^[a-f0-9]{64}$' OR session_hex IS NULL OR session_hex !~ '^[a-f0-9]{64}$'
 OR generation_value IS NULL OR generation_value !~ '^[0-9]{1,16}$' THEN RETURN false; END IF;
 SELECT * INTO b FROM snapshot_v1.browser_session_binding WHERE binding_digest=decode(binding_hex,'hex') FOR SHARE;
 IF NOT FOUND OR b.generation::text<>generation_value OR b.session_digest IS DISTINCT FROM decode(session_hex,'hex')
  OR b.expires_at<=clock_timestamp() THEN RETURN false; END IF;
 SELECT * INTO ss FROM snapshot_v1.customer_session WHERE token_digest=decode(session_hex,'hex') AND tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN false; END IF;
 SELECT * INTO g FROM snapshot_v1.vault_admin_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT g.active OR g.expires_at<=clock_timestamp() THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 RETURN FOUND AND m.active AND m.member_role='viewer' AND least(g.expires_at,b.expires_at,ss.expires_at)>clock_timestamp();
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.vault_generation(t text,s text) RETURNS TABLE(generation bigint,revision bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE v snapshot_v1.customer_api_vault%ROWTYPE;
 BEGIN
 IF NOT snapshot_v1.vault_admin_active(t,s) THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t;
 RETURN QUERY SELECT coalesce(v.generation,0),coalesce(v.revision,0);
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.vault_admin_write(t text,s text,op text,expected_generation bigint,expected_revision bigint,ref_value text,version_value text,
 nonce_value bytea,cipher_value bytea,cap_value bigint,actor_hash bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE v snapshot_v1.customer_api_vault%ROWTYPE; gen bigint; rev bigint; b snapshot_v1.budget%ROWTYPE;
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
 desired:=greatest(coalesce(cap_value,0),obligations)::bigint;
 SELECT coalesce(sum(allocation_minor::numeric) FILTER (WHERE tenant_id<>t),0),
        coalesce(max(allocation_minor) FILTER(WHERE tenant_id=t),0)
 INTO total_other,old_alloc FROM snapshot_v1.tenant_model_allocation WHERE period_start=month_value;
 IF cap_value IS NOT NULL AND (policy.period_start IS NULL OR policy.server_charge_minor IS NULL
       OR (total_other+desired+policy.server_charge_minor>policy.cap_minor AND desired>=old_alloc))
   THEN RETURN false; END IF;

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
CREATE FUNCTION snapshot_v1.vault_admin_status(t text,s text) RETURNS TABLE(configured boolean,monthly_cap_minor bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE v snapshot_v1.customer_api_vault%ROWTYPE;
 BEGIN
 IF NOT snapshot_v1.vault_admin_active(t,s) THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t;
 IF NOT snapshot_v1.vault_admin_active(t,s) THEN RETURN; END IF;
 RETURN QUERY SELECT coalesce(v.active,false),v.monthly_cap_minor;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.vault_admin_status(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.vault_admin_status(text,text) TO vault_writer;
REVOKE ALL ON FUNCTION snapshot_v1.vault_admin_active(text,text),snapshot_v1.vault_generation(text,text),
 snapshot_v1.vault_admin_write(text,text,text,bigint,bigint,text,text,bytea,bytea,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.vault_generation(text,text),snapshot_v1.vault_admin_write(text,text,text,bigint,bigint,text,text,bytea,bytea,bigint,bytea) TO vault_writer;
CREATE FUNCTION snapshot_v1.owner_model_cap_current(t text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE p snapshot_v1.owner_monthly_spend_policy%ROWTYPE; total numeric; allocated bigint;
 month_value date:=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date;
 BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') THEN RETURN false; END IF;
 SELECT * INTO p FROM snapshot_v1.owner_monthly_spend_policy WHERE period_start=month_value FOR SHARE;
 IF NOT FOUND OR p.server_charge_minor IS NULL THEN RETURN false; END IF;
 SELECT coalesce(sum(allocation_minor::numeric),0),max(allocation_minor) FILTER(WHERE tenant_id=t)
 INTO total,allocated FROM snapshot_v1.tenant_model_allocation WHERE period_start=month_value;
 RETURN allocated IS NOT NULL AND allocated>0 AND total+p.server_charge_minor<=p.cap_minor;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.owner_model_cap_current(text) FROM PUBLIC;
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
   IF NOT r.fixture_only THEN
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
   IF NOT r.fixture_only AND p.expires_at<=clock_timestamp() THEN RETURN; END IF;
   RETURN NEXT r;
 END;
 $fn$;
CREATE FUNCTION snapshot_v1.resolve_customer_key_cipher(t text,sub text,jk text,worker text,gen bigint,ref_value text,config_hash text)
 RETURNS TABLE(key_ref text,generation bigint,encryption_key_version text,nonce bytea,ciphertext bytea)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.role_attempt_grant%ROWTYPE; p snapshot_v1.production_provider_approval%ROWTYPE;
 BEGIN
 SELECT * INTO g FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 IF NOT FOUND OR g.fixture_only THEN RETURN; END IF;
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
REVOKE ALL ON FUNCTION snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.resolve_customer_key_cipher(text,text,text,text,bigint,text,text) TO role_attempt_runtime;
-- Metadata-only pre-lease readiness. Does not reveal key/ref/ciphertext and
-- cannot dispatch. Actual key resolution remains after consumed PRESEND.
CREATE FUNCTION snapshot_v1.customer_vault_worker_ready(t text,sub text,jk text,worker text,ref_value text,config_hash text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 BEGIN
 IF session_user<>'role_attempt_runtime' OR t IS NULL OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
  OR worker IS NULL OR worker IS DISTINCT FROM nullif(current_setting('smarton.attempt_worker',true),'')
  OR NOT snapshot_v1.recovery_is_open() OR NOT snapshot_v1.owner_model_cap_current(t) THEN RETURN false; END IF;
 RETURN EXISTS(
   SELECT 1 FROM snapshot_v1.customer_api_vault v
   JOIN snapshot_v1.production_provider_approval p ON p.tenant_id=v.tenant_id AND p.credential_ref=v.key_ref
   JOIN snapshot_v1.role_attempt_grant g ON (g.tenant_id,g.subject,g.job_id,g.lease_generation)=(p.tenant_id,p.subject,p.job_id,p.lease_generation)
   JOIN snapshot_v1.budget b ON b.tenant_id=v.tenant_id AND b.kind='operating' AND b.currency='USD'
      AND b.period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date
   JOIN snapshot_v1.reservation r ON r.tenant_id=b.tenant_id AND (r.kind,r.period_start,r.currency)=(b.kind,b.period_start,b.currency) AND r.request_key=g.reservation_id
   JOIN snapshot_v1.outbox o ON (o.tenant_id,o.request_key)=(r.tenant_id,r.request_key)
   JOIN snapshot_v1.queue_grant q ON q.tenant_id=g.tenant_id AND q.subject=g.subject
   JOIN snapshot_v1.queue_job j ON j.tenant_id=g.tenant_id AND j.subject=g.subject AND j.request_key=g.job_id
   JOIN snapshot_v1.membership m ON m.tenant_id=g.tenant_id AND m.subject=g.subject
   JOIN snapshot_v1.membership w ON w.tenant_id=g.tenant_id AND w.subject=g.worker_actor
   WHERE v.tenant_id=t AND v.active AND v.monthly_cap_minor IS NOT NULL AND v.key_ref=ref_value
    AND p.subject=sub AND p.job_id=jk AND p.active AND p.configuration_sha256=config_hash AND p.expires_at>clock_timestamp()
    AND g.worker_actor=worker AND g.active AND g.kill_switch_clear AND NOT g.fixture_only AND g.authority_sha256=p.authority_sha256 AND g.model=p.model
    AND m.active AND w.active AND w.member_role='artifact_producer_A13' AND g.role='A13'
    AND j.deadline>clock_timestamp()
    AND ((j.state IN ('PLANNED','RETRY_WAIT') AND g.lease_generation=j.generation+1)
         OR (j.state='RUNNING' AND g.lease_generation=j.generation AND j.lease_owner=worker AND j.lease_until>clock_timestamp()))
    AND q.active AND q.expires_at>clock_timestamp() AND least(g.deadline,g.grant_expires_at,g.reservation_expires_at)>extract(epoch FROM clock_timestamp())
    AND b.cap<=v.monthly_cap_minor AND p.owner_cap_microusd::numeric<=v.monthly_cap_minor::numeric*10000
    AND o.state='HELD' AND r.amount::numeric*10000=g.reserved_microusd::numeric AND b.held>=r.amount
 );
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.customer_vault_worker_ready(text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.customer_vault_worker_ready(text,text,text,text,text,text) TO role_attempt_runtime;
COMMIT;
