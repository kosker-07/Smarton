-- Additive REVIEW-ONLY overlay for exact CR18 d84d778c. Never canonical adopt.
-- Provision independent NOINHERIT/NOBYPASSRLS no-membership login roles
-- media_account_verifier, media_vault_admin_issuer, media_vault_writer,
-- media_wire_policy_reviewer first.
-- No seed, real provider credentials, rate verifier, network or migration ledger change.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.media_account_binding (
 tenant_id snapshot_v1.label NOT NULL, account_ref text NOT NULL,
 account_sha256 text NOT NULL UNIQUE CHECK(account_sha256 ~ '^[a-f0-9]{64}$'),
 account_evidence_sha256 text NOT NULL CHECK(account_evidence_sha256 ~ '^[a-f0-9]{64}$'),
 configuration_sha256 text NOT NULL CHECK(configuration_sha256 ~ '^[a-f0-9]{64}$'),
 verified_until timestamptz NOT NULL CHECK(isfinite(verified_until)),active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,account_ref), FOREIGN KEY(tenant_id,account_ref) REFERENCES snapshot_v1.media_prepaid(tenant_id,account_ref)
);
CREATE TABLE snapshot_v1.media_vault_current (
 tenant_id snapshot_v1.label NOT NULL,account_ref text NOT NULL,
 generation bigint NOT NULL DEFAULT 0 CHECK(generation BETWEEN 0 AND 9007199254740991),active boolean NOT NULL DEFAULT false,
 credential_ref text UNIQUE CHECK(credential_ref ~ '^media-ref-[a-f0-9]{32}$'),
 key_version text CHECK(key_version ~ '^[A-Za-z0-9_-]{1,64}$'),nonce bytea CHECK(octet_length(nonce)=12),
 ciphertext bytea CHECK(octet_length(ciphertext) BETWEEN 17 AND 4112),
 PRIMARY KEY(tenant_id,account_ref), FOREIGN KEY(tenant_id,account_ref) REFERENCES snapshot_v1.media_account_binding(tenant_id,account_ref),
 CHECK((active AND generation>0 AND credential_ref IS NOT NULL AND key_version IS NOT NULL AND nonce IS NOT NULL AND ciphertext IS NOT NULL)
    OR (NOT active AND credential_ref IS NULL AND key_version IS NULL AND nonce IS NULL AND ciphertext IS NULL))
);
CREATE TABLE snapshot_v1.media_vault_admin_scope (
 tenant_id snapshot_v1.label NOT NULL,account_ref text NOT NULL,subject snapshot_v1.label NOT NULL,
 mfa_evidence_sha256 text NOT NULL CHECK(mfa_evidence_sha256 ~ '^[a-f0-9]{64}$'),expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,account_ref,subject), FOREIGN KEY(tenant_id,account_ref) REFERENCES snapshot_v1.media_account_binding(tenant_id,account_ref),
 FOREIGN KEY(tenant_id,subject) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
CREATE TABLE snapshot_v1.media_vault_admin_order (
 order_id uuid PRIMARY KEY,tenant_id snapshot_v1.label NOT NULL,account_ref text NOT NULL,subject snapshot_v1.label NOT NULL,
 action text NOT NULL CHECK(action IN ('rotate','revoke')),expected_generation bigint NOT NULL CHECK(expected_generation BETWEEN 0 AND 9007199254740990),
 envelope_sha256 text CHECK(envelope_sha256 ~ '^[a-f0-9]{64}$'),account_sha256 text NOT NULL CHECK(account_sha256 ~ '^[a-f0-9]{64}$'),
 configuration_sha256 text NOT NULL CHECK(configuration_sha256 ~ '^[a-f0-9]{64}$'),approval_evidence_sha256 text NOT NULL CHECK(approval_evidence_sha256 ~ '^[a-f0-9]{64}$'),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),used_at timestamptz,
 FOREIGN KEY(tenant_id,account_ref,subject) REFERENCES snapshot_v1.media_vault_admin_scope(tenant_id,account_ref,subject),
 CHECK((action='rotate')=(envelope_sha256 IS NOT NULL)),CHECK(used_at IS NULL OR used_at<expires_at)
);
-- Additional independent wire policy approval: GPT or original four media
-- approvals alone cannot authorize an unreviewed credential/configuration.
CREATE TABLE snapshot_v1.media_vault_wire_grant (
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,intent text NOT NULL,account_ref text NOT NULL,
 grant_sha256 text NOT NULL CHECK(grant_sha256 ~ '^[a-f0-9]{64}$'),account_sha256 text NOT NULL CHECK(account_sha256 ~ '^[a-f0-9]{64}$'),
 configuration_sha256 text NOT NULL CHECK(configuration_sha256 ~ '^[a-f0-9]{64}$'),credential_generation bigint NOT NULL CHECK(credential_generation>0),
 policy_evidence_sha256 text NOT NULL CHECK(policy_evidence_sha256 ~ '^[a-f0-9]{64}$'),expires_at timestamptz NOT NULL CHECK(isfinite(expires_at)),active boolean NOT NULL DEFAULT true,
 PRIMARY KEY(tenant_id,subject,job_id,intent,credential_generation), FOREIGN KEY(tenant_id,subject,job_id,intent) REFERENCES snapshot_v1.media_grant(tenant_id,subject,job_id,intent),
 FOREIGN KEY(tenant_id,account_ref) REFERENCES snapshot_v1.media_account_binding(tenant_id,account_ref)
);
CREATE TABLE snapshot_v1.media_vault_claim_binding (
 claim_token uuid PRIMARY KEY,tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,intent text NOT NULL,account_ref text NOT NULL,
 wire_sha256 text NOT NULL CHECK(wire_sha256 ~ '^[a-f0-9]{64}$'),grant_sha256 text NOT NULL CHECK(grant_sha256 ~ '^[a-f0-9]{64}$'),
 account_sha256 text NOT NULL CHECK(account_sha256 ~ '^[a-f0-9]{64}$'),account_evidence_sha256 text NOT NULL CHECK(account_evidence_sha256 ~ '^[a-f0-9]{64}$'),configuration_sha256 text NOT NULL CHECK(configuration_sha256 ~ '^[a-f0-9]{64}$'),
 credential_ref text NOT NULL CHECK(credential_ref ~ '^media-ref-[a-f0-9]{32}$'),credential_generation bigint NOT NULL CHECK(credential_generation>0),key_version text NOT NULL CHECK(key_version ~ '^[A-Za-z0-9_-]{1,64}$'),
 effective_until timestamptz NOT NULL CHECK(isfinite(effective_until)),consumed_at timestamptz,
 FOREIGN KEY(tenant_id,subject,job_id,intent) REFERENCES snapshot_v1.media_intent(tenant_id,subject,job_id,intent),
 FOREIGN KEY(tenant_id,account_ref) REFERENCES snapshot_v1.media_account_binding(tenant_id,account_ref),
 CHECK(consumed_at IS NULL OR consumed_at<effective_until)
);
DO $rls$ DECLARE tab text; clause text; BEGIN
 FOREACH tab IN ARRAY ARRAY['media_account_binding','media_vault_current','media_vault_admin_scope','media_vault_admin_order','media_vault_wire_grant','media_vault_claim_binding'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
  clause := CASE tab WHEN 'media_account_binding' THEN 'session_user IN (''media_account_verifier'',''media_vault_admin_issuer'',''media_vault_writer'',''media_wire_policy_reviewer'',''media_runtime'')'
    WHEN 'media_vault_current' THEN 'session_user IN (''media_account_verifier'',''media_vault_admin_issuer'',''media_vault_writer'',''media_wire_policy_reviewer'',''media_runtime'')'
    WHEN 'media_vault_wire_grant' THEN 'session_user IN (''media_wire_policy_reviewer'',''media_runtime'') AND subject=nullif(current_setting(''smarton.media_subject'',true),'''')'
    WHEN 'media_vault_claim_binding' THEN 'session_user=''media_runtime'' AND subject=nullif(current_setting(''smarton.media_subject'',true),'''')'
    ELSE 'session_user IN (''media_vault_admin_issuer'',''media_vault_writer'') AND subject=nullif(current_setting(''smarton.media_subject'',true),'''')' END;
  clause := clause || ' AND tenant_id=nullif(current_setting(''smarton.tenant'',true),'''') AND account_ref=nullif(current_setting(''smarton.media_account'',true),'''')';
  EXECUTE format('CREATE POLICY media_vault_scope ON snapshot_v1.%I TO snapshot_owner USING (%s) WITH CHECK (%s)',tab,clause,clause);
 END LOOP;
END $rls$;
CREATE POLICY media_vault_account_verify_prepaid ON snapshot_v1.media_prepaid FOR SELECT TO snapshot_owner
 USING(session_user='media_account_verifier' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND account_ref=nullif(current_setting('smarton.media_account',true),''));
-- The policy reviewer may read the exact existing grant/cap/prepaid proof
-- through definer functions, not directly and never retrieve ciphertext.
CREATE POLICY media_wire_read_grant ON snapshot_v1.media_grant FOR SELECT TO snapshot_owner
 USING(session_user='media_wire_policy_reviewer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),'') AND account_ref=nullif(current_setting('smarton.media_account',true),''));
CREATE POLICY media_wire_read_cap ON snapshot_v1.media_cap FOR SELECT TO snapshot_owner
 USING(session_user='media_wire_policy_reviewer' AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY media_wire_read_prepaid ON snapshot_v1.media_prepaid FOR SELECT TO snapshot_owner
 USING(session_user='media_wire_policy_reviewer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND account_ref=nullif(current_setting('smarton.media_account',true),''));
CREATE POLICY media_vault_admin_member ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user IN ('media_vault_admin_issuer','media_vault_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),''));
CREATE POLICY media_vault_admin_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user IN ('media_vault_admin_issuer','media_vault_writer') AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),'')) WITH CHECK(false);
GRANT USAGE ON SCHEMA snapshot_v1 TO media_account_verifier,media_vault_admin_issuer,media_vault_writer,media_wire_policy_reviewer;
CREATE FUNCTION snapshot_v1.media_vault_scope_ok(t text,a text,s text) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT t IS NOT NULL AND a IS NOT NULL AND t=nullif(current_setting('smarton.tenant',true),'') AND a=nullif(current_setting('smarton.media_account',true),'') AND (s IS NULL OR s=nullif(current_setting('smarton.media_subject',true),'')) AND snapshot_v1.recovery_is_open()
$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_scope_ok(text,text,text) FROM PUBLIC;
-- Account verifier must independently authenticate provider account and reviewed config;
-- the function does not turn a caller-supplied digest into external proof.
CREATE FUNCTION snapshot_v1.media_vault_register_account(t text,a text,identity text,evidence text,config text,expiry timestamptz) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'media_account_verifier' OR snapshot_v1.media_vault_scope_ok(t,a,NULL) IS NOT TRUE OR identity IS NULL OR evidence IS NULL OR config IS NULL OR expiry IS NULL OR NOT isfinite(expiry) OR expiry<=clock_timestamp() OR NOT EXISTS(SELECT 1 FROM snapshot_v1.media_prepaid p WHERE (p.tenant_id,p.account_ref,p.account_sha256)=(t,a,identity) AND p.valid_until>=expiry) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.media_account_binding VALUES(t,a,identity,evidence,config,expiry,true);
 INSERT INTO snapshot_v1.media_vault_current(tenant_id,account_ref) VALUES(t,a);
 RETURN true;EXCEPTION WHEN unique_violation OR check_violation THEN RETURN false;
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_register_account(text,text,text,text,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_vault_register_account(text,text,text,text,text,timestamptz) TO media_account_verifier;
CREATE FUNCTION snapshot_v1.media_vault_revoke_account(t text,a text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'media_account_verifier' OR snapshot_v1.media_vault_scope_ok(t,a,NULL) IS NOT TRUE THEN RETURN false;END IF;
 UPDATE snapshot_v1.media_account_binding SET active=false WHERE (tenant_id,account_ref)=(t,a) AND active;
 RETURN FOUND;
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_revoke_account(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_vault_revoke_account(text,text) TO media_account_verifier;
-- The independent admin issuer is a trusted MFA/ownership evidence boundary;
-- no public HTTP route or automatic grant issuance is supplied.
CREATE FUNCTION snapshot_v1.media_vault_grant_admin(t text,a text,s text,evidence text,expiry timestamptz) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'media_vault_admin_issuer' OR s IS NULL OR snapshot_v1.media_vault_scope_ok(t,a,s) IS NOT TRUE OR evidence IS NULL OR expiry IS NULL OR NOT isfinite(expiry) OR expiry<=clock_timestamp() THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject)=(t,s) AND m.active FOR SHARE;IF NOT FOUND THEN RETURN false;END IF;
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.media_account_binding x WHERE (x.tenant_id,x.account_ref)=(t,a) AND x.active AND x.verified_until>=expiry) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.media_vault_admin_scope VALUES(t,a,s,evidence,expiry,true);RETURN true;
 EXCEPTION WHEN unique_violation OR check_violation THEN RETURN false;
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_grant_admin(text,text,text,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_vault_grant_admin(text,text,text,text,timestamptz) TO media_vault_admin_issuer;
CREATE FUNCTION snapshot_v1.media_vault_revoke_admin(t text,a text,s text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'media_vault_admin_issuer' OR s IS NULL OR snapshot_v1.media_vault_scope_ok(t,a,s) IS NOT TRUE THEN RETURN false;END IF;
 UPDATE snapshot_v1.media_vault_admin_scope SET active=false WHERE (tenant_id,account_ref,subject)=(t,a,s) AND active;RETURN FOUND;
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_revoke_admin(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_vault_revoke_admin(text,text,text) TO media_vault_admin_issuer;
CREATE FUNCTION snapshot_v1.media_vault_admin_current(t text,a text,s text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF s IS NULL OR session_user NOT IN ('media_vault_admin_issuer','media_vault_writer') OR snapshot_v1.media_vault_scope_ok(t,a,s) IS NOT TRUE THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject)=(t,s) AND m.active FOR SHARE;IF NOT FOUND THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.media_vault_admin_scope x WHERE (x.tenant_id,x.account_ref,x.subject)=(t,a,s) AND x.active AND x.expires_at>clock_timestamp() FOR SHARE;
 RETURN FOUND;
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_admin_current(text,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.media_vault_status(t text,a text,s text) RETURNS TABLE(configured boolean,generation bigint) LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'media_vault_writer' OR NOT snapshot_v1.media_vault_admin_current(t,a,s) THEN RETURN;END IF;
 RETURN QUERY SELECT (v.active AND x.active AND x.verified_until>clock_timestamp()),v.generation FROM snapshot_v1.media_vault_current v JOIN snapshot_v1.media_account_binding x USING(tenant_id,account_ref) WHERE (v.tenant_id,v.account_ref)=(t,a);
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_status(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_vault_status(text,text,text) TO media_vault_writer;
CREATE FUNCTION snapshot_v1.media_vault_approve_order(t text,a text,s text,ord uuid,act text,gen bigint,env text,evidence text,expiry timestamptz) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE x snapshot_v1.media_account_binding%ROWTYPE;v snapshot_v1.media_vault_current%ROWTYPE;
BEGIN
 IF session_user<>'media_vault_admin_issuer' OR NOT snapshot_v1.media_vault_admin_current(t,a,s) OR ord IS NULL OR act IS NULL OR act NOT IN ('rotate','revoke') OR gen IS NULL OR evidence IS NULL OR expiry IS NULL OR NOT isfinite(expiry) OR expiry<=clock_timestamp() THEN RETURN false;END IF;
 SELECT * INTO x FROM snapshot_v1.media_account_binding WHERE (tenant_id,account_ref)=(t,a) FOR SHARE;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO v FROM snapshot_v1.media_vault_current WHERE (tenant_id,account_ref)=(t,a) FOR SHARE;
 IF NOT FOUND OR v.generation<>gen OR (act='rotate' AND (NOT x.active OR x.verified_until<expiry)) OR expiry> (SELECT q.expires_at FROM snapshot_v1.media_vault_admin_scope q WHERE (q.tenant_id,q.account_ref,q.subject)=(t,a,s)) THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.media_vault_admin_order(order_id,tenant_id,account_ref,subject,action,expected_generation,envelope_sha256,account_sha256,configuration_sha256,approval_evidence_sha256,expires_at) VALUES(ord,t,a,s,act,gen,env,x.account_sha256,x.configuration_sha256,evidence,expiry);
 RETURN true;EXCEPTION WHEN unique_violation OR check_violation THEN RETURN false;
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_approve_order(text,text,text,uuid,text,bigint,text,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_vault_approve_order(text,text,text,uuid,text,bigint,text,text,timestamptz) TO media_vault_admin_issuer;
CREATE FUNCTION snapshot_v1.media_vault_apply_order(t text,a text,s text,ord uuid,ref text,ver text,iv bytea,enc bytea) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE x snapshot_v1.media_account_binding%ROWTYPE;v snapshot_v1.media_vault_current%ROWTYPE;o snapshot_v1.media_vault_admin_order%ROWTYPE;instant timestamptz;env text;
BEGIN
 IF session_user<>'media_vault_writer' OR NOT snapshot_v1.media_vault_admin_current(t,a,s) OR ord IS NULL THEN RETURN false;END IF;
 SELECT * INTO x FROM snapshot_v1.media_account_binding WHERE (tenant_id,account_ref)=(t,a) FOR SHARE;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO v FROM snapshot_v1.media_vault_current WHERE (tenant_id,account_ref)=(t,a) FOR UPDATE;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO o FROM snapshot_v1.media_vault_admin_order WHERE (order_id,tenant_id,account_ref,subject)=(ord,t,a,s) FOR UPDATE;instant:=clock_timestamp();
 IF NOT FOUND OR o.used_at IS NOT NULL OR o.expires_at<=instant OR o.expected_generation<>v.generation OR o.account_sha256<>x.account_sha256 OR o.configuration_sha256<>x.configuration_sha256 OR NOT snapshot_v1.media_vault_admin_current(t,a,s) THEN RETURN false;END IF;
 instant:=clock_timestamp();IF o.expires_at<=instant OR instant>= (SELECT q.expires_at FROM snapshot_v1.media_vault_admin_scope q WHERE (q.tenant_id,q.account_ref,q.subject)=(t,a,s)) THEN RETURN false;END IF;
 IF o.action='rotate' THEN
  IF NOT x.active OR x.verified_until<=instant OR ref IS NULL OR ver IS NULL OR iv IS NULL OR enc IS NULL THEN RETURN false;END IF;
  env:=encode(sha256(convert_to(jsonb_build_array(ref,ver,encode(iv,'hex'),encode(enc,'hex'))::text,'UTF8')),'hex');IF env IS DISTINCT FROM o.envelope_sha256 THEN RETURN false;END IF;
  UPDATE snapshot_v1.media_vault_current SET generation=generation+1,active=true,credential_ref=ref,key_version=ver,nonce=iv,ciphertext=enc WHERE (tenant_id,account_ref)=(t,a);
 ELSE
  IF ref IS NOT NULL OR ver IS NOT NULL OR iv IS NOT NULL OR enc IS NOT NULL THEN RETURN false;END IF;
  UPDATE snapshot_v1.media_vault_current SET generation=generation+1,active=false,credential_ref=NULL,key_version=NULL,nonce=NULL,ciphertext=NULL WHERE (tenant_id,account_ref)=(t,a);
 END IF;
 UPDATE snapshot_v1.media_vault_admin_order SET used_at=instant WHERE order_id=ord;RETURN true;
 EXCEPTION WHEN unique_violation OR check_violation THEN RETURN false;
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_apply_order(text,text,text,uuid,text,text,bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_vault_apply_order(text,text,text,uuid,text,text,bytea,bytea) TO media_vault_writer;
-- Trusted reviewer must independently verify actual account/provider contract,
-- auth policy, quoted rate/replay/retention semantics for the original grant.
-- No real reviewer/official proof service is supplied by this overlay.
CREATE FUNCTION snapshot_v1.media_wire_policy_metadata(t text,s text,j text,i text,a text) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE x snapshot_v1.media_account_binding%ROWTYPE;v snapshot_v1.media_vault_current%ROWTYPE;g snapshot_v1.media_grant%ROWTYPE;d text;
BEGIN
 IF session_user<>'media_wire_policy_reviewer' OR s IS NULL OR snapshot_v1.media_vault_scope_ok(t,a,s) IS NOT TRUE THEN RETURN NULL;END IF;
 SELECT * INTO g FROM snapshot_v1.media_grant WHERE (tenant_id,subject,job_id,intent,account_ref)=(t,s,j,i,a);IF NOT FOUND OR NOT g.active OR g.expires_at<=clock_timestamp() THEN RETURN NULL;END IF;
 SELECT * INTO x FROM snapshot_v1.media_account_binding WHERE (tenant_id,account_ref)=(t,a);IF NOT FOUND OR NOT x.active OR x.verified_until<=clock_timestamp() THEN RETURN NULL;END IF;
 SELECT * INTO v FROM snapshot_v1.media_vault_current WHERE (tenant_id,account_ref)=(t,a);IF NOT FOUND OR NOT v.active THEN RETURN NULL;END IF;
 d:=snapshot_v1.media_binding_digest(t,s,j,i);IF d IS NULL THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('grant',d,'account',x.account_sha256,'config',x.configuration_sha256,'generation',v.generation,'until',floor(extract(epoch FROM least(x.verified_until,g.expires_at))*1000)::bigint);
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_wire_policy_metadata(text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_wire_policy_metadata(text,text,text,text,text) TO media_wire_policy_reviewer;
CREATE FUNCTION snapshot_v1.media_wire_policy_approve(t text,s text,j text,i text,a text,grant_hash text,account_hash text,config text,gen bigint,evidence text,expiry timestamptz) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE m jsonb;
BEGIN
 m:=snapshot_v1.media_wire_policy_metadata(t,s,j,i,a);
 IF m IS NULL OR evidence IS NULL OR expiry IS NULL OR NOT isfinite(expiry) OR expiry<=clock_timestamp() OR (m->>'grant',m->>'account',m->>'config',(m->>'generation')::bigint) IS DISTINCT FROM (grant_hash,account_hash,config,gen) OR floor(extract(epoch FROM expiry)*1000)::bigint>(m->>'until')::bigint THEN RETURN false;END IF;
 INSERT INTO snapshot_v1.media_vault_wire_grant VALUES(t,s,j,i,a,grant_hash,account_hash,config,gen,evidence,expiry,true);RETURN true;
 EXCEPTION WHEN unique_violation OR check_violation THEN RETURN false;
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_wire_policy_approve(text,text,text,text,text,text,text,text,bigint,text,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_wire_policy_approve(text,text,text,text,text,text,text,text,bigint,text,timestamptz) TO media_wire_policy_reviewer;
CREATE FUNCTION snapshot_v1.media_wire_policy_revoke(t text,s text,j text,i text,a text,gen bigint) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF session_user<>'media_wire_policy_reviewer' OR s IS NULL OR snapshot_v1.media_vault_scope_ok(t,a,s) IS NOT TRUE THEN RETURN false;END IF;
 UPDATE snapshot_v1.media_vault_wire_grant SET active=false WHERE (tenant_id,subject,job_id,intent,account_ref,credential_generation)=(t,s,j,i,a,gen) AND active;RETURN FOUND;
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_wire_policy_revoke(text,text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_wire_policy_revoke(text,text,text,text,text,bigint) TO media_wire_policy_reviewer;
-- Private current claim resolver; runtime never receives direct table privileges.
-- Wire digest uses the approved fingerprint (which binds exact body, model,
-- webhook and retention), immutable UUID/operation/scope and existing fixed route.
CREATE FUNCTION snapshot_v1.media_vault_claim_check(t text,s text,j text,i text,a text,role_value text,w text,gen bigint,rev bigint,k uuid,token uuid,op text,fp text) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE g snapshot_v1.media_grant%ROWTYPE;b snapshot_v1.media_cap%ROWTYPE;p snapshot_v1.media_prepaid%ROWTYPE;r snapshot_v1.media_intent%ROWTYPE;x snapshot_v1.media_account_binding%ROWTYPE;v snapshot_v1.media_vault_current%ROWTYPE;q snapshot_v1.queue_grant%ROWTYPE;parent snapshot_v1.queue_job%ROWTYPE;wg snapshot_v1.media_vault_wire_grant%ROWTYPE;instant timestamptz;until_value timestamptz;approval_until timestamptz;approved_count integer; mcount integer;grant_hash text;wire_hash text;path text;method text;
BEGIN
 IF session_user<>'media_runtime' OR s IS NULL OR w IS NULL OR j IS NULL OR i IS NULL OR role_value IS NULL OR gen IS NULL OR rev IS NULL OR k IS NULL OR token IS NULL OR fp IS NULL OR op IS NULL OR op NOT IN ('submit','poll','cancel') OR w IS DISTINCT FROM nullif(current_setting('smarton.media_worker',true),'') OR snapshot_v1.media_vault_scope_ok(t,a,s) IS NOT TRUE THEN RETURN NULL;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject IN (s,w) AND m.active ORDER BY m.subject FOR SHARE;GET DIAGNOSTICS mcount=ROW_COUNT;IF mcount<>(CASE WHEN s=w THEN 1 ELSE 2 END) THEN RETURN NULL;END IF;
 SELECT * INTO g FROM snapshot_v1.media_grant WHERE (tenant_id,subject,job_id,intent)=(t,s,j,i) FOR SHARE;
 IF NOT FOUND OR NOT g.active OR (g.account_ref,g.role,g.worker_actor,g.lease_generation,g.fingerprint) IS DISTINCT FROM (a,role_value,w,gen,fp) THEN RETURN NULL;END IF;
 SELECT * INTO b FROM snapshot_v1.media_cap WHERE (tenant_id,period_start)=(t,g.period_start) FOR UPDATE;IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT * INTO p FROM snapshot_v1.media_prepaid WHERE (tenant_id,account_ref)=(t,a) FOR UPDATE;IF NOT FOUND THEN RETURN NULL;END IF;
 SELECT * INTO r FROM snapshot_v1.media_intent WHERE (tenant_id,subject,job_id,intent)=(t,s,j,i) FOR UPDATE;
 IF NOT FOUND OR (r.account_ref,r.role,r.revision,r.idempotency_key,r.claim_token,r.claim_op,r.fingerprint) IS DISTINCT FROM (a,role_value,rev,k,token,op,fp) OR r.presend_at IS NOT NULL OR r.state IN ('completed','failed','nsfw','canceled') THEN RETURN NULL;END IF;
 SELECT * INTO x FROM snapshot_v1.media_account_binding WHERE (tenant_id,account_ref)=(t,a) FOR SHARE;IF NOT FOUND OR NOT x.active OR x.account_sha256<>p.account_sha256 THEN RETURN NULL;END IF;
 SELECT * INTO v FROM snapshot_v1.media_vault_current WHERE (tenant_id,account_ref)=(t,a) FOR SHARE;IF NOT FOUND OR NOT v.active THEN RETURN NULL;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_grant WHERE (tenant_id,subject)=(t,s) FOR SHARE;IF NOT FOUND OR NOT q.active THEN RETURN NULL;END IF;
 SELECT * INTO parent FROM snapshot_v1.queue_job WHERE (tenant_id,subject,request_key)=(t,s,j) FOR SHARE;IF NOT FOUND OR parent.state<>'RUNNING' OR parent.lease_owner IS DISTINCT FROM w OR parent.generation<>gen THEN RETURN NULL;END IF;
 instant:=clock_timestamp();until_value:=least(r.claim_until,g.expires_at,q.expires_at,parent.lease_until,parent.deadline,x.verified_until);grant_hash:=snapshot_v1.media_binding_digest(t,s,j,i);
 IF until_value IS NULL OR until_value<=instant OR grant_hash IS NULL OR r.claim_until IS NULL OR r.claim_until>least(g.expires_at,q.expires_at,parent.lease_until,parent.deadline) THEN RETURN NULL;END IF;
 SELECT * INTO wg FROM snapshot_v1.media_vault_wire_grant WHERE (tenant_id,subject,job_id,intent,account_ref,credential_generation)=(t,s,j,i,a,v.generation) FOR SHARE;
 IF NOT FOUND OR NOT wg.active OR (wg.grant_sha256,wg.account_sha256,wg.configuration_sha256) IS DISTINCT FROM (grant_hash,x.account_sha256,x.configuration_sha256) OR wg.expires_at<=clock_timestamp() THEN RETURN NULL;END IF;
 until_value:=least(until_value,wg.expires_at);
 IF op='submit' THEN
  SELECT count(*),min(z.expires_at) INTO approved_count,approval_until FROM snapshot_v1.media_approval z WHERE (z.tenant_id,z.subject,z.job_id,z.intent)=(t,s,j,i) AND z.grant_sha256=grant_hash;
  instant:=clock_timestamp();
  IF b.stopped OR p.stopped OR approved_count<>4 OR approval_until<=instant OR p.valid_until<=instant OR r.replay_until<=instant OR r.claim_until>least(approval_until,p.valid_until,r.replay_until,(g.period_start+interval '1 month') AT TIME ZONE 'UTC') OR g.period_start<>date_trunc('month',instant AT TIME ZONE 'UTC')::date OR r.blocked OR r.request_id IS NOT NULL THEN RETURN NULL;END IF;
  until_value:=least(until_value,approval_until,p.valid_until,r.replay_until,(g.period_start+interval '1 month') AT TIME ZONE 'UTC');path:='/'||g.model;method:='POST';
 ELSE
  IF r.request_id IS NULL OR (op='cancel' AND r.state<>'queued') THEN RETURN NULL;END IF;
  path:='/requests/'||r.request_id::text||CASE WHEN op='poll' THEN '/status' ELSE '/cancel' END;method:=CASE WHEN op='poll' THEN 'GET' ELSE 'POST' END;
 END IF;
 IF until_value<=clock_timestamp() THEN RETURN NULL;END IF;
 wire_hash:=encode(sha256(convert_to(jsonb_build_array('smarton-media-wire-v1',t,s,j,i,a,role_value,w,gen,rev,k::text,token::text,op,fp,r.request_id::text,method,path,g.retention_seconds)::text,'UTF8')),'hex');
 IF snapshot_v1.media_vault_scope_ok(t,a,s) IS NOT TRUE OR until_value<=clock_timestamp() THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('wire',wire_hash,'claim',encode(sha256(convert_to(token::text,'UTF8')),'hex'),'grant',grant_hash,'account',x.account_sha256,'evidence',x.account_evidence_sha256,'config',x.configuration_sha256,'ref',v.credential_ref,'generation',v.generation,'version',v.key_version,'nonce',encode(v.nonce,'hex'),'ciphertext',encode(v.ciphertext,'hex'),'until',floor(extract(epoch FROM until_value)*1000)::bigint);
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_claim_check(text,text,text,text,text,text,text,bigint,bigint,uuid,uuid,text,text) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.resolve_media_cipher(t text,s text,j text,i text,a text,role_value text,w text,gen bigint,rev bigint,k uuid,token uuid,op text,fp text,wire text) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v jsonb;
BEGIN
 v:=snapshot_v1.media_vault_claim_check(t,s,j,i,a,role_value,w,gen,rev,k,token,op,fp);
 IF v IS NULL OR wire IS DISTINCT FROM v->>'wire' OR snapshot_v1.media_vault_scope_ok(t,a,s) IS NOT TRUE OR (v->>'until')::bigint<=floor(extract(epoch FROM clock_timestamp())*1000)::bigint THEN RETURN NULL;END IF;
 INSERT INTO snapshot_v1.media_vault_claim_binding(claim_token,tenant_id,subject,job_id,intent,account_ref,wire_sha256,grant_sha256,account_sha256,account_evidence_sha256,configuration_sha256,credential_ref,credential_generation,key_version,effective_until)
 VALUES(token,t,s,j,i,a,v->>'wire',v->>'grant',v->>'account',v->>'evidence',v->>'config',v->>'ref',(v->>'generation')::bigint,v->>'version',to_timestamp((v->>'until')::numeric/1000));
 -- Do not release even ciphertext after a lock wait crossed the current
 -- scope/recovery fence or deadline; raise to roll back inserted binding.
 IF snapshot_v1.media_vault_scope_ok(t,a,s) IS NOT TRUE OR (v->>'until')::bigint<=floor(extract(epoch FROM clock_timestamp())*1000)::bigint THEN RAISE EXCEPTION 'media_vault_resolution_expired';END IF;
 RETURN v;EXCEPTION WHEN unique_violation THEN RETURN NULL;
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.resolve_media_cipher(text,text,text,text,text,text,text,bigint,bigint,uuid,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.resolve_media_cipher(text,text,text,text,text,text,text,bigint,bigint,uuid,uuid,text,text,text) TO media_runtime;
-- Disable old direct presend on this overlay; all existing operations except
-- presend retain exact original implementation. New presend requires vault binding.
ALTER FUNCTION snapshot_v1.media_apply(text,text,text,text,text,text,text,bigint,text,text,bigint,uuid,uuid,uuid,text,text,bytea,boolean,text,integer,timestamptz) RENAME TO media_apply_vault_internal;
REVOKE ALL ON FUNCTION snapshot_v1.media_apply_vault_internal(text,text,text,text,text,text,text,bigint,text,text,bigint,uuid,uuid,uuid,text,text,bytea,boolean,text,integer,timestamptz) FROM PUBLIC,media_runtime,media_reconciler;
CREATE FUNCTION snapshot_v1.media_apply(t text,s text,j text,i text,a text,role_value text,w text,gen bigint,op text,fp text,rev bigint,k uuid,token uuid,rid uuid,newstate text,digest text,cipher bytea,out_error boolean,model_value text,retention_value integer,locator_expiry timestamptz) RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN op='presend' THEN NULL ELSE snapshot_v1.media_apply_vault_internal(t,s,j,i,a,role_value,w,gen,op,fp,rev,k,token,rid,newstate,digest,cipher,out_error,model_value,retention_value,locator_expiry) END
$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_apply(text,text,text,text,text,text,text,bigint,text,text,bigint,uuid,uuid,uuid,text,text,bytea,boolean,text,integer,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_apply(text,text,text,text,text,text,text,bigint,text,text,bigint,uuid,uuid,uuid,text,text,bytea,boolean,text,integer,timestamptz) TO media_runtime,media_reconciler;
CREATE FUNCTION snapshot_v1.media_vault_presend(t text,s text,j text,i text,a text,role_value text,w text,gen bigint,rev bigint,k uuid,token uuid,op text,fp text,wire text) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v jsonb;cb snapshot_v1.media_vault_claim_binding%ROWTYPE;outcome jsonb;instant timestamptz;
BEGIN
 v:=snapshot_v1.media_vault_claim_check(t,s,j,i,a,role_value,w,gen,rev,k,token,op,fp);
 IF v IS NULL OR wire IS DISTINCT FROM v->>'wire' THEN RETURN NULL;END IF;
 SELECT * INTO cb FROM snapshot_v1.media_vault_claim_binding WHERE (claim_token,tenant_id,subject,job_id,intent,account_ref)=(token,t,s,j,i,a) FOR UPDATE;instant:=clock_timestamp();
 IF NOT FOUND OR cb.consumed_at IS NOT NULL OR cb.effective_until<=instant OR (cb.wire_sha256,cb.grant_sha256,cb.account_sha256,cb.account_evidence_sha256,cb.configuration_sha256,cb.credential_ref,cb.credential_generation,cb.key_version) IS DISTINCT FROM (v->>'wire',v->>'grant',v->>'account',v->>'evidence',v->>'config',v->>'ref',(v->>'generation')::bigint,v->>'version') OR cb.effective_until>to_timestamp((v->>'until')::numeric/1000) THEN RETURN NULL;END IF;
 outcome:=snapshot_v1.media_apply_vault_internal(t,s,j,i,a,role_value,w,gen,'presend',fp,rev,k,token,NULL,op,NULL,NULL,NULL,NULL,NULL,NULL);
 IF outcome IS NULL OR outcome->>'ok'<>'true' THEN RETURN NULL;END IF;
 instant:=clock_timestamp();IF instant>=cb.effective_until THEN RAISE EXCEPTION 'media_vault_claim_expired';END IF;
 UPDATE snapshot_v1.media_vault_claim_binding SET consumed_at=instant WHERE claim_token=token;
 RETURN jsonb_build_object('wire',cb.wire_sha256,'claim',encode(sha256(convert_to(token::text,'UTF8')),'hex'),'grant',cb.grant_sha256,'account',cb.account_sha256,'evidence',cb.account_evidence_sha256,'config',cb.configuration_sha256,'ref',cb.credential_ref,'generation',cb.credential_generation,'version',cb.key_version,'until',floor(extract(epoch FROM cb.effective_until)*1000)::bigint);
END$$;
REVOKE ALL ON FUNCTION snapshot_v1.media_vault_presend(text,text,text,text,text,text,text,bigint,bigint,uuid,uuid,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_vault_presend(text,text,text,text,text,text,text,bigint,bigint,uuid,uuid,text,text,text) TO media_runtime;
COMMIT;
