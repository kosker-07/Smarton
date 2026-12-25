-- Review-only private key enrollment adapter. Not a canonical migration.
-- No table, RLS, HBA, reader-role, provider or budget-policy changes.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$
BEGIN
 IF session_user<>'snapshot_owner' OR current_user<>'snapshot_owner'
 OR NOT snapshot_v1.recovery_is_open() THEN RAISE EXCEPTION 'vault enrollment install denied'; END IF;
 IF NOT (SELECT count(*)=4 AND coalesce(bool_and(p.prosrc=v.body AND p.prosecdef=v.definer
  AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
  AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND has_function_privilege('vault_writer',p.oid,'EXECUTE')=v.definer
  AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
     WHERE a.grantee<>p.proowner AND NOT(v.definer AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='vault_writer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('vault_admin_active',$body0$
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
 $body0$,false),
('vault_generation',$body1$
 DECLARE v snapshot_v1.customer_api_vault%ROWTYPE;
 BEGIN
 IF NOT snapshot_v1.vault_admin_active(t,s) THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t;
 RETURN QUERY SELECT coalesce(v.generation,0),coalesce(v.revision,0);
 END;
 $body1$,true),
('vault_admin_write',$body2$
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
 $body2$,true),
('vault_admin_status',$body3$
 DECLARE v snapshot_v1.customer_api_vault%ROWTYPE;
 BEGIN
 IF NOT snapshot_v1.vault_admin_active(t,s) THEN RETURN; END IF;
 SELECT * INTO v FROM snapshot_v1.customer_api_vault WHERE tenant_id=t;
 IF NOT snapshot_v1.vault_admin_active(t,s) THEN RETURN; END IF;
 RETURN QUERY SELECT coalesce(v.active,false),v.monthly_cap_minor;
 END;
 $body3$,true)
 ) v(name,body,definer) JOIN pg_proc p ON p.proname=v.name JOIN pg_namespace n ON p.pronamespace=n.oid AND n.nspname='snapshot_v1')
 THEN RAISE EXCEPTION 'vault enrollment canonical authority differs'; END IF;
END;
$pre$;
CREATE FUNCTION snapshot_v1.vault_enrollment_binding(t text,s text,d bytea)
 RETURNS TABLE(generation bigint, session_digest bytea)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 DECLARE ptr snapshot_v1.browser_session_binding%ROWTYPE;
 BEGIN
 IF session_user<>'vault_writer' OR t IS NULL OR s IS NULL OR length(t) NOT BETWEEN 1 AND 256 OR length(s) NOT BETWEEN 1 AND 256
  OR t ~ '[[:cntrl:]]' OR s ~ '[[:cntrl:]]' OR t !~ '[^[:space:]]' OR s !~ '[^[:space:]]'
  OR d IS NULL OR octet_length(d)<>32
  OR nullif(current_setting('smarton.tenant',true),'') IS NOT NULL
  OR nullif(current_setting('smarton.vault_subject',true),'') IS NOT NULL
  OR nullif(current_setting('smarton.vault_binding_digest',true),'') IS NOT NULL
  OR nullif(current_setting('smarton.vault_session_digest',true),'') IS NOT NULL
  OR nullif(current_setting('smarton.vault_binding_generation',true),'') IS NOT NULL
  OR NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
 PERFORM set_config('smarton.tenant',t,true);
 PERFORM set_config('smarton.vault_subject',s,true);
 PERFORM set_config('smarton.vault_binding_digest',encode(d,'hex'),true);
 SELECT * INTO ptr FROM snapshot_v1.browser_session_binding WHERE binding_digest=d FOR SHARE;
 IF NOT FOUND OR ptr.generation NOT BETWEEN 1 AND 9007199254740991 OR ptr.session_digest IS NULL
    OR ptr.expires_at<=clock_timestamp() THEN RETURN; END IF;
 PERFORM set_config('smarton.vault_session_digest',encode(ptr.session_digest,'hex'),true);
 PERFORM set_config('smarton.vault_binding_generation',ptr.generation::text,true);
 -- Canonical 017 verifies exact current pointer, current MFA session and
 -- independent tenant-admin grant; no new RLS policy or authority.
 IF NOT snapshot_v1.vault_admin_active(t,s) THEN RETURN; END IF;
 RETURN QUERY SELECT ptr.generation,ptr.session_digest;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.vault_enrollment_binding(text,text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.vault_enrollment_binding(text,text,bytea) TO vault_writer;
COMMIT;
