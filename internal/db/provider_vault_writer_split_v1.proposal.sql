-- Review only; new dedicated provider principal must be pre-created dormant.
-- Install only after exact strategy union and vault enrollment binding. The
-- old profile remains unchanged. Preserve the reviewed shared budget write
-- functions; move only the DeepSeek administration authority. No CONNECT,
-- password, provider dispatch, key lookup, or customer data migration.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $pre$
DECLARE actual_names text[]; expected_role name:='deepseek_vault_writer';
BEGIN
 IF current_user<>'snapshot_owner' OR session_user<>'snapshot_owner'
 OR pg_my_temp_schema()<>0 OR current_setting('server_version_num')::integer/10000<>16
 OR snapshot_v1.recovery_is_open() IS NOT TRUE THEN RAISE EXCEPTION 'provider vault split installer denied';END IF;
 IF NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=expected_role AND r.rolcanlogin
   AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
   AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.roleid=r.oid OR m.member=r.oid)
   AND NOT has_database_privilege(r.oid,current_database(),'CONNECT,CREATE,TEMPORARY'))
 THEN RAISE EXCEPTION 'provider vault split dormant role required';END IF;
 IF EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_schema_privilege(expected_role,n.oid,'USAGE,CREATE'))
 OR EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_' AND has_schema_privilege(expected_role,n.oid,'CREATE'))
 OR EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_' AND has_function_privilege(expected_role,p.oid,'EXECUTE'))
 THEN RAISE EXCEPTION 'provider vault split role pre-existing access';END IF;
 IF NOT (SELECT count(*)=8 AND coalesce(bool_and((
   encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest AND p.prosecdef=e.open_fn
   AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
   AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
   AND has_function_privilege('vault_writer',p.oid,'EXECUTE')=e.open_fn
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
       WHERE a.grantee<>p.proowner AND NOT(e.open_fn AND a.grantee=(SELECT oid FROM pg_roles WHERE rolname='vault_writer') AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))) IS TRUE),false)
  FROM (VALUES
   ('snapshot_v1.vault_admin_active(text,text)','d1880456b9b0dab55d138fe7ebbb944a7090d5f7f049af7443958fe2a9d7c24a',false),
   ('snapshot_v1.vault_generation(text,text)','ce28a8a5c85ee8c76265e4896cbf5fa83f7a429200ca1cddf93b540b305da9e1',true),
   ('snapshot_v1.vault_admin_write(text,text,text,bigint,bigint,text,text,bytea,bytea,bigint,bytea)','18998c29e628f7ad1bce94a185a1b53513e3f72395d0a78cd31e67ae2429bfc7',true),
   ('snapshot_v1.vault_admin_status(text,text)','ad60ffa4325499259e09b58449f64b87c138c5273ddc023d27fb485204e5c2b7',true),
   ('snapshot_v1.vault_enrollment_binding(text,text,bytea)','4bbc46f1ee952ea71c3fd01c27847c33f1e2d53616525955f25b1161cdc456b3',true),
   ('snapshot_v1.deepseek_admin_active(text,text)','e667707fff027cfed0f6ed9aaae9ea06a77e02c119e34d803a2b6efa12f227f4',false),
   ('snapshot_v1.deepseek_admin_generation(text,text)','471429eff2b1579e3b47115d8aad58a84430ecac3237c88a5baeb1dc3746b1d7',true),
   ('snapshot_v1.deepseek_admin_write(text,text,text,bigint,text,text,bytea,bytea,bigint,bytea)','3bfd18181b9effe3e86152283bbd7616ac3ee7de4beac0727b8f600afd8edd78',true)
  ) e(sig,digest,open_fn) JOIN pg_proc p ON p.oid=to_regprocedure(e.sig))
 THEN RAISE EXCEPTION 'provider vault split exact prior functions differ';END IF;
 SELECT array_agg(p.proname::text ORDER BY p.proname) INTO actual_names FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_' AND has_function_privilege('vault_writer',p.oid,'EXECUTE');
 IF actual_names IS DISTINCT FROM ARRAY['deepseek_admin_generation','deepseek_admin_write','vault_admin_status','vault_admin_write','vault_enrollment_binding','vault_generation']
 THEN RAISE EXCEPTION 'provider vault split exact prior grants differ';END IF;
 IF EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN (VALUES('vault_writer'),('deepseek_vault_writer')) r(role)
  WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_' AND c.relkind IN ('r','p','v','m','f')
   AND(has_any_column_privilege(r.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r.role,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 THEN RAISE EXCEPTION 'provider vault split raw privileges denied';END IF;
 IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='snapshot_v1' AND c.relname IN ('customer_api_vault','deepseek_vault','vault_admin_audit','deepseek_vault_audit')
       AND pg_get_userbyid(c.relowner)='snapshot_owner' AND c.relrowsecurity AND c.relforcerowsecurity)<>4
 THEN RAISE EXCEPTION 'provider vault split exact prior RLS differs';END IF;
END;$pre$;
-- Same digest, MFA, subject and member locks as the existing 017 path.
-- Neither provider role can mint/modify browser sessions or grants.
CREATE POLICY provider_split_binding_read ON snapshot_v1.browser_session_binding FOR SELECT TO snapshot_owner
 USING(session_user='deepseek_vault_writer' AND encode(binding_digest,'hex')=current_setting('smarton.vault_binding_digest',true));
CREATE POLICY provider_split_binding_lock ON snapshot_v1.browser_session_binding FOR UPDATE TO snapshot_owner
 USING(session_user='deepseek_vault_writer' AND encode(binding_digest,'hex')=current_setting('smarton.vault_binding_digest',true)) WITH CHECK(false);
CREATE POLICY provider_split_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner
 USING(session_user='deepseek_vault_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.vault_subject',true),'')
 AND encode(token_digest,'hex')=current_setting('smarton.vault_session_digest',true));
CREATE POLICY provider_split_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner
 USING(session_user='deepseek_vault_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.vault_subject',true),'')
 AND encode(token_digest,'hex')=current_setting('smarton.vault_session_digest',true)) WITH CHECK(false);
CREATE POLICY provider_split_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user='deepseek_vault_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.vault_subject',true),''));
CREATE POLICY provider_split_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user='deepseek_vault_writer' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.vault_subject',true),'')) WITH CHECK(false);
-- Retain the existing shared allocation fence. DeepSeek can read/lock only
-- the current UTC owner period (never change owner cost/cap), sum its
-- allocations, and update only its exact tenant's current period allocation.
CREATE POLICY provider_split_owner_read ON snapshot_v1.owner_monthly_spend_policy FOR SELECT TO snapshot_owner
 USING(session_user='deepseek_vault_writer' AND period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date);
CREATE POLICY provider_split_owner_lock ON snapshot_v1.owner_monthly_spend_policy FOR UPDATE TO snapshot_owner
 USING(session_user='deepseek_vault_writer' AND period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date) WITH CHECK(false);
CREATE POLICY provider_split_allocation_read ON snapshot_v1.tenant_model_allocation FOR SELECT TO snapshot_owner
 USING(session_user='deepseek_vault_writer' AND period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date);
CREATE POLICY provider_split_allocation_insert ON snapshot_v1.tenant_model_allocation FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='deepseek_vault_writer' AND period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
CREATE POLICY provider_split_allocation_update ON snapshot_v1.tenant_model_allocation FOR UPDATE TO snapshot_owner
 USING(session_user='deepseek_vault_writer' AND period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date AND tenant_id=nullif(current_setting('smarton.tenant',true),''))
 WITH CHECK(session_user='deepseek_vault_writer' AND period_start=date_trunc('month',clock_timestamp() AT TIME ZONE 'UTC')::date AND tenant_id=nullif(current_setting('smarton.tenant',true),''));
-- Cross-provider locking/read of a cap is necessary for the shared fence;
-- neither provider role may insert/update/delete the other's ciphertext or
-- append to the other's audit table. UPDATE visibility stays for SHARE locks.
CREATE POLICY provider_split_openai_insert ON snapshot_v1.customer_api_vault AS RESTRICTIVE FOR INSERT TO snapshot_owner WITH CHECK(session_user<>'deepseek_vault_writer');
CREATE POLICY provider_split_openai_update ON snapshot_v1.customer_api_vault AS RESTRICTIVE FOR UPDATE TO snapshot_owner USING(true) WITH CHECK(session_user<>'deepseek_vault_writer');
CREATE POLICY provider_split_openai_delete ON snapshot_v1.customer_api_vault AS RESTRICTIVE FOR DELETE TO snapshot_owner USING(session_user<>'deepseek_vault_writer');
CREATE POLICY provider_split_deepseek_insert ON snapshot_v1.deepseek_vault AS RESTRICTIVE FOR INSERT TO snapshot_owner WITH CHECK(session_user<>'vault_writer');
CREATE POLICY provider_split_deepseek_update ON snapshot_v1.deepseek_vault AS RESTRICTIVE FOR UPDATE TO snapshot_owner USING(true) WITH CHECK(session_user<>'vault_writer');
CREATE POLICY provider_split_deepseek_delete ON snapshot_v1.deepseek_vault AS RESTRICTIVE FOR DELETE TO snapshot_owner USING(session_user<>'vault_writer');
CREATE POLICY provider_split_openai_audit ON snapshot_v1.vault_admin_audit AS RESTRICTIVE FOR INSERT TO snapshot_owner WITH CHECK(session_user<>'deepseek_vault_writer');
CREATE POLICY provider_split_deepseek_audit ON snapshot_v1.deepseek_vault_audit AS RESTRICTIVE FOR INSERT TO snapshot_owner WITH CHECK(session_user<>'vault_writer');
CREATE OR REPLACE FUNCTION snapshot_v1.deepseek_admin_active(t text,s text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE g snapshot_v1.vault_admin_grant%ROWTYPE; dg snapshot_v1.deepseek_vault_admin_grant%ROWTYPE; m snapshot_v1.membership%ROWTYPE;
 b snapshot_v1.browser_session_binding%ROWTYPE; ss snapshot_v1.customer_session%ROWTYPE;
 binding_hex text:=current_setting('smarton.vault_binding_digest',true);
 session_hex text:=current_setting('smarton.vault_session_digest',true);
 generation_value text:=current_setting('smarton.vault_binding_generation',true);
 BEGIN
 IF session_user<>'deepseek_vault_writer' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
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
 SELECT * INTO dg FROM snapshot_v1.deepseek_vault_admin_grant WHERE tenant_id=t AND subject=s FOR SHARE;
 IF NOT FOUND OR NOT dg.active OR dg.expires_at<=clock_timestamp() THEN RETURN false; END IF;
 SELECT * INTO m FROM snapshot_v1.membership WHERE tenant_id=t AND subject=s FOR SHARE;
 RETURN FOUND AND m.active AND m.member_role='viewer' AND least(g.expires_at,dg.expires_at,b.expires_at,ss.expires_at)>clock_timestamp();
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.deepseek_admin_active(text,text) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION snapshot_v1.deepseek_admin_generation(text,text),snapshot_v1.deepseek_admin_write(text,text,text,bigint,text,text,bytea,bytea,bigint,bytea) FROM vault_writer;
GRANT USAGE ON SCHEMA snapshot_v1 TO deepseek_vault_writer;
GRANT EXECUTE ON FUNCTION snapshot_v1.deepseek_admin_generation(text,text),snapshot_v1.deepseek_admin_write(text,text,text,bigint,text,text,bytea,bytea,bigint,bytea) TO deepseek_vault_writer;
COMMIT;
