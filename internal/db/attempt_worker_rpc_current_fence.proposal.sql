-- Review-only current metadata fence for managed A14; no new grants or tables.
-- The old 012 current body can report metadata while the stage claim trigger
-- correctly rejects revoked owner consent. Preserve the existing signature,
-- owner, ACL, metadata checks and every other role's path.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_proc p
   WHERE p.oid=to_regprocedure('snapshot_v1.role_attempt_current(text,text,text,text,bigint)')
   AND p.prosrc=$old$
 BEGIN
   IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true OR EXISTS(
     SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
       AND a.state NOT IN ('CLAIMED','PRESEND')) THEN RETURN; END IF;
   RETURN QUERY SELECT * FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen);
 END;
 $old$
   AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
   AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
   AND has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE')
   AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
     WHERE a.grantee<>p.proowner AND NOT (a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime')
       AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))
 THEN RAISE EXCEPTION 'attempt current original exact seam differs';END IF;
 IF NOT (SELECT count(*)=4 AND coalesce(bool_and(
   encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.digest AND NOT p.prosecdef
   AND p.provolatile::text=v.vol AND pg_get_userbyid(p.proowner)='snapshot_owner'
   AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
   AND NOT has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE')
   AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)),false)
 FROM (VALUES
 ('snapshot_v1.manifest_a14_runtime_current(text,text,text,text,bigint,text)','56802b470beb1b59cd0ef1f82f7631356cbc6e94674c790bd44b891acc7cd534','v'),
 ('snapshot_v1.manifest_a14_runtime_form2_current(text,text,text,bigint,text)','06ab4129bb85712a3ddad96e244c5b396306bdf9e192e48f137f28f315ea1b4e','v'),
 ('snapshot_v1.manifest_a14_derivation_pins()','4a2d05912a05de1fc764023961e840b89fff77592bcf026889edcb2700eebb3f','s'),
 ('snapshot_v1.manifest_a14_derivation_seams()','8bc0bd742d5ac122a0f9e180aa90bec7a43b83ab69dca58e8b706ed7f204477f','s')
 ) v(sig,digest,vol) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig))
 THEN RAISE EXCEPTION 'managed A14 private exact runtime differs';END IF;
 IF NOT snapshot_v1.manifest_a14_derivation_pins() OR NOT snapshot_v1.manifest_a14_derivation_seams()
 THEN RAISE EXCEPTION 'managed A14 derivation seams differ';END IF;
END;
$p$;

CREATE OR REPLACE FUNCTION snapshot_v1.role_attempt_current(t text,sub text,jk text,worker text,gen bigint)
 RETURNS SETOF snapshot_v1.role_attempt_grant LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
 AS $fn$
 BEGIN
   IF snapshot_v1.attempt_bound(t,sub,jk,worker,gen) IS DISTINCT FROM true OR EXISTS(
     SELECT 1 FROM snapshot_v1.role_attempt a WHERE a.tenant_id=t AND a.subject=sub AND a.job_id=jk
       AND a.state NOT IN ('CLAIMED','PRESEND')) THEN RETURN; END IF;
   RETURN QUERY SELECT * FROM snapshot_v1.attempt_current_row(t,sub,jk,worker,gen) AS g
    WHERE CASE WHEN g.role='A14' AND g.model='deepseek-flash'
      THEN snapshot_v1.manifest_a14_runtime_current(t,sub,jk,worker,gen,NULL)
      ELSE true END;
 END;
 $fn$;

DO $p$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_proc p
   WHERE p.oid=to_regprocedure('snapshot_v1.role_attempt_current(text,text,text,text,bigint)')
   AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='3d3de8cfbbce7388597280404ba6044ea41dd5a3002aa93c7aecea42e26b7377'
   AND p.prosecdef AND p.provolatile='v' AND pg_get_userbyid(p.proowner)='snapshot_owner'
   AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
   AND has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE')
   AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
     WHERE a.grantee<>p.proowner AND NOT (a.grantee=(SELECT oid FROM pg_roles WHERE rolname='role_attempt_runtime')
       AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)))
 THEN RAISE EXCEPTION 'attempt current guarded exact seam differs';END IF;
END;
$p$;
COMMIT;
