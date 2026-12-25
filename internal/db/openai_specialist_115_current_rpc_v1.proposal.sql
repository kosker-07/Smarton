-- Review-only isolated specialist RPC contract on verified corrected 115.
-- Existing first-four and GM function bodies and ACLs never rewritten.
-- Uses the existing non-login default dormant role_attempt_runtime identity;
-- every new method reaches exact specialist-only scope checked before current.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $seam$
DECLARE orig oid;body text;ddl text; rec record; sig text;new_sig text; new_oid oid;
 old_guard constant text:=$guard$   IF NOT r.fixture_only AND r.role NOT IN ('A01','A02','A13','A14','GM') THEN RETURN; END IF;$guard$;
 new_guard constant text:=$guard$   IF r.fixture_only OR r.role NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12') THEN RETURN; END IF;
   IF NOT r.fixture_only THEN
      IF r.role NOT IN ('A03','A06','A07','A08','A09','A10','A11','A12')
       OR r.model !~ '^gpt-[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' OR r.model LIKE 'gpt-fixture%'
       OR r.route<>'gpt-primary' OR r.policy_version<>'specialist-draft-v1'
       OR r.job_id !~ '^sp1-[a-f0-9]{48}-A(03|06|07|08|09|10|11|12)$'
       OR snapshot_v1.specialist_job_claim_source_current(t,sub,jk,r.role,worker) IS DISTINCT FROM true
       OR NOT EXISTS(SELECT FROM snapshot_v1.specialist_source_binding specialist_bound
        WHERE (specialist_bound.tenant_id,specialist_bound.subject,specialist_bound.job_id,specialist_bound.role,specialist_bound.worker_actor,specialist_bound.role_job_sha)=(t,sub,jk,r.role,worker,r.role_job_sha256))
       THEN RETURN; END IF;
   END IF;$guard$;
BEGIN
 IF to_regprocedure('snapshot_v1.specialist_job_claim_source_current(text,text,text,text,text)') IS NULL OR
    to_regprocedure('snapshot_v1.specialist_attempt_current_row(text,text,text,text,bigint)') IS NOT NULL THEN
    RAISE EXCEPTION 'specialist isolated source/current predecessor missing'; END IF;
 orig:=to_regprocedure('snapshot_v1.attempt_current_row(text,text,text,text,bigint)');
 SELECT p.prosrc INTO body FROM pg_proc p WHERE p.oid=orig AND
  encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='d3540784d99654df06997a7025dfb7045973b217f2a93c9622bc1b549ff6a0ff'
  AND pg_get_userbyid(p.proowner)='snapshot_owner' AND NOT p.prosecdef AND p.provolatile='v'
  AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner);
 IF NOT FOUND OR length(body)-length(replace(body,old_guard,''))<>length(old_guard) THEN
   RAISE EXCEPTION 'specialist isolated exact current predecessor drift'; END IF;
 EXECUTE format('CREATE FUNCTION snapshot_v1.specialist_attempt_current_row(t text,sub text,jk text,worker text,gen bigint) RETURNS SETOF snapshot_v1.role_attempt_grant LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS %L',replace(body,old_guard,new_guard));
 REVOKE ALL ON FUNCTION snapshot_v1.specialist_attempt_current_row(text,text,text,text,bigint) FROM PUBLIC;
 FOR rec IN SELECT * FROM (VALUES
 ('snapshot_v1.claim_role_attempt(text,text,text,text,bigint,text,text,text)','9345a6a243794a012794b84340f6757f083c66efdb6d4b81f5f0bc8772b33998','specialist_claim_role_attempt'),
 ('snapshot_v1.finish_role_attempt(text,text,text,text,bigint,text,text,text,text,text,text,text,bigint,bigint,bigint)','93cd0b8adde65cfe40c7d98e1c264547ea0b6e4ac86d14265477b91d371aea54','specialist_finish_role_attempt'),
 ('snapshot_v1.role_attempt_audit_event(text,text,text,text,bigint,text,text,text,text,text,text,text)','baa632bfa6f3eef881dd72d2b2dafbc67b5285f44ea205967d019b2aa2d5a4e2','specialist_role_attempt_audit_event'),
 ('snapshot_v1.role_attempt_current(text,text,text,text,bigint)','fec8107d8f6126218e15a7680400b78cc6f149025f74c4b87f7b7e60b921f3b2','specialist_role_attempt_current')
 ) AS v(sig,digest,new_name) LOOP
  orig:=to_regprocedure(rec.sig);
  SELECT p.prosrc,pg_get_functiondef(p.oid) INTO body,ddl FROM pg_proc p WHERE p.oid=orig
   AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=rec.digest
   AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.prosecdef AND p.provolatile='v'
   AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
   AND has_function_privilege('role_attempt_runtime',p.oid,'EXECUTE')
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(a.grantee='role_attempt_runtime'::regrole AND a.privilege_type='EXECUTE' AND NOT a.is_grantable));
  IF NOT FOUND OR position('snapshot_v1.attempt_current_row(' in body)=0 THEN RAISE EXCEPTION 'specialist exact old RPC predecessor missing';END IF;
  sig:=split_part(rec.sig,'(',1);new_sig:='snapshot_v1.'||rec.new_name||'('||split_part(rec.sig,'(',2);
  IF to_regprocedure(new_sig) IS NOT NULL OR position('CREATE OR REPLACE FUNCTION '||sig||'(' in ddl)<>1 THEN
   RAISE EXCEPTION 'specialist isolated RPC identity mismatch';END IF;
  ddl:=replace(ddl,'CREATE OR REPLACE FUNCTION '||sig||'(','CREATE FUNCTION snapshot_v1.'||rec.new_name||'(');
  ddl:=replace(ddl,'snapshot_v1.attempt_current_row(','snapshot_v1.specialist_attempt_current_row(');
  EXECUTE ddl;
  new_oid:=to_regprocedure(new_sig);
  IF NOT EXISTS(SELECT FROM pg_proc p WHERE p.oid=new_oid AND p.prosrc=replace(body,'snapshot_v1.attempt_current_row(','snapshot_v1.specialist_attempt_current_row(') AND p.prosecdef AND p.provolatile='v' AND p.proowner='snapshot_owner'::regrole) THEN
   RAISE EXCEPTION 'specialist new RPC body mismatch';END IF;
  EXECUTE 'REVOKE ALL ON FUNCTION '||new_sig||' FROM PUBLIC';
  EXECUTE 'GRANT EXECUTE ON FUNCTION '||new_sig||' TO role_attempt_runtime';
 END LOOP;
END $seam$;
COMMIT;
