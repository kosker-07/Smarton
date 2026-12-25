-- REVIEW ONLY: prospective strategy 024 + split-vault + GA4 dormant catalog.
-- Not the old 020 product installer/ledger and never a runtime activation permit.
-- Exact existing GA4 function/body/ACL pins remain unchanged; all six roles
-- must have NULL passwords and no CONNECT before a separate approved phase.
WITH expected(sig,body,definer,vol,allowed) AS (VALUES
    ('snapshot_v1.ga4_core_peer_sha256()','7f9ddc4db9cb38cdf427d6f3f64934c2334f87d9de9dcf7511852b9feaface7c',true,'s',ARRAY['ga4_core_consent_reviewer','ga4_core_preflight_reader']::text[]),
    ('snapshot_v1.ga4_core_preflight_acl()','f7a9dfddfdb0c53bc032e959c9dd74a08de378e3d1df2584422960608dc7b95e',false,'s',ARRAY[]::text[]),
    ('snapshot_v1.ga4_core_preflight_bound(bytea)','40a2c160a6e80ff65ebf04852d85a702ce02b9854814e125b26607a5bae6b5fd',false,'v',ARRAY[]::text[]),
    ('snapshot_v1.ga4_core_preflight_current(snapshot_v1.ga4_core_preflight_scope)','63ac7be6d67103987c30f701f2faa021e6d394a007fb7ba0037b090a182d95f8',false,'v',ARRAY[]::text[]),
    ('snapshot_v1.ga4_core_record_review(bytea,bigint,bytea,timestamptz)','458e47b4374f9edfe59ec35c468327e2b16bf099e7cf7972687dcc75d7c43f16',true,'v',ARRAY['ga4_core_consent_reviewer']::text[]),
    ('snapshot_v1.ga4_core_revoke_review(bytea,bigint)','73f6c5f28865d4f9187e985a0346568f98671295cd9fa529465bf1f4e2d86109',true,'v',ARRAY['ga4_core_consent_reviewer']::text[]),
    ('snapshot_v1.ga4_core_preflight_status(bytea,bigint)','556a15f40c0d5bf31aa760269dfd0bbfe0adf5c398db8de8da50cc783365ddb5',true,'v',ARRAY['ga4_core_preflight_reader']::text[]),
    ('snapshot_v1.ga4_core_consent_peer()','6d6393bc72a97393a6f3485c34fc15d58ccf5418c7ebdbea17908edf182acd57',true,'s',ARRAY['ga4_core_consent_operator']::text[]),
    ('snapshot_v1.ga4_core_consent_acl()','faa21265fbd1aa697e1abda0a03d6f79ff00e66cad46990c3957fa7923ab8e40',false,'s',ARRAY[]::text[]),
    ('snapshot_v1.ga4_core_consent_bound(bytea)','927e2c91477dbf3d086415040c9fb53dba955572c0085d6630d6c2328d933b4b',false,'v',ARRAY[]::text[]),
    ('snapshot_v1.ga4_core_consent_transition(bytea,text,bytea,bytea,bytea,bytea)','6be6a4ca5ba8f4954cc654fa9582d25c3a90a46e19d84953bb095e3beaab0e82',true,'v',ARRAY['ga4_core_consent_operator']::text[]),
    ('snapshot_v1.ga4_core_execution_peer()','d7501d9f12c279c50c2abcd933c9d5a1ad0085eea2df8dad8090a00bcbb57a0c',true,'s',ARRAY['ga4_core_execution_audit','ga4_core_execution_source','ga4_observation_writer']::text[]),
    ('snapshot_v1.ga4_core_execution_bound(bytea,bytea,bytea)','2f2eb5b8606cdc7e4dbc06ebeb60a93250b0996c8fe7bb49db8497b24a7c861b',false,'v',ARRAY[]::text[]),
    ('snapshot_v1.ga4_core_execution_source(bytea,bytea,bytea,text,bytea,bigint,text,bytea)','611fbd5f8bc6cebbd4f227d1e3ddadb82c0c9a7517df1878267a087fa175a4d7',true,'v',ARRAY['ga4_core_execution_source']::text[]),
    ('snapshot_v1.ga4_core_execution_payload(bytea,bytea,date,bigint,bigint,bytea,bytea,bigint)','0690e40634cb7b5e73afc56de1c9ce79488144f0af10cff46740d5f8d3901b69',false,'i',ARRAY[]::text[]),
    ('snapshot_v1.ga4_core_execution_audit(bytea,bytea,bytea,bytea,bytea,date,bigint,bigint,bytea,bytea,bigint)','497314a48424d85d7bd6004101b34c6d4f6fea9cf249d957b10581241692df5e',true,'v',ARRAY['ga4_core_execution_audit']::text[]),
    ('snapshot_v1.ga4_core_execution_append(bytea,bytea,bytea)','8cfb12176751af29f067978983c4939c85f01a10903fc064bd8e019c2f0554cc',true,'v',ARRAY['ga4_observation_writer']::text[])
), principal(role) AS (VALUES ('ga4_core_preflight_reader'),('ga4_core_consent_reviewer'),('ga4_core_consent_operator'),('ga4_core_execution_source'),('ga4_core_execution_audit'),('ga4_observation_writer')
), role_meta AS (
 SELECT x.role,r.oid,r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
     AND r.rolpassword IS NULL AND r.rolvaliduntil IS NULL
     AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
     AND NOT has_database_privilege(r.oid,'smarton','CONNECT') AS ok
 FROM principal x JOIN pg_authid r ON r.rolname=x.role
), functions AS (
 SELECT x.*,p.oid,p.proowner,
  encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=x.body AND p.prosecdef=x.definer
  AND p.provolatile::text=x.vol AND pg_get_userbyid(p.proowner)='snapshot_owner'
  AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND ARRAY(SELECT pg_get_userbyid(a.grantee)::text
       FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
       WHERE a.grantee<>p.proowner AND a.privilege_type='EXECUTE' AND NOT a.is_grantable
       ORDER BY pg_get_userbyid(a.grantee)::text)=x.allowed
  AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
       WHERE a.grantee<>p.proowner AND (a.grantee=0 OR a.privilege_type<>'EXECUTE' OR a.is_grantable)) AS ok
 FROM expected x JOIN pg_proc p ON p.oid=to_regprocedure(x.sig)
)
SELECT COALESCE(
 (SELECT count(*)=6 AND bool_and(ok IS TRUE) FROM role_meta)
 AND (SELECT count(*)=17 AND bool_and(ok IS TRUE) FROM functions)
 AND NOT EXISTS(SELECT 1 FROM role_meta r CROSS JOIN pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
     WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND left(n.nspname,8)<>'pg_temp_' AND left(n.nspname,14)<>'pg_toast_temp_'
     AND has_function_privilege(r.oid,p.oid,'EXECUTE') AND
     NOT EXISTS(SELECT 1 FROM functions f WHERE f.oid=p.oid AND r.role=ANY(f.allowed)))
 AND NOT EXISTS(SELECT 1 FROM role_meta r CROSS JOIN pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
     WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND left(n.nspname,8)<>'pg_temp_' AND left(n.nspname,14)<>'pg_toast_temp_'
     AND c.relkind IN ('r','p','v','m','f') AND
     (has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
      OR has_table_privilege(r.oid,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 AND (SELECT count(*)=7 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner')
     FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relkind='r'
       AND c.relname IN ('ga4_core_preflight_scope','ga4_core_preflight_review','ga4_core_consent_enrollment',
           'ga4_core_consent_challenge','ga4_core_execution_peers','ga4_core_execution_run','ga4_core_execution_audit'))
 AND EXISTS(SELECT 1 FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace WHERE
       e.extname='sslinfo' AND e.extversion='1.2' AND n.nspname='ga4_core_ssl_meta'
       AND pg_get_userbyid(n.nspowner)='snapshot_owner' AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(n.nspacl,acldefault('n',n.nspowner))) a WHERE a.grantee=0))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
       CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
       WHERE n.nspname='ga4_core_ssl_meta' AND a.grantee=0)
 AND (SELECT count(*)=23 AND max(version)='024_a13_ga4_source_lineage' FROM snapshot_v1.schema_migrations)
 AND NOT EXISTS(SELECT 1 FROM role_meta r CROSS JOIN pg_namespace n
      WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast') AND left(n.nspname,8)<>'pg_temp_' AND left(n.nspname,14)<>'pg_toast_temp_'
      AND has_schema_privilege(r.oid,n.oid,'CREATE'))
 AND NOT EXISTS(SELECT 1 FROM pg_database d CROSS JOIN LATERAL aclexplode(coalesce(d.datacl,acldefault('d',d.datdba))) a
     WHERE d.datname='smarton' AND a.grantee=0 AND a.privilege_type='CONNECT'),false);
