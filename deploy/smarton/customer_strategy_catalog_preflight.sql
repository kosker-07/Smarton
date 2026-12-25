-- Read-only prospective strategy product startup catalog proof.
-- It must run in the independently verified NEW product local admin phase,
-- with search_path=pg_catalog and the source/phase ledger verified separately.
-- This query performs no provider/role function calls, grants or mutation.
-- Any false or query error must block startup; this is not a live release.
WITH role_expect(role,network_reader) AS (VALUES
 ('a01_derived_approver',false),
 ('a01_derived_projector',false),
 ('a01_derived_reader',false),
 ('a01_hold_writer',false),
 ('a01_plan_reader',false),
 ('a01_promotion_writer',false),
 ('a01_review_source_reader',false),
 ('a01_source_approver',false),
 ('a01_source_importer',false),
 ('a01_source_reader',false),
 ('a02_aggregate_approver',false),
 ('a02_aggregate_importer',false),
 ('a02_hold_writer',false),
 ('a02_market_approver',false),
 ('a02_market_importer',false),
 ('a02_plan_reader',false),
 ('a02_promotion_writer',false),
 ('a02_source_reader',false),
 ('a02a14_review_reader',false),
 ('a13_consent_approver',false),
 ('a13_customer_reader',true),
 ('a13_hold_releaser',false),
 ('a13_hold_writer',false),
 ('a13_projection_writer',false),
 ('a13_promotion_writer',false),
 ('a14_aggregate_approver',false),
 ('a14_aggregate_reader',false),
 ('a14_history_approver',false),
 ('a14_history_importer',false),
 ('a14_history_reader',false),
 ('a14_hold_writer',false),
 ('a14_plan_approver',false),
 ('a14_plan_reader',false),
 ('a14_promotion_writer',false),
 ('a14_worker_reader',false),
 ('browser_session_runtime',true),
 ('connector_audit',true),
 ('connector_reader',true),
 ('customer_budget_reader',true),
 ('customer_strategy_dispatcher',false),
 ('customer_strategy_limit_admin',false),
 ('customer_strategy_manifest_a02_gate',false),
 ('customer_strategy_manifest_a13_gate',false),
 ('customer_strategy_manifest_a13_owner',false),
 ('customer_strategy_manifest_a14_gate',false),
 ('customer_strategy_manifest_gate',false),
 ('customer_strategy_requester',true),
 ('customer_strategy_starter',false),
 ('ga4_customer_reader',true),
 ('ga4_report_approver',false),
 ('ga4_report_reader',true),
 ('ga4_report_writer',false),
 ('gm_customer_draft_reader',true),
 ('gm_customer_draft_writer',false),
 ('gm_display_approver',false),
 ('gm_evidence_approver',false),
 ('gm_final_review_writer',false),
 ('gm_final_source_reader',false),
 ('gm_final_status_reader',true),
 ('gm_hold_writer',false),
 ('gm_input_reader',false),
 ('gm_promotion_writer',false),
 ('gm_readiness_reader',true),
 ('oidc_challenge_runtime',true),
 ('production_grant_issuer',false),
 ('production_provider_approver',false),
 ('production_provider_revoker',false),
 ('production_usage_reviewer',false),
 ('profile_approver',false),
 ('profile_reader',true),
 ('profile_writer',false),
 ('queue_reviewer',true),
 ('queue_runtime',true),
 ('role_attempt_audit_review',false),
 ('role_attempt_fixture_seed',false),
 ('role_attempt_revoker',false),
 ('role_attempt_runtime',false),
 ('role_hold_releaser',false),
 ('session_issuer',true),
 ('session_resolver',true),
 ('session_revoker',true),
 ('snapshot_reader',true)
), history_expect(version,sha) AS (VALUES
 ('002_snapshot_v1','2117f9b46fb2041c5c8b9e77a45c098d16881f1eb6467a5a31e093c02b8acf16'),
 ('003_snapshot_revocation','76f7f2ca5cab3a4be02b78c0618ee989e67ad9840f33082d2d93b6741b3a6692'),
 ('004_snapshot_queue','c49b2456de427ca61842fede15c2d0e7a494a4d94ce2f43786a30f46f5af8b06'),
 ('005_customer_session','48f00fc4d5523b964c1274593f4534a07d19f037a56dcc1d190425238a9abcc0'),
 ('006_connector_aggregate','76f421cf07ee1015fa951334fdfb341723bd94292f29644854125b90acc50a03'),
 ('007_budget_authority','9f7ec215b0bba71cce86715eaa7143ddbfe08ba3cb3dd233e95c072d46265a31'),
 ('008_oidc_challenge','38da361da84116a03f54b365f743334dc326381fb128172e55e4bb64254386df'),
 ('009_artifact_receipts','de55ecc76051fa56aa0cafc91d6680c3a7675cb3879c9b1d46c959ee6f45211b'),
 ('010_session_digest_revoke','5018f8e3c2f61912ac836589d38fe1fb256d66e30f973195d9ba07605526b1ad'),
 ('011_recovery_quarantine','61aca83eb02ec8552403160eb5135b636eefa7828ab80e333b1435cf4c7a1a6e'),
 ('012_role_attempt_authority','873c1e63d1388d05a14cf01061123935d4ac5b6741e5d94a01b9682730230f17'),
 ('013_budget_read_authority','6b6d2719f1d76b1f4a724673e3dd5edb4b8360078b1a01e0c0f8fde828d6d96b'),
 ('014_production_provider_authority','2dd405aff6eceb5a677dee34a4e8b40664e7837a756b12937b4cd91d45ce5ac2'),
 ('015_ga4_observation','c9757ac79a2df36dd349facd783b858a16ffddb37281909fe42ee104962ba215'),
 ('016_browser_session_generation','8abe3877031fc493cde9811c112b641eebd90dc6b60bfaf99daa8012828d8eee'),
 ('017_customer_api_vault','6b5566bc3b06b6f4744d10c67c072c3b01931c17c58211a31d01f45de799c436'),
 ('018_tenant_onboarding','a18a4a12632e2264905c7285467b703e8658ba546a9dce6a8770d106c64bbea3'),
 ('019_profile','8555ce4203bdecf7eb1278ffbf8225a48d5ca75015942507f16ddadb3a1fc923'),
 ('020_ga4_customer','9b906ebc4153ab9f50edb5b27e3dccae4b647b037ce295eb8c8d5af8d50594e7'),
 ('021_a13_draft_projection','77d55f48ed072a549e7b94c7939d9feffd288ff05ced920b483c5e63d6b9f051'),
 ('022_a13_atomic_promotion','3d86f3fceefdb22d01b39dd4f9b2b875953782203de8e029932aea882a6b0937'),
 ('023_a13_preapproved_claim','aab0d6449e72bc7d12af2844a5464d91efa645bfbf93ff78cf32bac2b0e093e9'),
 ('024_a13_ga4_source_lineage','b12da4deafba5b48fa7ca586bdf9e84d4237d214e79cee44249b01157c84e4ae')
), function_expect(signature,sha,grantee,definer,volatility) AS (VALUES
 ('snapshot_v1.read_customer_a13_projection(bytea)','50ea53af462c4ebee640d7ae77716fd391f681e6cbc7a9dd2d476f2088f6897e','a13_customer_reader',true,'v'),
 ('snapshot_v1.step_customer_strategy(text,text)','1debc7856b7f367a846bdad77457ac50c83a98aa03c1526aec95cdeb48949a7b','customer_strategy_dispatcher',true,'v'),
 ('snapshot_v1.approve_customer_strategy_manifest(text,text,timestamp with time zone,bigint,jsonb)','3204b3bf590dd1acaa051fc1e401d8a048f1ae8042edae61bd3c5d7e11df6e62','customer_strategy_limit_admin',true,'v'),
 ('snapshot_v1.approve_manifest_a02_plan(text,text,text,jsonb)','deafca5d08559af6e77787b133f92964eef047090743e57b195da72028d4aae7','customer_strategy_limit_admin',true,'v'),
 ('snapshot_v1.approve_manifest_a14_plan(text,text,text,jsonb)','e248832a3e130b0c30a6f13f4b64979ee4b493b1af06b1d7450e3fd065995af8','customer_strategy_limit_admin',true,'v'),
 ('snapshot_v1.revoke_customer_strategy_manifest(text,text)','8c642d138791fa140488f082574f6fa2cffb4fd639ce8ed52c50365532b73782','customer_strategy_limit_admin',true,'v'),
 ('snapshot_v1.set_customer_strategy_limit(integer,integer,timestamp with time zone)','104f6e923b01ad586eafc35687b9543f28fdb7e29ab942977592d3926ecab843','customer_strategy_limit_admin',true,'v'),
 ('snapshot_v1.set_customer_strategy_run_window(integer,timestamp with time zone)','de05b079e76d2301890026a64ba8669a0adeaabd53938b5b2aadcdc1636121eb','customer_strategy_limit_admin',true,'v'),
 ('snapshot_v1.read_customer_strategy_request(bytea)','fb61e517686240653bd773be57bc73c16038a57af9dbb4e8130e645fffc4c76b','customer_strategy_requester',true,'v'),
 ('snapshot_v1.request_customer_strategy(bytea,text)','298ec92730d19926679740bbbabac50bd67b15dbf08003e142ba77351650d789','customer_strategy_requester',true,'v'),
 ('snapshot_v1.start_customer_strategy(text,text,integer)','3da3d6408950450bf3f70385b399f4f567d90b66d496f2a22d9fc512fe59a178','customer_strategy_starter',true,'v'),
 ('snapshot_v1.read_gm_accepted_draft_v1(bytea)','c7cc8dbcc68213b6affbdcf4f7b8b47a7b349a65e0742698bd2319a1562e1477','gm_customer_draft_reader',true,'v'),
 ('snapshot_v1.approve_gm_display(text,text,text,bigint,text,text,text,timestamp with time zone)','d0006f19f076df279e79274d46e33cdfc68183bf4b9abb0a4837a5f19fef7c8f','gm_display_approver',true,'v'),
 ('snapshot_v1.revoke_gm_display(text,text,text,bigint,text)','7bb5f7d541e9325dd516c21c9c8cd89bfc468de6251db7f6acd00f881b802db1','gm_display_approver',true,'v'),
 ('snapshot_v1.read_gm_final_customer_status(bytea)','c6cf2068f045c6deed3aeb6a9a529bf4e106ed7530b99af9a9865aecb9e07b23','gm_final_status_reader',true,'v'),
 ('snapshot_v1.read_gm_evidence_readiness(bytea)','744a594e8b17e1fd21a02e0191320a0e5b5fa25c9ba3112e32d85eef0d93e533','gm_readiness_reader',true,'v'),
 ('snapshot_v1.customer_strategy_unresolved(text,text,text)','f40c49cc72a92bc53bb7510a7b39f7320964cb213b6e234ff1c4468e1813a631',NULL,false,'v'),
 ('snapshot_v1.read_gm_customer_draft(bytea)','166cfa8f6c5166d6cc45e3cf22019c0675e094476ec0e79acd6817ed32727ca5',NULL,true,'v'),
 ('snapshot_v1.manifest_transport_catalog()','5004cd6a3bf8e71f28b0744770d6dea706d9bf922ca50c9d64afb5c48a275a10',NULL,false,'s'),
 ('snapshot_v1.manifest_transport_deny()','80ce149d30950931f4353fcee04f1aa0c49def5e7448abcb7d56fd0b43623e3d',NULL,true,'v'),
 ('snapshot_v1.manifest_transport_identity(text,text,text)','12560e884cb43cec451592faaa10d74a950de49b58697495943ad2bfb8366253',NULL,false,'v'),
 ('snapshot_v1.customer_strategy_stage_key(text,text)','00ec6c472dc6e2a4e492b46cf113113d4861dd22a79b3119166b9244ef9ec869',NULL,false,'i'),
 ('snapshot_v1.manifest_a01_dispatch_stopped()','6149ba212be17ced4df48882a94d288374bac291507f59654a35276c05c13676',NULL,true,'v'),
 ('snapshot_v1.manifest_a02_dispatch_stopped()','d403e2ff5405a44faa4c7b3bb9098fd1ee5fd81bd0a3642d7900b5cf922d5aad',NULL,true,'v'),
 ('snapshot_v1.manifest_a13_dispatch_stopped()','5567113a3fd3dfc75b591e8a5c01e126fd5991ec98749ce96fae88416125e204',NULL,true,'v'),
 ('snapshot_v1.manifest_a14_dispatch_stopped()','9007bceab3a21665980da5bcb09a20e80182f48d62d932c3014011b82483ea49',NULL,true,'v'),
 ('snapshot_v1.deepseek_dispatch(text,text,text,text,bigint,text,text,boolean)','3d3f98cbe2f7f010e11eb8cb282c4068c41487cac6436d2ae11d00eb621444ee','role_attempt_runtime',true,'v'),
 ('snapshot_v1.consume_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','7ff97f3b3312a7543c7c2efe2e38f0ca8e99aa013f4dd689bd353581602a3c22',NULL,true,'v'),
 ('snapshot_v1.reverify_deepseek_dispatch_base(text,text,text,text,bigint,text,text,text)','76a8ff2c17a6929cced9a5a01a9997f4e0df4cbfaa94579c4dd799c8b45e509d',NULL,true,'v')
), guarded_roles(role) AS (VALUES
 ('a13_customer_reader'),('customer_strategy_requester'),('gm_customer_draft_reader'),
 ('gm_readiness_reader'),('gm_final_status_reader'),('customer_strategy_starter'),
 ('customer_strategy_dispatcher'),('customer_strategy_limit_admin'),('gm_display_approver')
), protected_tables(rel) AS (VALUES
 ('snapshot_v1.customer_strategy_request'),('snapshot_v1.customer_strategy_end'),
 ('snapshot_v1.customer_strategy_principal'),('snapshot_v1.customer_strategy_limit'),
 ('snapshot_v1.customer_strategy_run'),('snapshot_v1.customer_strategy_run_job'),
 ('snapshot_v1.customer_strategy_run_policy'),('snapshot_v1.customer_strategy_manifest'),
 ('snapshot_v1.customer_strategy_manifest_used'),('snapshot_v1.customer_strategy_manifest_revoked'),
 ('snapshot_v1.customer_strategy_manifest_a01_prepared'),('snapshot_v1.customer_strategy_manifest_a02_plan'),
 ('snapshot_v1.customer_strategy_manifest_a13_plan'),('snapshot_v1.customer_strategy_manifest_a14_plan'),
 ('snapshot_v1.gm_customer_draft_projection'),('snapshot_v1.gm_accepted_display'),
 ('snapshot_v1.production_dispatch'),('snapshot_v1.deepseek_presend')
), trigger_expect(rel,name,sig) AS (VALUES
 ('snapshot_v1.production_dispatch','manifest_a01_dispatch_stopped','snapshot_v1.manifest_a01_dispatch_stopped()'),
 ('snapshot_v1.production_dispatch','manifest_a02_dispatch_stopped','snapshot_v1.manifest_a02_dispatch_stopped()'),
 ('snapshot_v1.production_dispatch','manifest_a13_dispatch_stopped','snapshot_v1.manifest_a13_dispatch_stopped()'),
 ('snapshot_v1.production_dispatch','manifest_a14_dispatch_stopped','snapshot_v1.manifest_a14_dispatch_stopped()'),
 ('snapshot_v1.production_dispatch','zz_manifest_transport_deny','snapshot_v1.manifest_transport_deny()'),
 ('snapshot_v1.deepseek_presend','zz_manifest_transport_deny','snapshot_v1.manifest_transport_deny()')
)
SELECT
 current_setting('server_version_num')::integer/10000=16
 AND (SELECT count(*)=(SELECT count(*) FROM history_expect) FROM snapshot_v1.schema_migrations)
 AND NOT EXISTS (
  SELECT 1 FROM history_expect e LEFT JOIN snapshot_v1.schema_migrations m ON m.version=e.version
  WHERE m.sha256 IS DISTINCT FROM e.sha OR m.catalog_sha256 IS NULL OR m.catalog_sha256 !~ '^[0-9a-f]{64}$'
 )
 AND NOT EXISTS (
  SELECT 1 FROM role_expect e LEFT JOIN pg_catalog.pg_authid r ON r.rolname=e.role
  WHERE NOT coalesce(r.rolcanlogin AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
      AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
      AND (CASE WHEN e.network_reader THEN r.rolpassword LIKE 'SCRAM-SHA-256$%' ELSE r.rolpassword IS NULL END)
      AND has_database_privilege(r.oid,current_database(),'CONNECT')=e.network_reader
      AND NOT has_database_privilege(r.oid,current_database(),'CREATE,TEMPORARY'),false)
 )
 AND NOT EXISTS (
  SELECT 1 FROM function_expect e LEFT JOIN pg_catalog.pg_proc p ON p.oid=to_regprocedure(e.signature)
  WHERE NOT coalesce(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.sha
    AND pg_get_userbyid(p.proowner)='snapshot_owner'
    AND p.prosecdef=e.definer AND p.provolatile::text=e.volatility
    AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
    AND (e.grantee IS NULL OR has_function_privilege(e.grantee,p.oid,'EXECUTE'))
    AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
       WHERE a.grantee<>p.proowner
        AND NOT(e.grantee IS NOT NULL AND a.grantee=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=e.grantee)
                    AND a.privilege_type='EXECUTE' AND NOT a.is_grantable)),false)
 )
 AND NOT EXISTS (
  SELECT 1 FROM guarded_roles g CROSS JOIN pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege(g.role,p.oid,'EXECUTE')
      AND NOT EXISTS(SELECT FROM function_expect e WHERE e.grantee=g.role AND to_regprocedure(e.signature)=p.oid)
 )
 AND NOT EXISTS (
  SELECT 1 FROM guarded_roles g CROSS JOIN pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f')
      AND (has_any_column_privilege(g.role,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(g.role,c.oid,'DELETE,TRUNCATE,TRIGGER'))
 )
 AND NOT EXISTS (
  SELECT 1 FROM guarded_roles g CROSS JOIN (VALUES('snapshot_v1'),('profile_v1')) n(schema)
  WHERE has_schema_privilege(g.role,n.schema,'CREATE')
 )
 AND NOT EXISTS (
  SELECT 1 FROM protected_tables e LEFT JOIN pg_catalog.pg_class c ON c.oid=to_regclass(e.rel)
  WHERE NOT coalesce(c.relkind='r' AND pg_get_userbyid(c.relowner)='snapshot_owner'
     AND c.relrowsecurity AND c.relforcerowsecurity
     AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee=0)
     AND NOT EXISTS(SELECT FROM pg_catalog.pg_attribute x CROSS JOIN LATERAL aclexplode(x.attacl) a
         WHERE x.attrelid=c.oid AND x.attnum>0 AND NOT x.attisdropped AND a.grantee=0),false)
 )
 AND (SELECT count(*)=2 FROM pg_catalog.pg_constraint x WHERE x.contype='p'
      AND x.conrelid IN ('snapshot_v1.production_dispatch'::regclass,'snapshot_v1.deepseek_presend'::regclass)
      AND pg_get_constraintdef(x.oid)='PRIMARY KEY (tenant_id, subject, job_id)')
 AND (SELECT count(*)=6 FROM trigger_expect e JOIN pg_catalog.pg_trigger t
      ON t.tgrelid=to_regclass(e.rel) AND t.tgname=e.name AND t.tgfoid=to_regprocedure(e.sig)
      WHERE t.tgtype=7 AND t.tgenabled='O' AND NOT t.tgisinternal AND t.tgconstraint=0 AND NOT t.tgdeferrable AND NOT t.tginitdeferred
         AND t.tgqual IS NULL AND t.tgnargs=0 AND t.tgattr::text='' AND t.tgoldtable IS NULL AND t.tgnewtable IS NULL
 );
