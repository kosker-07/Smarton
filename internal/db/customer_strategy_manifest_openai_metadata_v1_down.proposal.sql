-- Only empty metadata review registry may be removed. Preserves evidence.
BEGIN;
LOCK TABLE snapshot_v1.managed_openai_review_configuration,snapshot_v1.managed_openai_review_config_revoked,snapshot_v1.managed_openai_review_binding IN ACCESS EXCLUSIVE MODE;
DO $pre$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolbypassrls))
 THEN RAISE EXCEPTION 'OpenAI metadata rollback requires full visibility'; END IF;
 IF EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_configuration)
 OR EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_config_revoked)
 OR EXISTS(SELECT 1 FROM snapshot_v1.managed_openai_review_binding)
 THEN RAISE EXCEPTION 'OpenAI metadata review evidence exists'; END IF;
END $pre$;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
DROP FUNCTION snapshot_v1.attest_managed_openai_review_metadata(text,text,text,bigint,bigint,bigint,bigint);
DO $rls$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['customer_strategy_manifest','customer_strategy_manifest_revoked','customer_strategy_end',
 'customer_strategy_principal','membership','customer_strategy_limit','customer_api_vault','queue_grant','queue_job'] LOOP
 EXECUTE format('DROP POLICY openai_review_scope ON snapshot_v1.%I',tab);
 END LOOP;
END $rls$;
DROP TABLE snapshot_v1.managed_openai_review_binding,snapshot_v1.managed_openai_review_config_revoked,snapshot_v1.managed_openai_review_configuration;
REVOKE USAGE ON SCHEMA snapshot_v1 FROM customer_strategy_openai_metadata_reader;
COMMIT;
