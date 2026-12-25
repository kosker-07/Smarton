-- Stateless exact form2 prerequisite reversal. No credential/source rows,
-- no existing function or role mutation.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SELECT pg_advisory_xact_lock(726485108::bigint);
DROP POLICY gm_form2_exact_read ON snapshot_v1.ga4_live_request_form;
DROP POLICY gm_form2_exact_read ON snapshot_v1.ga4_live_setup_proof;
DROP POLICY gm_form2_exact_read ON snapshot_v1.ga4_live_credential;
DROP POLICY gm_form2_exact_lock ON snapshot_v1.ga4_live_credential;
DROP FUNCTION gm_form2_v1.current();
DROP FUNCTION gm_form2_v1.binding_exact(text,text,text,bigint,bigint);
DROP SCHEMA gm_form2_v1 RESTRICT;
RESET ROLE;
COMMIT;
