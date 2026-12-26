-- DORMANT prospective canonical verifier ledger proposal, isolated current115 test only.
-- Caller must wrap in a transaction and roll back; NOT an installable migration.
-- No verifier/enroller role provisioning, grants, pin writer, canonical policy
-- change or broker row writes. Never run against existing/live database.
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.current115_verified_enrollment_pin(
 decision_sha text PRIMARY KEY CHECK(decision_sha~'^[a-f0-9]{64}$'),
 signature_sha text NOT NULL CHECK(signature_sha~'^[a-f0-9]{64}$'),
 public_sha text NOT NULL CHECK(public_sha~'^[a-f0-9]{64}$'),
 binding_sha text NOT NULL CHECK(binding_sha~'^[a-f0-9]{64}$'),
 scratch_sha text NOT NULL CHECK(scratch_sha~'^[a-f0-9]{64}$'),
 phase1_sha text NOT NULL CHECK(phase1_sha~'^[a-f0-9]{64}$'),
 final_decision_sha text NOT NULL CHECK(final_decision_sha~'^[a-f0-9]{64}$'),
 presend_sha text NOT NULL CHECK(presend_sha~'^[a-f0-9]{64}$'),
 launch_sha text NOT NULL CHECK(launch_sha~'^[a-f0-9]{64}$'),
 request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),
 payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),
 source_policy_sha text NOT NULL CHECK(source_policy_sha~'^[a-f0-9]{64}$'),
 budget_witness_sha text NOT NULL CHECK(budget_witness_sha~'^[a-f0-9]{64}$'),
 provider_policy_sha text NOT NULL CHECK(provider_policy_sha~'^[a-f0-9]{64}$'),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 generation bigint NOT NULL CHECK(generation=1),
 stage text NOT NULL CHECK(stage='A01'),
 verifier_login name NOT NULL CHECK(verifier_login='current115_synthetic_enrollment_verifier'),
 authorizer_actor snapshot_v1.label NOT NULL,broker_actor snapshot_v1.label NOT NULL,
 worker_actor snapshot_v1.label NOT NULL,launch_reviewer snapshot_v1.label NOT NULL,
 -- Exact mTLS authenticated session attributes from independently reviewed host.
 verifier_client_dn text NOT NULL CHECK(length(verifier_client_dn) BETWEEN 1 AND 512),
 verifier_issuer_dn text NOT NULL CHECK(length(verifier_issuer_dn) BETWEEN 1 AND 512),
 verifier_serial numeric NOT NULL CHECK(verifier_serial>0),
 verifier_client_addr inet NOT NULL,
 expires_at timestamptz NOT NULL,
 UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_launch_observed(tenant_id,subject,job_id),
 CHECK(decision_sha<>final_decision_sha AND authorizer_actor<>broker_actor
 AND authorizer_actor NOT IN(subject,worker_actor,launch_reviewer)
 AND broker_actor NOT IN(subject,worker_actor,launch_reviewer))
);
CREATE TABLE snapshot_v1.current115_verified_enrollment_decision(
 decision_sha text PRIMARY KEY REFERENCES snapshot_v1.current115_verified_enrollment_pin(decision_sha),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_launch_observed(tenant_id,subject,job_id)
);
CREATE TABLE snapshot_v1.current115_consumed_enrollment_decision(
 decision_sha text PRIMARY KEY REFERENCES snapshot_v1.current115_verified_enrollment_decision(decision_sha),
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant_id,subject,job_id),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.manifest_launch_observed(tenant_id,subject,job_id)
);
DO $p$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['current115_verified_enrollment_pin','current115_verified_enrollment_decision','current115_consumed_enrollment_decision'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON snapshot_v1.%I FROM PUBLIC',tab);
 END LOOP;
 -- Empty pin store: deliberately no writer policy; provisioner must be a
 -- separately reviewed independent trusted host, not the verifier/enroller.
 CREATE POLICY current115_protected_pin_read ON snapshot_v1.current115_verified_enrollment_pin
 FOR SELECT TO snapshot_owner USING(session_user=verifier_login AND session_user='current115_synthetic_enrollment_verifier');
 CREATE POLICY current115_verified_decision_insert ON snapshot_v1.current115_verified_enrollment_decision
 FOR INSERT TO snapshot_owner WITH CHECK(session_user='current115_synthetic_enrollment_verifier'
 AND EXISTS(SELECT 1 FROM snapshot_v1.current115_verified_enrollment_pin p
 WHERE (p.decision_sha,p.tenant_id,p.subject,p.job_id)=(current115_verified_enrollment_decision.decision_sha,current115_verified_enrollment_decision.tenant_id,current115_verified_enrollment_decision.subject,current115_verified_enrollment_decision.job_id)
 AND p.expires_at>clock_timestamp()));
 -- Consumed ledger has no writer until reviewed atomic enrollment exists.
END $p$;
CREATE FUNCTION snapshot_v1.current115_record_verified_enrollment(raw bytea,signature bytea) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE p snapshot_v1.current115_verified_enrollment_pin%ROWTYPE;h text;
BEGIN
 -- Fixed independent role only. No caller-created role, no caller boolean,
 -- no alternate owner/worker route. Public execution remains revoked.
 IF session_user<>'current115_synthetic_enrollment_verifier' OR raw IS NULL OR signature IS NULL
 OR octet_length(raw) NOT BETWEEN 1 AND 8192 OR octet_length(signature)<>64
 OR NOT EXISTS(SELECT 1 FROM pg_roles r WHERE r.rolname=session_user AND r.rolcanlogin
  AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication)
  AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid))
 THEN RETURN false;END IF;
 -- A future reviewed verifier must perform exact protected Ed25519 checks
 -- before this RPC. SQL is not an Ed25519 verifier; the protected pin store
 -- binds the only approved decision/signature to independently pinned mTLS
 -- peer attributes and is impossible to populate in this dormant proposal.
 h:=encode(sha256(raw),'hex');
 SELECT * INTO p FROM snapshot_v1.current115_verified_enrollment_pin x WHERE x.decision_sha=h;
 IF NOT FOUND OR p.expires_at<=clock_timestamp() OR p.expires_at>clock_timestamp()+interval '120 seconds'
 OR p.signature_sha IS DISTINCT FROM encode(sha256(signature),'hex')
 OR inet_client_addr() IS DISTINCT FROM p.verifier_client_addr
 OR NOT EXISTS(SELECT 1 FROM pg_stat_ssl s WHERE s.pid=pg_backend_pid() AND s.ssl
  AND (s.client_dn,s.issuer_dn,s.client_serial) IS NOT DISTINCT FROM (p.verifier_client_dn,p.verifier_issuer_dn,p.verifier_serial))
 THEN RETURN false;END IF;
 -- Distinct actual verifier grant/HBA/role provenance still needs independent
 -- review. No pin writer or verifier EXECUTE grant exists in this SQL.
 INSERT INTO snapshot_v1.current115_verified_enrollment_decision(decision_sha,tenant_id,subject,job_id)
 VALUES(p.decision_sha,p.tenant_id,p.subject,p.job_id);
 RETURN true;
EXCEPTION WHEN unique_violation THEN RETURN false;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.current115_record_verified_enrollment(bytea,bytea) FROM PUBLIC;
CREATE FUNCTION snapshot_v1.current115_enroll_verified_a01(decision_sha text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 -- HARD HOLD: existing manifest_launch_plan and manifest_a01_runtime_current
 -- are session-role fenced. Do not bypass them by owner SELECT or spoof GUCs.
 -- A future exact role-specific canonical current predicate must lock and
 -- revalidate manifest/launch/attempt/job/lease/hold/source/provider/revocation
 -- under existing lock order and independently reconstruct protected capsule
 -- and complete actor history; then atomically consume an accepted decision
 -- and insert only the exact binding/send-enable rows. Those role policies
 -- and new measured wire/response pins are not authorized or defined here.
 RETURN false;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.current115_enroll_verified_a01(text) FROM PUBLIC;
RESET ROLE;
