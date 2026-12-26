-- Review-only N0 normal-media metadata schema. NONOPERATIONAL.
-- Existing fixture launch/claim/custody/queue and provider/budget gates unchanged.
-- No role, grant, credential, launch, account, operation, asset or billing write.
-- The unconditional N0 statement fence remains until separately reviewed authority.
BEGIN;
SET LOCAL search_path=pg_catalog,pg_temp;
DO $p$ BEGIN
 IF current_user<>'snapshot_owner' OR session_user<>'snapshot_owner' THEN
  RAISE EXCEPTION 'normal media N0 owner only';
 END IF;
 IF to_regclass('snapshot_v1.customer_strategy_media_job') IS NULL
 OR to_regclass('media_v1.account') IS NULL OR to_regclass('media_v1.credential') IS NULL
 OR NOT EXISTS(SELECT FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
  WHERE p.oid=to_regprocedure('snapshot_v1.write_recovery_gate()') AND p.prorettype='trigger'::regtype
  AND p.prosecdef AND p.provolatile='v' AND p.proowner='snapshot_owner'::regrole AND l.lanname='plpgsql'
  AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='8f3ff7b72e96beaf4f0928d6415752c85f0168aa0e6e83f3ea63b7f060ef13c0'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
   WHERE a.grantee NOT IN ('snapshot_owner'::regrole,'profile_owner'::regrole) OR (a.is_grantable AND a.grantee<>p.proowner)))
 OR NOT EXISTS(SELECT FROM pg_proc p JOIN pg_language l ON l.oid=p.prolang
  WHERE p.oid=to_regprocedure('snapshot_v1.recovery_is_open()') AND p.prorettype='boolean'::regtype
  AND p.prosecdef AND p.provolatile='v' AND p.proowner='snapshot_owner'::regrole AND l.lanname='plpgsql'
  AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
  AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='596d913c57d263f4449d615ca277fe5cab0b9897f97bf994c713c693fdebce4e'
  AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0))
 OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'normal media N0 reviewed prerequisite unavailable';
 END IF;
END $p$;

-- Source/rights commitment is only a schema for a later independently
-- authenticated observer. Receipt IDs and digests are compared to their
-- exact canonical rows by that future verifier; a foreign key alone is NOT a verdict.
CREATE TABLE snapshot_v1.normal_media_source_commitment(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,
 request_key snapshot_v1.label NOT NULL CHECK(request_key~'^[a-f0-9]{48}$'),
 job_id snapshot_v1.label NOT NULL, role text NOT NULL CHECK(role IN('A04','A05')),
 source_set_sha256 text NOT NULL CHECK(source_set_sha256~'^[a-f0-9]{64}$'),
 gm_artifact_id text NOT NULL,gm_review_id text NOT NULL,gm_sha256 text NOT NULL CHECK(gm_sha256~'^[a-f0-9]{64}$'),
 copy_artifact_id text NOT NULL,copy_review_id text NOT NULL,copy_sha256 text NOT NULL CHECK(copy_sha256~'^[a-f0-9]{64}$'),
 image_artifact_id text,image_review_id text,image_sha256 text CHECK(image_sha256~'^[a-f0-9]{64}$'),
 rights_sha256 text NOT NULL CHECK(rights_sha256~'^[a-f0-9]{64}$'),
 evidence_actor snapshot_v1.label NOT NULL,source_reviewer snapshot_v1.label NOT NULL,
 reviewer_decision_sha256 text NOT NULL CHECK(reviewer_decision_sha256~'^[a-f0-9]{64}$'),
 recorded_at timestamptz NOT NULL CHECK(isfinite(recorded_at)),
 valid_until timestamptz NOT NULL CHECK(isfinite(valid_until) AND valid_until>recorded_at),
 PRIMARY KEY(tenant_id,subject,job_id),
 UNIQUE(tenant_id,subject,request_key,job_id,role,source_set_sha256,source_reviewer,valid_until),
 FOREIGN KEY(tenant_id,subject,request_key,role) REFERENCES snapshot_v1.customer_strategy_media_job(tenant_id,subject,request_key,role),
 FOREIGN KEY(tenant_id,subject,job_id) REFERENCES snapshot_v1.customer_strategy_media_job(tenant_id,subject,job_key),
 FOREIGN KEY(tenant_id,gm_artifact_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,gm_review_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,copy_artifact_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,copy_review_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,image_artifact_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,image_review_id) REFERENCES snapshot_v1.artifact_receipt(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,evidence_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,source_reviewer) REFERENCES snapshot_v1.membership(tenant_id,subject),
 CHECK(job_id='md1-'||request_key||'-'||role),
 CHECK(evidence_actor<>source_reviewer AND evidence_actor<>subject AND source_reviewer<>subject),
 CHECK(gm_artifact_id<>gm_review_id AND copy_artifact_id<>copy_review_id AND gm_artifact_id<>copy_artifact_id AND gm_sha256<>copy_sha256),
 CHECK((role='A04' AND image_artifact_id IS NULL AND image_review_id IS NULL AND image_sha256 IS NULL)
 OR (role='A05' AND image_artifact_id IS NOT NULL AND image_review_id IS NOT NULL AND image_sha256 IS NOT NULL
  AND image_artifact_id<>image_review_id AND image_artifact_id<>gm_artifact_id AND image_artifact_id<>copy_artifact_id))
);
-- Exact read grant foreign key; future verifier must check state, expiry, digest,
-- complete item set and rights/policy, not just existence of these metadata rows.
CREATE TABLE snapshot_v1.normal_media_source_item(
 tenant_id snapshot_v1.label NOT NULL, subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 request_key snapshot_v1.label NOT NULL, role text NOT NULL,source_set_sha256 text NOT NULL,
 source_reviewer snapshot_v1.label NOT NULL,source_valid_until timestamptz NOT NULL,
 kind text NOT NULL CHECK(kind IN('GM_STRATEGY','COPY_CHILD','IMAGE_REFERENCE','VIDEO_RIGHTS','IMAGE_RIGHTS','APPROVED_BRAND')),
 source_ref snapshot_v1.label NOT NULL,source_sha256 text NOT NULL CHECK(source_sha256~'^[a-f0-9]{64}$'),
 observed_at timestamptz NOT NULL CHECK(isfinite(observed_at)),
 valid_until timestamptz NOT NULL CHECK(isfinite(valid_until) AND valid_until>observed_at AND valid_until<=source_valid_until),
 independent_evidence_sha256 text NOT NULL CHECK(independent_evidence_sha256~'^[a-f0-9]{64}$'),
 PRIMARY KEY(tenant_id,subject,job_id,kind),
 FOREIGN KEY(tenant_id,subject,request_key,job_id,role,source_set_sha256,source_reviewer,source_valid_until)
  REFERENCES snapshot_v1.normal_media_source_commitment(tenant_id,subject,request_key,job_id,role,source_set_sha256,source_reviewer,valid_until),
 FOREIGN KEY(tenant_id,source_ref) REFERENCES snapshot_v1.source(tenant_id,source_ref),
 FOREIGN KEY(tenant_id,subject,source_ref) REFERENCES snapshot_v1.read_grant(tenant_id,subject,source_ref),
 CHECK((role='A04' AND kind NOT IN('VIDEO_RIGHTS','IMAGE_REFERENCE')) OR (role='A05' AND kind<>'IMAGE_RIGHTS'))
);
-- No active/permitted column. Even a complete commitment is metadata only,
-- not an operational launch, reservation, key resolution or claim capability.
CREATE TABLE snapshot_v1.normal_media_launch_commitment(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
 request_key snapshot_v1.label NOT NULL, job_id snapshot_v1.label NOT NULL,role text NOT NULL,
 source_set_sha256 text NOT NULL,source_reviewer snapshot_v1.label NOT NULL,source_valid_until timestamptz NOT NULL,
 owner_actor snapshot_v1.label NOT NULL, worker_actor snapshot_v1.label NOT NULL,
 launch_approver snapshot_v1.label NOT NULL, broker_actor snapshot_v1.label NOT NULL,
 lease_generation bigint NOT NULL CHECK(lease_generation=1),
 launch_sha256 text NOT NULL CHECK(launch_sha256~'^[a-f0-9]{64}$'),
 policy_sha256 text NOT NULL CHECK(policy_sha256~'^[a-f0-9]{64}$'),
 approver_decision_sha256 text NOT NULL CHECK(approver_decision_sha256~'^[a-f0-9]{64}$'),
 protected_peer_sha256 text NOT NULL CHECK(protected_peer_sha256~'^[a-f0-9]{64}$'),
 request_sha256 text NOT NULL CHECK(request_sha256~'^[a-f0-9]{64}$'),
 idempotency_key text NOT NULL CHECK(idempotency_key~'^[A-Za-z0-9_-]{1,96}$'),
 provider text NOT NULL CHECK(provider='higgsfield'),model_policy_sha256 text NOT NULL CHECK(model_policy_sha256~'^[a-f0-9]{64}$'),
 period_start date NOT NULL CHECK(extract(day FROM period_start)=1),
 account_generation bigint NOT NULL CHECK(account_generation>0),
 cap_evidence_sha256 text NOT NULL CHECK(cap_evidence_sha256~'^[a-f0-9]{64}$'),
 funding_evidence_sha256 text NOT NULL CHECK(funding_evidence_sha256~'^[a-f0-9]{64}$'),
 credential_environment text NOT NULL CHECK(credential_environment='production'),
 credential_generation bigint NOT NULL CHECK(credential_generation BETWEEN 1 AND 9007199254740991),
 credential_enrollment_sha256 text NOT NULL CHECK(credential_enrollment_sha256~'^[a-f0-9]{64}$'),
 original_deadline timestamptz NOT NULL CHECK(isfinite(original_deadline)),
 recorded_at timestamptz NOT NULL CHECK(isfinite(recorded_at)),
 expires_at timestamptz NOT NULL CHECK(isfinite(expires_at) AND expires_at>recorded_at AND expires_at<=original_deadline AND expires_at<=source_valid_until),
 metadata_only boolean NOT NULL DEFAULT true CHECK(metadata_only),
 PRIMARY KEY(tenant_id,subject,job_id),
 UNIQUE(tenant_id,subject,job_id,launch_sha256),
 UNIQUE(tenant_id,subject,job_id,role,launch_sha256),
 UNIQUE(tenant_id,launch_sha256), UNIQUE(tenant_id,request_sha256), UNIQUE(tenant_id,idempotency_key),
 FOREIGN KEY(tenant_id,subject,request_key,job_id,role,source_set_sha256,source_reviewer,source_valid_until)
  REFERENCES snapshot_v1.normal_media_source_commitment(tenant_id,subject,request_key,job_id,role,source_set_sha256,source_reviewer,valid_until),
 FOREIGN KEY(tenant_id,period_start) REFERENCES media_v1.account(tenant_id,period_start),
 FOREIGN KEY(tenant_id,subject,credential_environment,credential_generation) REFERENCES media_v1.credential(tenant_id,subject,environment,generation),
 FOREIGN KEY(tenant_id,owner_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,worker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,launch_approver) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,broker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 CHECK(worker_actor<>subject AND worker_actor<>source_reviewer AND launch_approver NOT IN(subject,owner_actor,worker_actor,source_reviewer,broker_actor)
 AND broker_actor NOT IN(subject,worker_actor,owner_actor,source_reviewer))
);
-- No re-arm or overwrite. Future current predicate MUST reject any revocation
-- and recheck all source/account/key/owner/peer state under canonical locks.
CREATE TABLE snapshot_v1.normal_media_launch_revocation(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 launch_sha256 text NOT NULL,revoker_actor snapshot_v1.label NOT NULL,
 revocation_sha256 text NOT NULL CHECK(revocation_sha256~'^[a-f0-9]{64}$'),
 recorded_at timestamptz NOT NULL CHECK(isfinite(recorded_at)),
 PRIMARY KEY(tenant_id,subject,job_id),UNIQUE(tenant_id,revocation_sha256),
 FOREIGN KEY(tenant_id,subject,job_id,launch_sha256) REFERENCES snapshot_v1.normal_media_launch_commitment(tenant_id,subject,job_id,launch_sha256),
 FOREIGN KEY(tenant_id,revoker_actor) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
-- Future independent operation observation, NOT a send/consume record.
-- Exactly one terminal metadata observation per operation; unknown has no
-- claimed provider result. Future actual transport ledger must be independent.
CREATE TABLE snapshot_v1.normal_media_operation_evidence(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 launch_sha256 text NOT NULL,operation text NOT NULL CHECK(operation IN('estimate','submit','status','cancel')),
 operation_sha256 text NOT NULL CHECK(operation_sha256~'^[a-f0-9]{64}$'),
 result_kind text NOT NULL CHECK(result_kind IN('UNKNOWN_EXTERNAL','QUOTE','SUBMITTED','STATUS_COMPLETED','STATUS_FAILED','CANCEL_ACCEPTED')),
 provider_receipt_sha256 text CHECK(provider_receipt_sha256~'^[a-f0-9]{64}$'),
 observer_actor snapshot_v1.label NOT NULL,
 independent_evidence_sha256 text NOT NULL CHECK(independent_evidence_sha256~'^[a-f0-9]{64}$'),
 observed_at timestamptz NOT NULL CHECK(isfinite(observed_at)),
 PRIMARY KEY(tenant_id,subject,job_id,operation),
 UNIQUE(tenant_id,operation_sha256),UNIQUE(tenant_id,provider_receipt_sha256),
 UNIQUE(tenant_id,subject,job_id,operation,operation_sha256),
 UNIQUE(tenant_id,subject,job_id,operation,operation_sha256,result_kind,provider_receipt_sha256),
 FOREIGN KEY(tenant_id,subject,job_id,launch_sha256) REFERENCES snapshot_v1.normal_media_launch_commitment(tenant_id,subject,job_id,launch_sha256),
 FOREIGN KEY(tenant_id,observer_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 CHECK((result_kind='UNKNOWN_EXTERNAL' AND provider_receipt_sha256 IS NULL)
 OR (provider_receipt_sha256 IS NOT NULL AND ((operation='estimate' AND result_kind='QUOTE')
 OR (operation='submit' AND result_kind='SUBMITTED') OR (operation='status' AND result_kind IN('STATUS_COMPLETED','STATUS_FAILED'))
 OR (operation='cancel' AND result_kind='CANCEL_ACCEPTED'))))
);
-- Private object reference digest, no actual object URL, path, content,
-- plaintext provider ID, key or customer-readable asset. Not accepted draft.
CREATE TABLE snapshot_v1.normal_media_asset_metadata(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 role text NOT NULL,launch_sha256 text NOT NULL,
 operation text NOT NULL CHECK(operation='status'),operation_sha256 text NOT NULL,
 result_kind text NOT NULL CHECK(result_kind='STATUS_COMPLETED'),provider_receipt_sha256 text NOT NULL,
 digest_sha256 text NOT NULL CHECK(digest_sha256~'^[a-f0-9]{64}$'),
 private_object_ref_sha256 text NOT NULL CHECK(private_object_ref_sha256~'^[a-f0-9]{64}$'),
 custody_attestation_sha256 text NOT NULL CHECK(custody_attestation_sha256~'^[a-f0-9]{64}$'),
 mime_type text NOT NULL,byte_count bigint NOT NULL,
 custodian_actor snapshot_v1.label NOT NULL, independent_reviewer snapshot_v1.label NOT NULL,
 evidence_sha256 text NOT NULL CHECK(evidence_sha256~'^[a-f0-9]{64}$'),
 observed_at timestamptz NOT NULL CHECK(isfinite(observed_at)),
 PRIMARY KEY(tenant_id,subject,job_id), UNIQUE(tenant_id,private_object_ref_sha256),
 FOREIGN KEY(tenant_id,subject,job_id,role,launch_sha256) REFERENCES snapshot_v1.normal_media_launch_commitment(tenant_id,subject,job_id,role,launch_sha256),
 FOREIGN KEY(tenant_id,subject,job_id,operation,operation_sha256,result_kind,provider_receipt_sha256)
  REFERENCES snapshot_v1.normal_media_operation_evidence(tenant_id,subject,job_id,operation,operation_sha256,result_kind,provider_receipt_sha256),
 FOREIGN KEY(tenant_id,custodian_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 FOREIGN KEY(tenant_id,independent_reviewer) REFERENCES snapshot_v1.membership(tenant_id,subject),
 CHECK(custodian_actor<>independent_reviewer AND independent_reviewer<>subject AND custodian_actor<>subject),
 CHECK((role='A04' AND mime_type='image/png' AND byte_count BETWEEN 1 AND 52428800)
 OR (role='A05' AND mime_type='video/mp4' AND byte_count BETWEEN 1 AND 134217728))
);
-- Review evidence only: no actual debit/refund/release. Unknown stays unknown.
-- Actual held amount and quote/source/receipt verification require later
-- independent reconciliation under the one existing media account lock.
CREATE TABLE snapshot_v1.normal_media_settlement_evidence(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id snapshot_v1.label NOT NULL,
 launch_sha256 text NOT NULL,
 submit_operation text NOT NULL CHECK(submit_operation='submit'),submit_operation_sha256 text NOT NULL,
 estimate_operation text NOT NULL CHECK(estimate_operation='estimate'),estimate_operation_sha256 text NOT NULL,
 quote_result_kind text NOT NULL CHECK(quote_result_kind='QUOTE'),quote_receipt_sha256 text NOT NULL,
 held_evidence_sha256 text NOT NULL CHECK(held_evidence_sha256~'^[a-f0-9]{64}$'),
 quoted_microusd bigint NOT NULL CHECK(quoted_microusd BETWEEN 1 AND 1000000000000),
 held_microusd bigint NOT NULL CHECK(held_microusd BETWEEN quoted_microusd AND 1000000000000),
 status text NOT NULL CHECK(status IN('UNKNOWN_NO_BILLING','BILLING_EVIDENCE_REVIEW')),
 actual_microusd bigint CHECK(actual_microusd BETWEEN 0 AND 1000000000000),
 billing_receipt_sha256 text CHECK(billing_receipt_sha256~'^[a-f0-9]{64}$'),
 reconciler_actor snapshot_v1.label NOT NULL, reconciliation_sha256 text NOT NULL CHECK(reconciliation_sha256~'^[a-f0-9]{64}$'),
 observed_at timestamptz NOT NULL CHECK(isfinite(observed_at)),
 PRIMARY KEY(tenant_id,subject,job_id),UNIQUE(tenant_id,billing_receipt_sha256),
 FOREIGN KEY(tenant_id,subject,job_id,launch_sha256) REFERENCES snapshot_v1.normal_media_launch_commitment(tenant_id,subject,job_id,launch_sha256),
 FOREIGN KEY(tenant_id,subject,job_id,submit_operation,submit_operation_sha256)
  REFERENCES snapshot_v1.normal_media_operation_evidence(tenant_id,subject,job_id,operation,operation_sha256),
 FOREIGN KEY(tenant_id,subject,job_id,estimate_operation,estimate_operation_sha256,quote_result_kind,quote_receipt_sha256)
  REFERENCES snapshot_v1.normal_media_operation_evidence(tenant_id,subject,job_id,operation,operation_sha256,result_kind,provider_receipt_sha256),
 FOREIGN KEY(tenant_id,reconciler_actor) REFERENCES snapshot_v1.membership(tenant_id,subject),
 CHECK((status='UNKNOWN_NO_BILLING' AND actual_microusd IS NULL AND billing_receipt_sha256 IS NULL)
 OR (status='BILLING_EVIDENCE_REVIEW' AND actual_microusd IS NOT NULL AND billing_receipt_sha256 IS NOT NULL))
);
-- Explicit invariant: this N0 schema cannot issue any rows. Future adoption
-- must add reviewed independent writers, not disable this fence ad hoc.
CREATE FUNCTION snapshot_v1.normal_media_n0_sealed() RETURNS trigger
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 RAISE EXCEPTION 'normal media N0 sealed' USING ERRCODE='42501';
END $f$;
REVOKE ALL ON FUNCTION snapshot_v1.normal_media_n0_sealed() FROM PUBLIC;
DO $p$ DECLARE tab text; BEGIN
 FOREACH tab IN ARRAY ARRAY['normal_media_source_commitment','normal_media_source_item','normal_media_launch_commitment',
 'normal_media_launch_revocation','normal_media_operation_evidence','normal_media_asset_metadata','normal_media_settlement_evidence'] LOOP
  EXECUTE format('ALTER TABLE snapshot_v1.%I ENABLE ROW LEVEL SECURITY',tab);
  EXECUTE format('ALTER TABLE snapshot_v1.%I FORCE ROW LEVEL SECURITY',tab);
  EXECUTE format('REVOKE ALL ON TABLE snapshot_v1.%I FROM PUBLIC',tab);
  EXECUTE format('CREATE POLICY n0_inventory_only ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''snapshot_owner'')',tab);
  EXECUTE format('CREATE TRIGGER a_recovery_gate BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON snapshot_v1.%I FOR EACH STATEMENT EXECUTE FUNCTION snapshot_v1.write_recovery_gate()',tab);
  EXECUTE format('CREATE TRIGGER zz_normal_media_n0_sealed BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON snapshot_v1.%I FOR EACH STATEMENT EXECUTE FUNCTION snapshot_v1.normal_media_n0_sealed()',tab);
  IF EXISTS(SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE c.oid=to_regclass('snapshot_v1.'||tab) AND a.grantee<>c.relowner) THEN RAISE EXCEPTION 'normal media N0 unexpected default table ACL';END IF;
 END LOOP;
 IF EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.oid=to_regprocedure('snapshot_v1.normal_media_n0_sealed()') AND a.grantee<>p.proowner) THEN RAISE EXCEPTION 'normal media N0 unexpected default function ACL';END IF;
END $p$;
COMMIT;
