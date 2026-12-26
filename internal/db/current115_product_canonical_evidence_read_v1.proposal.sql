-- SOURCE REVIEW ONLY: session-local PREPARE for typed canonical join shape.
-- Not a migration or RPC. No grants, functions, tables, writes, raw
-- credential output, provider, enrollment, epoch, or transport. No real
-- scope accepted. Run only in a READ ONLY disposable archived PG16 probe.
-- The independently reviewed product environment/identity/receipt and
-- original runtime guard are absent. Hard FALSE below cannot be configured.
-- The joins describe existing canonical source compatibility only; this
-- query is NOT an approved runtime evidence operation or product authority.
PREPARE smarton_product_canonical_evidence_dormant_v1(text,text,text,text,text,bigint,text) AS
WITH missing_product_authority AS (
 SELECT FALSE AS product_identity_verified,
        FALSE AS actual_owner_reviewer_receipt_verified,
        FALSE AS current_runtime_guard_verified
)
SELECT jsonb_build_object(
 'tenant_id',q.tenant_id,'subject',q.subject,'request_key',m.request_key,'job_id',q.request_key,'stage',x.stage,
 'customer_request_sha',encode(sha256(convert_to(n.request_key,'UTF8')),'hex'),
 'worker_actor',a.worker_actor,'generation',a.lease_generation,'attempt_id',a.attempt_id,'attempt_state',a.state,
 'manifest_sha',encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex'),
 'launch_sha',encode(sha256(convert_to(to_jsonb(l)::text,'UTF8')),'hex'),
 'plan_sha',l.plan_sha,'source_sha',l.source_sha,'request_sha',l.request_sha,'payload_sha',l.payload_sha,'configuration_sha',l.configuration_sha,
 'owner_actor',m.owner_actor,'operator_actor',m.operator_actor,'launch_reviewer_actor',l.reviewer_actor,'configuration_reviewer_actor',cb.reviewer_actor,
 'run_policy_version',m.run_policy_version,'limit_version',m.limit_version,
 'reservation_id',a.reservation_id,'reservation_generation',g.reservation_generation,
 'hold_commitment_sha',encode(sha256(convert_to(jsonb_build_array('smarton-a01-metadata-hold-v2',q.tenant_id::text,q.subject::text,q.request_key::text,a.lease_generation,
      l.plan_sha,l.source_sha,l.request_sha,h.reservation_id,h.amount,h.period_start::text,h.authority_sha,h.job_sha,h.config_sha,h.grant_expiry,h.reservation_expiry,h.lease_until,
      rv.kind,rv.amount,rv.currency,rv.period_start::text,ob.state,g.reservation_generation,g.reserved_microusd)::text,'UTF8')),'hex'),
 'credential_ref_commitment_sha',encode(sha256(convert_to(jsonb_build_array('smarton-a01-metadata-ref-v2',l.provider,l.credential_ref,l.credential_generation,l.configuration_sha,l.plan_sha,l.source_sha,l.request_sha)::text,'UTF8')),'hex'),
 'credential_generation',l.credential_generation,'owner_review_until',floor(extract(epoch FROM m.expires_at))::bigint,
 'launch_review_until',floor(extract(epoch FROM l.expires_at))::bigint,'lease_until',g.lease_until,'hold_until',h.reservation_expiry,
 'launch_observed',true,'budget_state',ob.state,'held_amount_minor',h.amount,'reserved_microusd',g.reserved_microusd,
 'hold_commitment_version','smarton-a01-metadata-hold-v2','reference_commitment_version','smarton-a01-metadata-ref-v2'
) AS canonical_existing_source_shape
FROM snapshot_v1.customer_strategy_manifest m
JOIN snapshot_v1.customer_strategy_run u USING(tenant_id,subject,request_key)
JOIN snapshot_v1.customer_strategy_request n USING(tenant_id,subject,request_key)
JOIN snapshot_v1.customer_strategy_run_job x USING(tenant_id,subject,request_key)
JOIN snapshot_v1.customer_strategy_manifest_a01_prepared prepared ON (prepared.tenant_id,prepared.subject,prepared.request_key,prepared.job_id)=(x.tenant_id,x.subject,x.request_key,x.job_key)
JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key)
JOIN snapshot_v1.role_attempt a ON (a.tenant_id,a.subject,a.job_id,a.lease_generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
JOIN snapshot_v1.role_attempt_grant g ON (g.tenant_id,g.subject,g.job_id,g.lease_generation)=(a.tenant_id,a.subject,a.job_id,a.lease_generation)
JOIN snapshot_v1.production_provider_approval p ON (p.tenant_id,p.subject,p.job_id,p.lease_generation)=(a.tenant_id,a.subject,a.job_id,a.lease_generation)
JOIN snapshot_v1.manifest_launch_approval l ON (l.tenant_id,l.subject,l.job_id,l.request_key)=(x.tenant_id,x.subject,x.job_key,x.request_key)
JOIN snapshot_v1.manifest_launch_observed o ON (o.tenant_id,o.subject,o.job_id,o.attempt_id)=(a.tenant_id,a.subject,a.job_id,a.attempt_id)
JOIN snapshot_v1.a01_hold_approval h ON (h.tenant_id,h.subject,h.job_id,h.generation,h.worker_actor,h.reservation_id)=(a.tenant_id,a.subject,a.job_id,a.lease_generation,a.worker_actor,a.reservation_id)
JOIN snapshot_v1.a01_hold_binding b ON (b.tenant_id,b.subject,b.job_id,b.generation,b.reservation_id)=(h.tenant_id,h.subject,h.job_id,h.generation,h.reservation_id)
JOIN snapshot_v1.reservation rv ON (rv.tenant_id,rv.request_key)=(h.tenant_id,h.reservation_id)
JOIN snapshot_v1.outbox ob ON (ob.tenant_id,ob.request_key)=(rv.tenant_id,rv.request_key)
JOIN snapshot_v1.managed_openai_a01_review_binding cb ON (cb.tenant_id,cb.subject,cb.request_key,cb.job_id)=(m.tenant_id,m.subject,m.request_key,q.request_key)
JOIN snapshot_v1.customer_strategy_run_policy rp ON rp.tenant_id=m.tenant_id AND rp.version=m.run_policy_version
JOIN snapshot_v1.customer_strategy_limit pl ON pl.tenant_id=m.tenant_id AND pl.version=m.limit_version
JOIN snapshot_v1.queue_grant qg ON (qg.tenant_id,qg.subject)=(m.tenant_id,m.subject)
JOIN snapshot_v1.customer_strategy_principal op ON (op.tenant_id,op.actor,op.duty)=(m.tenant_id,m.operator_actor,'START')
JOIN snapshot_v1.customer_strategy_principal ow ON (ow.tenant_id,ow.actor,ow.duty)=(m.tenant_id,m.owner_actor,'POLICY')
JOIN snapshot_v1.membership om ON (om.tenant_id,om.subject,om.member_role)=(m.tenant_id,m.owner_actor,'customer_strategy_owner')
JOIN snapshot_v1.membership sm ON (sm.tenant_id,sm.subject,sm.member_role)=(m.tenant_id,m.operator_actor,'customer_strategy_operator')
JOIN snapshot_v1.membership cm ON (cm.tenant_id,cm.subject,cm.member_role)=(m.tenant_id,m.subject,'viewer')
CROSS JOIN missing_product_authority missing
WHERE missing.product_identity_verified IS TRUE
  AND missing.actual_owner_reviewer_receipt_verified IS TRUE
  AND missing.current_runtime_guard_verified IS TRUE
  AND (m.tenant_id,m.subject,m.request_key,q.request_key,a.worker_actor,a.lease_generation,a.request_sha256)=($1,$2,$3,$4,$5,$6,$7)
  AND $6=1 AND x.stage='A01' AND l.stage='A01' AND q.request_key=snapshot_v1.customer_strategy_stage_key(m.request_key,'A01')
  AND q.generation=1 AND q.state='RUNNING' AND q.lease_owner=a.worker_actor AND q.lease_until>clock_timestamp()
  AND a.state='PRESEND' AND g.active AND NOT g.fixture_only AND g.kill_switch_clear AND g.inputs_reviewed AND g.reservation_generation=1
  AND g.role='A01' AND p.active AND p.provider='openai' AND p.model=g.model AND l.model=g.model AND l.provider=p.provider
  AND (g.worker_actor,g.reservation_id,g.lease_until)=(a.worker_actor,a.reservation_id,floor(extract(epoch FROM q.lease_until))::bigint)
  AND least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>extract(epoch FROM clock_timestamp())
  AND least(m.expires_at,l.expires_at,p.expires_at,rp.valid_until,pl.valid_until,qg.expires_at,u.deadline)>clock_timestamp()
  AND op.active AND ow.active AND om.active AND sm.active AND cm.active AND qg.active
  AND rp.version=u.policy_version AND rp.max_minutes>=u.minutes AND pl.max_open>0 AND pl.max_day>0
  AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_run_policy z WHERE z.tenant_id=rp.tenant_id AND z.version>rp.version)
  AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_limit z WHERE z.tenant_id=pl.tenant_id AND z.version>pl.version)
  AND m.operator_actor=u.operator AND m.owner_actor NOT IN(m.subject,m.operator_actor,a.worker_actor,l.reviewer_actor,cb.reviewer_actor)
  AND m.operator_actor NOT IN(m.subject,a.worker_actor,l.reviewer_actor,cb.reviewer_actor)
  AND m.subject NOT IN(a.worker_actor,l.reviewer_actor,cb.reviewer_actor)
  AND a.worker_actor NOT IN(l.reviewer_actor,cb.reviewer_actor) AND l.reviewer_actor<>cb.reviewer_actor
  AND cb.stage='A01' AND cb.configuration_sha=l.configuration_sha
  AND prepared.execution_plan_sha=l.plan_sha AND encode(sha256(convert_to(prepared.execution_plan::text,'UTF8')),'hex')=l.plan_sha
  AND (m.envelope->'A01'->>'provider',m.envelope->'A01'->>'model',m.envelope->'A01'->>'execution_plan_sha',m.envelope->'A01'->>'source_version_sha',m.envelope->'A01'->>'config_sha',m.envelope->'A01'->>'credential_ref',(m.envelope->'A01'->>'credential_generation')::bigint)
    =(l.provider,l.model,l.plan_sha,l.source_sha,l.configuration_sha,l.credential_ref,l.credential_generation)
  AND (p.request_sha256,p.payload_sha256,p.configuration_sha256,p.credential_ref)=(l.request_sha,l.payload_sha,l.configuration_sha,l.credential_ref)
  AND (o.request_sha,o.payload_sha,a.request_sha256)=(l.request_sha,l.payload_sha,l.request_sha)
  AND (h.authority_sha,h.job_sha,h.config_sha,h.credential_ref,h.amount*10000,h.grant_expiry,h.reservation_expiry,h.lease_until)
    =(g.authority_sha256,g.role_job_sha256,l.configuration_sha,l.credential_ref,g.reserved_microusd,g.grant_expires_at,g.reservation_expires_at,g.lease_until)
  AND (rv.kind,rv.currency,rv.period_start,rv.amount,ob.state)=('operating','USD',h.period_start,h.amount,'HELD')
  AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(m.tenant_id,m.subject,m.request_key))
  AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_launch_revoked z WHERE (z.tenant_id,z.subject,z.job_id)=(l.tenant_id,l.subject,l.job_id))
  AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_broker_binding z WHERE (z.tenant_id,z.subject,z.job_id)=(a.tenant_id,a.subject,a.job_id))
  AND NOT EXISTS(SELECT FROM snapshot_v1.production_dispatch z WHERE (z.tenant_id,z.subject,z.job_id)=(a.tenant_id,a.subject,a.job_id))
  AND NOT EXISTS(SELECT FROM snapshot_v1.production_usage_receipt z WHERE (z.tenant_id,z.subject,z.job_id)=(a.tenant_id,a.subject,a.job_id));
