-- SOURCE REVIEW ONLY. Session-local prepared statement, NOT an installed RPC.
-- Existing customer OIDC challenge repository claims/redeems in separate
-- committed transactions and issues a customer session. It cannot supply
-- atomic product reviewer step-up receipt authority. The normal product
-- purpose-bound protected state/code/PKCE/nonce record + exact verified actor
-- and owner/current witness are missing. DO NOT substitute fixture evidence.
-- Future reviewed product callback must atomically consume its own durable
-- step-up nonce and insert the exact existing review_decision receipt under
-- the same protected transaction, after original current/owner locks and
-- independent complete identity verification. This proposal only validates
-- the fixed receipt INSERT catalog shape and denial: the four hard FALSE
-- predicates prevent every write. No grant, role, activation, credential,
-- enrollment, epoch, provider, transport, or operational receipt.
PREPARE smarton_product_callback_receipt_dormant_v1(text,text,text,text,text,bigint,text,text,text,text,text,text,bigint) AS
WITH missing_product_authority AS (
 SELECT FALSE AS product_identity_verified,
        FALSE AS product_stepup_state_and_nonce_current,
        FALSE AS product_owner_decision_current,
        FALSE AS original_runtime_guard_current
), eligible AS (
 SELECT c.tenant_id,c.subject,c.request_key,c.intent_sha,c.nonce_sha,
        a.reviewer_actor,c.identity_policy_sha,a.action_sha,a.action_until,$12 AS identity_sha,
        least(c.expires_at,to_timestamp(a.action_until),to_timestamp($13),
              m.expires_at,l.expires_at,q.lease_until,to_timestamp(g.reservation_expires_at)) AS expires_at
 FROM current115_metadata_admission_v1.review_challenge c
 JOIN current115_metadata_ui_v1.pending_state st ON (st.tenant_id,st.subject,st.request_key,st.intent_sha,st.nonce_sha,st.policy_sha)
   =(c.tenant_id,c.subject,c.request_key,c.intent_sha,c.nonce_sha,c.identity_policy_sha)
 JOIN current115_metadata_ui_v1.action_receipt a ON (a.state_sha,a.tenant_id,a.subject,a.request_key,a.intent_sha,a.nonce_sha,a.policy_sha,a.reviewer_actor,a.action_until)
   =(st.state_sha,st.tenant_id,st.subject,st.request_key,st.intent_sha,st.nonce_sha,st.policy_sha,st.reviewer_actor,st.expires_at)
 JOIN snapshot_v1.customer_strategy_manifest m ON (m.tenant_id,m.subject,m.request_key)=(c.tenant_id,c.subject,c.request_key)
 JOIN snapshot_v1.customer_strategy_run u ON (u.tenant_id,u.subject,u.request_key)=(c.tenant_id,c.subject,c.request_key)
 JOIN snapshot_v1.customer_strategy_request n ON (n.tenant_id,n.subject,n.request_key)=(c.tenant_id,c.subject,c.request_key)
 JOIN snapshot_v1.customer_strategy_run_job x ON (x.tenant_id,x.subject,x.request_key)=(c.tenant_id,c.subject,c.request_key)
 JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key)
 JOIN snapshot_v1.role_attempt at ON (at.tenant_id,at.subject,at.job_id,at.lease_generation)=(q.tenant_id,q.subject,q.request_key,q.generation)
 JOIN snapshot_v1.role_attempt_grant g ON (g.tenant_id,g.subject,g.job_id,g.lease_generation)=(at.tenant_id,at.subject,at.job_id,at.lease_generation)
 JOIN snapshot_v1.manifest_launch_approval l ON (l.tenant_id,l.subject,l.job_id,l.request_key)=(x.tenant_id,x.subject,x.job_key,x.request_key)
 JOIN snapshot_v1.manifest_launch_observed o ON (o.tenant_id,o.subject,o.job_id,o.attempt_id)=(at.tenant_id,at.subject,at.job_id,at.attempt_id)
 JOIN snapshot_v1.managed_openai_a01_review_binding cb ON (cb.tenant_id,cb.subject,cb.request_key,cb.job_id)=(m.tenant_id,m.subject,m.request_key,q.request_key)
 JOIN snapshot_v1.customer_strategy_run_policy rp ON rp.tenant_id=m.tenant_id AND rp.version=m.run_policy_version
 JOIN snapshot_v1.customer_strategy_limit pl ON pl.tenant_id=m.tenant_id AND pl.version=m.limit_version
 JOIN snapshot_v1.a01_hold_approval h ON (h.tenant_id,h.subject,h.job_id,h.generation,h.worker_actor,h.reservation_id)=(at.tenant_id,at.subject,at.job_id,at.lease_generation,at.worker_actor,at.reservation_id)
 JOIN snapshot_v1.a01_hold_binding hb ON (hb.tenant_id,hb.subject,hb.job_id,hb.generation,hb.reservation_id)=(h.tenant_id,h.subject,h.job_id,h.generation,h.reservation_id)
 JOIN snapshot_v1.reservation rv ON (rv.tenant_id,rv.request_key)=(h.tenant_id,h.reservation_id)
 JOIN snapshot_v1.outbox ob ON (ob.tenant_id,ob.request_key)=(rv.tenant_id,rv.request_key)
 CROSS JOIN missing_product_authority missing
 WHERE missing.product_identity_verified IS TRUE
   AND missing.product_stepup_state_and_nonce_current IS TRUE
   AND missing.product_owner_decision_current IS TRUE
   AND missing.original_runtime_guard_current IS TRUE
   AND (c.tenant_id,c.subject,c.request_key,c.job_id,at.worker_actor,at.lease_generation,at.request_sha256,c.nonce_sha,c.intent_sha,a.reviewer_actor,c.identity_policy_sha)
    =($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
   AND $6=1 AND $12~'^[a-f0-9]{64}$' AND $13>extract(epoch FROM clock_timestamp())
   AND c.intent->>'review_profile'='current115-product-a01-metadata-v1' AND c.intent->'fixture_only'='false'::jsonb
   AND (c.intent->>'tenant_id',c.intent->>'subject',c.intent->>'request_key',c.intent->>'job_id',c.intent->>'worker_actor',(c.intent->>'generation')::bigint,c.intent->>'request_sha')
    =(c.tenant_id,c.subject,c.request_key,c.job_id,at.worker_actor,at.lease_generation,at.request_sha256)
   AND c.intent->>'product_identity_policy_sha'=c.identity_policy_sha AND c.intent->>'proposed_metadata_reviewer_actor'=a.reviewer_actor
   AND (c.intent->>'owner_actor',c.intent->>'operator_actor',c.intent->>'launch_reviewer_actor',c.intent->>'configuration_reviewer_actor')
     =(m.owner_actor,m.operator_actor,l.reviewer_actor,cb.reviewer_actor)
   AND a.choice='APPROVE_METADATA_ONLY' AND a.action_sha=encode(sha256(convert_to('smarton-a01-metadata-review-action-v1|APPROVE_METADATA_ONLY|'||a.tenant_id||'|'||a.reviewer_actor||'|'||a.intent_sha||'|'||a.nonce_sha||'|'||a.policy_sha||'|'||a.action_until::text,'UTF8')),'hex')
   AND $12=encode(sha256(convert_to('smarton-metadata-review-identity-v1|'||a.tenant_id||'|'||a.reviewer_actor||'|'||a.intent_sha||'|'||a.nonce_sha||'|'||a.policy_sha||'|'||a.action_sha,'UTF8')),'hex')
   AND a.reviewer_actor NOT IN(c.subject,m.owner_actor,m.operator_actor,at.worker_actor,l.reviewer_actor,cb.reviewer_actor,c.intent->>'proposed_broker_actor')
   AND a.action_until<=(c.intent->>'requested_review_until')::bigint AND a.action_until>extract(epoch FROM clock_timestamp())
   AND q.request_key=c.job_id AND q.request_key=snapshot_v1.customer_strategy_stage_key(c.request_key,'A01')
   AND x.stage='A01' AND l.stage='A01' AND q.generation=1 AND q.state='RUNNING' AND at.state='PRESEND'
   AND q.lease_owner=at.worker_actor AND g.worker_actor=at.worker_actor AND g.active AND NOT g.fixture_only AND g.kill_switch_clear AND g.inputs_reviewed
   AND m.operator_actor=u.operator AND m.run_policy_version=u.policy_version AND pl.max_open>0 AND pl.max_day>0
   AND (c.intent->>'manifest_sha',(c.intent->>'run_policy_version')::int,(c.intent->>'limit_version')::int)
       =(encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex'),m.run_policy_version,m.limit_version)
   AND (c.intent->>'launch_sha',c.intent->>'plan_sha',c.intent->>'source_sha',c.intent->>'payload_sha',c.intent->>'configuration_sha')
       =(encode(sha256(convert_to(to_jsonb(l)::text,'UTF8')),'hex'),l.plan_sha,l.source_sha,l.payload_sha,l.configuration_sha)
   AND (l.request_sha,o.request_sha,o.payload_sha,cb.configuration_sha)=(at.request_sha256,at.request_sha256,l.payload_sha,l.configuration_sha)
   AND (c.intent->>'reservation_id',(c.intent->>'reservation_generation')::bigint,(c.intent->>'held_amount_minor')::bigint,(c.intent->>'reserved_microusd')::bigint)
       =(at.reservation_id,g.reservation_generation,h.amount,g.reserved_microusd)
   AND (h.amount*10000,h.authority_sha,h.job_sha,h.config_sha,h.credential_ref,h.grant_expiry,h.reservation_expiry,h.lease_until)
       =(g.reserved_microusd,g.authority_sha256,g.role_job_sha256,l.configuration_sha,l.credential_ref,g.grant_expires_at,g.reservation_expires_at,g.lease_until)
   AND (rv.kind,rv.currency,rv.period_start,rv.amount,ob.state)=('operating','USD',h.period_start,h.amount,'HELD')
   AND least(c.expires_at,m.expires_at,l.expires_at,q.lease_until,rp.valid_until,pl.valid_until,u.deadline)>clock_timestamp()
   AND least(g.lease_until,g.grant_expires_at,g.reservation_expires_at)>extract(epoch FROM clock_timestamp())
   AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_run_policy z WHERE z.tenant_id=rp.tenant_id AND z.version>rp.version)
   AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_limit z WHERE z.tenant_id=pl.tenant_id AND z.version>pl.version)
   AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(m.tenant_id,m.subject,m.request_key))
   AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_launch_revoked z WHERE (z.tenant_id,z.subject,z.job_id)=(l.tenant_id,l.subject,l.job_id))
   AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.revoked z WHERE (z.tenant_id,z.subject,z.request_key)=(c.tenant_id,c.subject,c.request_key))
   AND NOT EXISTS(SELECT FROM current115_metadata_admission_v1.review_decision z WHERE (z.tenant_id,z.subject,z.request_key)=(c.tenant_id,c.subject,c.request_key) OR z.nonce_sha=c.nonce_sha)
   AND NOT EXISTS(SELECT FROM snapshot_v1.manifest_broker_binding z WHERE (z.tenant_id,z.subject,z.job_id)=(at.tenant_id,at.subject,at.job_id))
   AND NOT EXISTS(SELECT FROM snapshot_v1.production_dispatch z WHERE (z.tenant_id,z.subject,z.job_id)=(at.tenant_id,at.subject,at.job_id))
   AND NOT EXISTS(SELECT FROM snapshot_v1.production_usage_receipt z WHERE (z.tenant_id,z.subject,z.job_id)=(at.tenant_id,at.subject,at.job_id))
)
INSERT INTO current115_metadata_admission_v1.review_decision(tenant_id,subject,request_key,intent_sha,nonce_sha,reviewer_actor,identity_policy_sha,action_sha,action_until,identity_sha,expires_at)
SELECT tenant_id,subject,request_key,intent_sha,nonce_sha,reviewer_actor,identity_policy_sha,action_sha,action_until,identity_sha,expires_at FROM eligible
ON CONFLICT DO NOTHING RETURNING 'REVIEW_COMMITTED';
