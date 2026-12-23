-- Review-only overlay after exact CR18 vault proposal; not canonical adoption.
-- Only a never-claimed, terminally expired or revoked prepared intent can be
-- released. No local socket/decryption observation proves a provider did not bill.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE snapshot_v1.media_no_send_release(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,
 job_id snapshot_v1.label NOT NULL,intent text NOT NULL,
 account_ref text NOT NULL,period_start date NOT NULL,
 idempotency_key uuid NOT NULL UNIQUE,fingerprint text NOT NULL CHECK(fingerprint~'^[0-9a-f]{64}$'),
 prior_revision bigint NOT NULL CHECK(prior_revision>0),reserved bigint NOT NULL CHECK(reserved>0),
 reason text NOT NULL CHECK(reason IN ('replay_expired','grant_revoked','grant_expired')),
 released_at timestamptz NOT NULL CHECK(isfinite(released_at)),
 PRIMARY KEY(tenant_id,subject,job_id,intent),
 FOREIGN KEY(tenant_id,subject,job_id,intent) REFERENCES snapshot_v1.media_intent(tenant_id,subject,job_id,intent)
);
ALTER TABLE snapshot_v1.media_no_send_release ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.media_no_send_release FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.media_no_send_release FROM PUBLIC;
CREATE POLICY media_no_send_release_read ON snapshot_v1.media_no_send_release FOR SELECT TO snapshot_owner
 USING(session_user='media_reconciler' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),'') AND account_ref=nullif(current_setting('smarton.media_account',true),''));
CREATE POLICY media_no_send_release_append ON snapshot_v1.media_no_send_release FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='media_reconciler' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),'') AND account_ref=nullif(current_setting('smarton.media_account',true),''));
CREATE POLICY media_no_send_binding_read ON snapshot_v1.media_vault_claim_binding FOR SELECT TO snapshot_owner
 USING(session_user='media_reconciler' AND tenant_id=nullif(current_setting('smarton.tenant',true),'') AND subject=nullif(current_setting('smarton.media_subject',true),'') AND account_ref=nullif(current_setting('smarton.media_account',true),''));
-- Identical grant -> monthly cap -> prepaid -> intent lock ordering as settle.
CREATE FUNCTION snapshot_v1.media_release_never_claimed(t text,s text,j text,i text,a text,w text,gen bigint,rev bigint,k uuid,fp text)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $release$
DECLARE g snapshot_v1.media_grant%ROWTYPE;b snapshot_v1.media_cap%ROWTYPE;p snapshot_v1.media_prepaid%ROWTYPE;r snapshot_v1.media_intent%ROWTYPE;old snapshot_v1.media_no_send_release%ROWTYPE;instant timestamptz;reason_value text;
BEGIN
 IF session_user<>'media_reconciler' OR t IS NULL OR s IS NULL OR j IS NULL OR i IS NULL OR a IS NULL OR w IS NULL OR gen IS NULL OR gen NOT BETWEEN 1 AND 2 OR rev IS NULL OR rev<1 OR k IS NULL OR fp IS NULL OR fp!~'^[0-9a-f]{64}$'
 OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'')
 OR s IS DISTINCT FROM nullif(current_setting('smarton.media_subject',true),'')
 OR a IS DISTINCT FROM nullif(current_setting('smarton.media_account',true),'')
 OR w IS DISTINCT FROM nullif(current_setting('smarton.media_worker',true),'')
 OR snapshot_v1.recovery_is_open() IS NOT TRUE THEN RETURN false; END IF;
 SELECT * INTO g FROM snapshot_v1.media_grant WHERE (tenant_id,subject,job_id,intent,account_ref,worker_actor,lease_generation)=(t,s,j,i,a,w,gen) FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO b FROM snapshot_v1.media_cap WHERE (tenant_id,period_start)=(t,g.period_start) FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO p FROM snapshot_v1.media_prepaid WHERE (tenant_id,account_ref)=(t,a) FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO r FROM snapshot_v1.media_intent WHERE (tenant_id,subject,job_id,intent,account_ref,idempotency_key,fingerprint)=(t,s,j,i,a,k,fp) FOR UPDATE;
 IF NOT FOUND OR g.fingerprint IS DISTINCT FROM fp OR r.reserved IS DISTINCT FROM g.quote_microusd OR snapshot_v1.recovery_is_open() IS NOT TRUE THEN RETURN false; END IF;
 SELECT * INTO old FROM snapshot_v1.media_no_send_release WHERE (tenant_id,subject,job_id,intent)=(t,s,j,i);
 IF FOUND THEN
  RETURN (old.account_ref,old.period_start,old.idempotency_key,old.fingerprint,old.prior_revision,old.reserved)=(a,g.period_start,k,fp,rev,r.reserved)
    AND r.revision=old.prior_revision+1 AND r.blocked AND NOT r.settled AND r.state='prepared'
    AND r.submit_attempts=0 AND r.poll_attempts=0 AND r.cancel_attempts=0 AND r.request_id IS NULL AND r.claim_token IS NULL;
 END IF;
 instant:=clock_timestamp();
 reason_value:=CASE WHEN NOT g.active THEN 'grant_revoked' WHEN g.expires_at<=instant THEN 'grant_expired' WHEN r.replay_until<=instant THEN 'replay_expired' ELSE NULL END;
 IF reason_value IS NULL OR r.revision IS DISTINCT FROM rev OR rev=9223372036854775807 OR r.state<>'prepared' OR r.settled OR r.blocked
 OR r.request_id IS NOT NULL OR r.claim_token IS NOT NULL OR r.claim_op IS NOT NULL OR r.claim_until IS NOT NULL OR r.presend_at IS NOT NULL OR r.response_sha256 IS NOT NULL
 OR r.submit_attempts<>0 OR r.poll_attempts<>0 OR r.cancel_attempts<>0
 OR b.held<r.reserved OR p.held<r.reserved
 OR EXISTS(SELECT 1 FROM snapshot_v1.media_vault_claim_binding cb WHERE (cb.tenant_id,cb.subject,cb.job_id,cb.intent,cb.account_ref)=(t,s,j,i,a))
 OR EXISTS(SELECT 1 FROM snapshot_v1.media_verified_receipt m WHERE (m.tenant_id,m.subject,m.job_id,m.intent)=(t,s,j,i))
 THEN RETURN false; END IF;
 -- Permanent block independent of future grant or recovered account, and no
 -- fake provider terminal state, receipt or settled row. All writes atomic.
 UPDATE snapshot_v1.media_intent SET blocked=true,revision=revision+1 WHERE (tenant_id,subject,job_id,intent)=(t,s,j,i);
 UPDATE snapshot_v1.media_cap SET held=held-r.reserved WHERE (tenant_id,period_start)=(t,g.period_start);
 UPDATE snapshot_v1.media_prepaid SET held=held-r.reserved WHERE (tenant_id,account_ref)=(t,a);
 INSERT INTO snapshot_v1.media_no_send_release VALUES(t,s,j,i,a,g.period_start,k,fp,rev,r.reserved,reason_value,instant);
 RETURN true;
END $release$;
REVOKE ALL ON FUNCTION snapshot_v1.media_release_never_claimed(text,text,text,text,text,text,bigint,bigint,uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.media_release_never_claimed(text,text,text,text,text,text,bigint,bigint,uuid,text) TO media_reconciler;
COMMIT;
