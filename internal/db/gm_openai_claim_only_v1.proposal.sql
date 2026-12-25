-- REVIEW ONLY, default off: independently approved single broker-only
-- canonical queue lease. Does not grant a role attempt, provider approval,
-- key release, send, dispatch, usage, publication or budget spend.
BEGIN;
DO $p$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('gm_openai_phase_review_v1.held_source_current(text,text,text,bigint,text,text)') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='ccdd6d7b3f835a155b40725c264cfe5a0b555afccb6e71aaf48517b825d13249' AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner')
 OR NOT EXISTS(SELECT 1 FROM pg_roles p WHERE p.rolname='gm_openai_claim_reviewer' AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid)) THEN RAISE EXCEPTION 'GM exact phase and independent claim reviewer required';END IF;
END $p$;
CREATE SCHEMA gm_openai_claim_only_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_claim_only_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_claim_only_v1.binding(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_commitment_v1.commitment(scope_sha),
 reviewer_login name NOT NULL UNIQUE CHECK(reviewer_login='gm_openai_claim_reviewer'),
 reviewer_actor snapshot_v1.label NOT NULL,tenant text NOT NULL,subject text NOT NULL,job text NOT NULL,generation bigint NOT NULL,
 claim_sha text NOT NULL CHECK(claim_sha~'^[a-f0-9]{64}$'),expiry bigint NOT NULL,broker_key bytea NOT NULL CHECK(octet_length(broker_key)=32));
CREATE TABLE gm_openai_claim_only_v1.decision(
 scope_sha text NOT NULL REFERENCES gm_openai_claim_only_v1.binding(scope_sha),
 action text NOT NULL CHECK(action IN ('approve','revoke')),decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(scope_sha,action));
CREATE TABLE gm_openai_claim_only_v1.opened(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_claim_only_v1.binding(scope_sha),challenge uuid NOT NULL UNIQUE,
 source_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),backend_pid integer NOT NULL DEFAULT pg_backend_pid(),
 tenant text NOT NULL,subject text NOT NULL,job text NOT NULL,generation bigint NOT NULL,worker text NOT NULL,
 previous_revision bigint NOT NULL,lease_until bigint NOT NULL,claimed boolean NOT NULL DEFAULT false);
DO $p$ DECLARE t text;BEGIN
 FOREACH t IN ARRAY ARRAY['binding','decision','opened'] LOOP
 EXECUTE format('ALTER TABLE gm_openai_claim_only_v1.%I ENABLE ROW LEVEL SECURITY',t);
 EXECUTE format('ALTER TABLE gm_openai_claim_only_v1.%I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('REVOKE ALL ON gm_openai_claim_only_v1.%I FROM PUBLIC',t);
 END LOOP;
END $p$;
CREATE POLICY binding_offline ON gm_openai_claim_only_v1.binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
CREATE POLICY binding_read ON gm_openai_claim_only_v1.binding FOR SELECT TO snapshot_owner USING(session_user=reviewer_login OR (session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_final_scope',true)));
CREATE POLICY decision_read ON gm_openai_claim_only_v1.decision FOR SELECT TO snapshot_owner USING(session_user IN ('gm_openai_claim_reviewer','gm_hold_writer') AND scope_sha=current_setting('smarton.gm_final_scope',true));
CREATE POLICY decision_insert ON gm_openai_claim_only_v1.decision FOR INSERT TO snapshot_owner WITH CHECK(session_user='gm_openai_claim_reviewer' AND scope_sha=current_setting('smarton.gm_final_scope',true));
CREATE POLICY opened_read ON gm_openai_claim_only_v1.opened FOR SELECT TO snapshot_owner USING(session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_final_scope',true));
CREATE POLICY opened_insert ON gm_openai_claim_only_v1.opened FOR INSERT TO snapshot_owner WITH CHECK(session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_final_scope',true) AND source_xid=pg_current_xact_id() AND backend_pid=pg_backend_pid() AND NOT claimed);
CREATE POLICY opened_finish ON gm_openai_claim_only_v1.opened FOR UPDATE TO snapshot_owner USING(session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_final_scope',true) AND source_xid=pg_current_xact_id() AND backend_pid=pg_backend_pid() AND NOT claimed) WITH CHECK(session_user='gm_hold_writer' AND scope_sha=current_setting('smarton.gm_final_scope',true) AND source_xid=pg_current_xact_id() AND backend_pid=pg_backend_pid() AND claimed);
CREATE POLICY gm_claim_reviewer_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner USING(session_user='gm_hold_writer' AND EXISTS(SELECT 1 FROM gm_openai_claim_only_v1.binding b WHERE (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject)));
CREATE POLICY gm_claim_reviewer_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner USING(session_user='gm_hold_writer' AND EXISTS(SELECT 1 FROM gm_openai_claim_only_v1.binding b WHERE (b.tenant,b.reviewer_actor)=(membership.tenant_id,membership.subject))) WITH CHECK(false);
-- Only the exact same transaction marker may change the canonical queue.
-- The hold-writer keeps NO direct table update/insert grant.
CREATE POLICY gm_openai_claim_queue_update ON snapshot_v1.queue_job FOR UPDATE TO snapshot_owner
 USING(session_user='gm_hold_writer' AND EXISTS(SELECT 1 FROM gm_openai_claim_only_v1.opened x WHERE x.source_xid=pg_current_xact_id() AND x.backend_pid=pg_backend_pid() AND NOT x.claimed AND (x.tenant,x.subject,x.job,x.generation-1,x.previous_revision)=(queue_job.tenant_id,queue_job.subject,queue_job.request_key,queue_job.generation,queue_job.revision) AND queue_job.state='PLANNED'))
 WITH CHECK(session_user='gm_hold_writer' AND EXISTS(SELECT 1 FROM gm_openai_claim_only_v1.opened x WHERE x.source_xid=pg_current_xact_id() AND x.backend_pid=pg_backend_pid() AND NOT x.claimed AND (x.tenant,x.subject,x.job,x.generation,x.previous_revision+1,x.worker,to_timestamp(x.lease_until))=(queue_job.tenant_id,queue_job.subject,queue_job.request_key,queue_job.generation,queue_job.revision,queue_job.lease_owner,queue_job.lease_until) AND queue_job.state='RUNNING'));
CREATE POLICY gm_openai_claim_event_insert ON snapshot_v1.queue_event FOR INSERT TO snapshot_owner WITH CHECK(session_user='gm_hold_writer' AND EXISTS(SELECT 1 FROM gm_openai_claim_only_v1.opened x WHERE x.source_xid=pg_current_xact_id() AND x.backend_pid=pg_backend_pid() AND NOT x.claimed AND (x.tenant,x.subject,x.job,x.previous_revision+1)=(queue_event.tenant_id,queue_event.subject,queue_event.request_key,queue_event.revision) AND queue_event.state='RUNNING'));
CREATE FUNCTION gm_openai_claim_only_v1.claim_sha(c gm_openai_commitment_v1.commitment,d gm_openai_payload_custody_v1.receipt,key_sha text) RETURNS text LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT encode(sha256(convert_to(jsonb_build_array('gm-openai-claim-only-v1',gm_openai_hold_review_v1.commit_sha(c),c.scope_sha,c.tenant,c.subject,c.job,c.generation,c.worker,c.request_sha,c.payload_sha,d.device,d.inode,d.size_bytes,d.owner_uid,c.expiry,key_sha)::text,'UTF8')),'hex')
 $f$;
CREATE FUNCTION gm_openai_claim_only_v1.decide(h text,expected text,a text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_claim_only_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_openai_claim_reviewer' OR a NOT IN ('approve','revoke') OR NOT EXISTS(SELECT 1 FROM pg_roles p WHERE p.rolname=session_user AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolinherit OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid)) THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_claim_only_v1.binding x WHERE x.reviewer_login=session_user AND x.scope_sha=h;
 IF NOT FOUND OR b.claim_sha IS DISTINCT FROM expected OR (a='approve' AND b.expiry<=extract(epoch FROM clock_timestamp())) THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_final_scope',h,true);PERFORM pg_advisory_xact_lock(hashtextextended('gm-claim-only:'||h,0));
 IF a='approve' AND EXISTS(SELECT 1 FROM gm_openai_claim_only_v1.decision x WHERE x.scope_sha=h AND x.action='revoke') THEN RETURN false;END IF;
 INSERT INTO gm_openai_claim_only_v1.decision(scope_sha,action) VALUES(h,a) ON CONFLICT DO NOTHING;RETURN FOUND;
END;$f$;
CREATE FUNCTION gm_openai_claim_only_v1.approved(h text) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE c gm_openai_commitment_v1.commitment%ROWTYPE;d gm_openai_payload_custody_v1.receipt%ROWTYPE;b gm_openai_claim_only_v1.binding%ROWTYPE;a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;r gm_openai_hold_review_v1.binding%ROWTYPE;
BEGIN
 IF session_user<>'gm_hold_writer' OR NOT pg_try_advisory_xact_lock_shared(hashtextextended('gm-claim-only:'||h,0)) THEN RETURN false;END IF;
 SELECT * INTO b FROM gm_openai_claim_only_v1.binding x WHERE x.scope_sha=h;
 IF NOT FOUND OR b.expiry<=extract(epoch FROM clock_timestamp()) OR NOT EXISTS(SELECT 1 FROM gm_openai_claim_only_v1.decision x WHERE x.scope_sha=h AND x.action='approve') OR EXISTS(SELECT 1 FROM gm_openai_claim_only_v1.decision x WHERE x.scope_sha=h AND x.action='revoke') THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO d FROM gm_openai_payload_custody_v1.receipt x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO r FROM gm_openai_hold_review_v1.binding x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN false;END IF;
 IF (b.tenant,b.subject,b.job,b.generation,b.expiry,b.claim_sha) IS DISTINCT FROM (c.tenant,c.subject,c.job,c.generation,c.expiry,gm_openai_claim_only_v1.claim_sha(c,d,encode(sha256(b.broker_key),'hex')))
 OR b.reviewer_actor IN (a.owner_actor,a.operator_actor,a.source_owner_actor,a.storage_owner_actor,a.config_reviewer,a.subject,a.worker,r.reviewer_actor) THEN RETURN false;END IF;
 PERFORM 1 FROM snapshot_v1.membership m WHERE (m.tenant_id,m.subject,m.member_role,m.active)=(c.tenant,b.reviewer_actor,'artifact_reviewer_A15',true) FOR SHARE NOWAIT;
 RETURN FOUND;
EXCEPTION WHEN lock_not_available OR deadlock_detected THEN RETURN false;END;$f$;
CREATE FUNCTION gm_openai_claim_only_v1.open_claim(t text,s text,j text,g bigint,h text)
 RETURNS TABLE(challenge uuid,payload_sha text,device bigint,inode bigint,size_bytes bigint,owner_uid integer,lease_until bigint)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q snapshot_v1.queue_job%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;d gm_openai_payload_custody_v1.receipt%ROWTYPE;k uuid;lease bigint;instant timestamptz;
BEGIN
 IF session_user<>'gm_hold_writer' OR h IS NULL OR h!~'^[a-f0-9]{64}$' OR g NOT BETWEEN 1 AND 2
 OR NOT pg_try_advisory_xact_lock(hashtextextended(t||':'||s||':'||j,721204))
 OR gm_openai_phase_review_v1.held_source_current(t,s,j,g,h,'PLANNED') IS DISTINCT FROM true OR gm_openai_claim_only_v1.approved(h) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO d FROM gm_openai_payload_custody_v1.receipt x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO q FROM snapshot_v1.queue_job x WHERE (x.tenant_id,x.subject,x.request_key)=(t,s,j) FOR UPDATE NOWAIT;
 IF NOT FOUND OR q.kind<>'strategy_draft' OR q.state<>'PLANNED' OR q.generation+1<>g OR q.retry_at IS NOT NULL OR floor(extract(epoch FROM q.deadline))<>(c.authority_body::jsonb->>'deadline')::bigint
 OR (q.predecessor IS NOT NULL AND NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_job z WHERE (z.tenant_id,z.subject,z.request_key,z.state)=(t,s,q.predecessor,'ACCEPTED')))
 OR EXISTS(SELECT 1 FROM snapshot_v1.role_attempt a WHERE (a.tenant_id,a.subject,a.job_id)=(t,s,j))
 OR EXISTS(SELECT 1 FROM snapshot_v1.role_attempt_grant a WHERE (a.tenant_id,a.subject,a.job_id)=(t,s,j))
 OR EXISTS(SELECT 1 FROM snapshot_v1.production_provider_approval a WHERE (a.tenant_id,a.subject,a.job_id)=(t,s,j))
 THEN RETURN;END IF;
 lease:=(c.authority_body::jsonb->>'lease_until')::bigint;instant:=clock_timestamp();
 IF to_timestamp(lease)<=instant+interval '15 seconds' OR to_timestamp(lease)>instant+interval '60 seconds' OR to_timestamp(lease)>q.deadline THEN RETURN;END IF;
 k:=gen_random_uuid();
 INSERT INTO gm_openai_claim_only_v1.opened(scope_sha,challenge,tenant,subject,job,generation,worker,previous_revision,lease_until) VALUES(h,k,t,s,j,g,c.worker,q.revision,lease) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN;END IF;
 RETURN QUERY SELECT k,d.payload_sha,d.device,d.inode,d.size_bytes,d.owner_uid,lease;
EXCEPTION WHEN lock_not_available OR deadlock_detected OR data_exception THEN RETURN;END;$f$;
-- RFC 2104 HMAC-SHA256 using core PG sha256, no extension/provider.
CREATE FUNCTION gm_openai_claim_only_v1.hmac32(k bytea,m bytea) RETURNS text LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $f$
DECLARE inner_pad bytea:=decode(repeat('36',64),'hex');outer_pad bytea:=decode(repeat('5c',64),'hex');i integer;
BEGIN
 IF octet_length(k)<>32 THEN RETURN NULL;END IF;
 FOR i IN 0..31 LOOP inner_pad:=set_byte(inner_pad,i,get_byte(k,i)#54);outer_pad:=set_byte(outer_pad,i,get_byte(k,i)#92);END LOOP;
 RETURN encode(sha256(outer_pad||sha256(inner_pad||m)),'hex');END;$f$;
CREATE FUNCTION gm_openai_claim_only_v1.finish_claim(h text,k uuid,p text,dv bigint,ino bigint,n bigint,u integer,tag_value text) RETURNS bigint
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE x gm_openai_claim_only_v1.opened%ROWTYPE;d gm_openai_payload_custody_v1.receipt%ROWTYPE;b gm_openai_claim_only_v1.binding%ROWTYPE;rev bigint;
BEGIN
 IF session_user<>'gm_hold_writer' OR h IS NULL OR k IS NULL THEN RETURN NULL;END IF;
 PERFORM set_config('smarton.gm_final_scope',h,true);
 SELECT * INTO x FROM gm_openai_claim_only_v1.opened a WHERE (a.scope_sha,a.challenge,a.source_xid,a.backend_pid,a.claimed)=(h,k,pg_current_xact_id(),pg_backend_pid(),false);
 IF NOT FOUND OR gm_openai_phase_review_v1.held_source_current(x.tenant,x.subject,x.job,x.generation,h,'PLANNED') IS DISTINCT FROM true OR gm_openai_claim_only_v1.approved(h) IS DISTINCT FROM true THEN RETURN NULL;END IF;
 SELECT * INTO d FROM gm_openai_payload_custody_v1.receipt a WHERE a.scope_sha=h;
 IF NOT FOUND OR (d.payload_sha,d.device,d.inode,d.size_bytes,d.owner_uid) IS DISTINCT FROM (p,dv,ino,n,u) OR to_timestamp(x.lease_until)<=clock_timestamp()+interval '15 seconds' THEN RETURN NULL;END IF;
 SELECT * INTO b FROM gm_openai_claim_only_v1.binding z WHERE z.scope_sha=h;
 IF NOT FOUND OR coalesce(tag_value,'')!~'^[a-f0-9]{64}$' OR gm_openai_claim_only_v1.hmac32(b.broker_key,convert_to(concat_ws('|',h,k::text,p,dv::text,ino::text,n::text,u::text),'UTF8')) IS DISTINCT FROM tag_value THEN RETURN NULL;END IF;
 BEGIN
 UPDATE snapshot_v1.queue_job q SET state='RUNNING',revision=q.revision+1,generation=x.generation,lease_owner=x.worker,lease_until=to_timestamp(x.lease_until),retry_at=NULL
 WHERE (q.tenant_id,q.subject,q.request_key,q.state,q.generation,q.revision)=(x.tenant,x.subject,x.job,'PLANNED',x.generation-1,x.previous_revision) RETURNING q.revision INTO rev;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002';END IF;
 INSERT INTO snapshot_v1.queue_event(tenant_id,subject,request_key,revision,state) VALUES(x.tenant,x.subject,x.job,rev,'RUNNING');
 IF to_timestamp(x.lease_until)<=clock_timestamp()+interval '15 seconds'
 OR gm_openai_phase_review_v1.held_source_current(x.tenant,x.subject,x.job,x.generation,h,'RUNNING') IS DISTINCT FROM true OR gm_openai_claim_only_v1.approved(h) IS DISTINCT FROM true THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002';END IF;
 UPDATE gm_openai_claim_only_v1.opened a SET claimed=true WHERE a.scope_sha=h AND a.challenge=k AND a.source_xid=pg_current_xact_id() AND a.backend_pid=pg_backend_pid() AND NOT a.claimed;
 IF NOT FOUND THEN RAISE EXCEPTION 'claim unavailable' USING ERRCODE='P0002';END IF;
 EXCEPTION WHEN unique_violation OR no_data_found OR lock_not_available OR deadlock_detected THEN RETURN NULL;END;
 RETURN x.generation;
END;$f$;
-- An abandoned challenge cannot survive commit; a broker must roll back on
-- custody refusal. This prevents metadata-only challenges consuming a scope.
CREATE FUNCTION gm_openai_claim_only_v1.require_claim_finish() RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 PERFORM set_config('smarton.gm_final_scope',NEW.scope_sha,true);
 IF NOT EXISTS(SELECT 1 FROM gm_openai_claim_only_v1.opened x WHERE (x.scope_sha,x.challenge,x.source_xid,x.backend_pid,x.claimed)=(NEW.scope_sha,NEW.challenge,NEW.source_xid,NEW.backend_pid,true))
 THEN RAISE EXCEPTION 'broker claim challenge not completed' USING ERRCODE='23514';END IF;
 RETURN NULL;
END;$f$;
CREATE CONSTRAINT TRIGGER gm_claim_must_finish AFTER INSERT ON gm_openai_claim_only_v1.opened DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION gm_openai_claim_only_v1.require_claim_finish();
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_claim_only_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_claim_only_v1 TO gm_hold_writer,gm_openai_claim_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_claim_only_v1.decide(text,text,text) TO gm_openai_claim_reviewer;
GRANT EXECUTE ON FUNCTION gm_openai_claim_only_v1.open_claim(text,text,text,bigint,text),gm_openai_claim_only_v1.finish_claim(text,uuid,text,bigint,bigint,bigint,integer,text) TO gm_hold_writer;
COMMIT;
