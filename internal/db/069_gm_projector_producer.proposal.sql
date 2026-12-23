-- Review-only after exact 067; producer-bound projector, no provider authority.
BEGIN;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
DO $pin$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,bytea)') AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.prosecdef AND p.provolatile='v' AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='9b81d782571888edcfe29df3d440376ad6eb82ca4354317203e86fe6bcf0978f' AND has_function_privilege('gm_customer_draft_writer',p.oid,'EXECUTE')) THEN RAISE EXCEPTION '069 exact 067 projector drift'; END IF;
END $pin$;
CREATE FUNCTION snapshot_v1.project_gm_customer_draft(t text,s text,j text,g bigint,digest_value text,producer_value text,reviewer_value text,ticket_expires bigint,raw bytea)
 RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q snapshot_v1.queue_job%ROWTYPE; ok boolean;
BEGIN
 IF session_user<>'gm_customer_draft_writer' OR t IS NULL OR s IS NULL OR j IS NULL OR g IS NULL OR g NOT IN (1,2) OR digest_value IS NULL OR digest_value!~'^[a-f0-9]{64}$' OR producer_value IS NULL OR producer_value!~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR reviewer_value IS NULL OR reviewer_value!~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' OR producer_value IN (s,reviewer_value) OR reviewer_value=s OR ticket_expires IS NULL OR ticket_expires<=extract(epoch FROM clock_timestamp()) OR ticket_expires>extract(epoch FROM clock_timestamp())+300 OR raw IS NULL OR octet_length(raw) NOT BETWEEN 1 AND 65536 OR digest_value IS DISTINCT FROM encode(sha256(raw),'hex') OR NOT snapshot_v1.recovery_is_open() OR current_setting('log_parameter_max_length')<>'0' OR current_setting('log_parameter_max_length_on_error')<>'0' THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true); PERFORM set_config('smarton.gm_subject',s,true); PERFORM set_config('smarton.review_subject',s,true);
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j FOR SHARE;
 IF NOT FOUND OR q.kind<>'strategy_draft' OR q.state<>'ACCEPTED' OR q.generation<>g OR q.producer IS DISTINCT FROM producer_value OR q.reviewer IS DISTINCT FROM reviewer_value OR q.draft_sha256 IS DISTINCT FROM digest_value THEN RETURN false; END IF;
 IF ticket_expires<=extract(epoch FROM clock_timestamp()) THEN RETURN false; END IF;
 ok:=snapshot_v1.project_gm_customer_draft(t,s,j,g,digest_value,reviewer_value,raw);
 IF ok IS DISTINCT FROM true OR ticket_expires<=extract(epoch FROM clock_timestamp()) THEN RAISE EXCEPTION '069 projection expired or rejected'; END IF;
 RETURN true;
EXCEPTION WHEN OTHERS THEN RETURN false;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,bytea) FROM gm_customer_draft_writer;
REVOKE ALL ON FUNCTION snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,text,bigint,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,text,bigint,bytea) TO gm_customer_draft_writer;
COMMIT;
