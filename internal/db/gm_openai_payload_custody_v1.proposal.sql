-- Review only. Exact broker-owned payload file receipt; no byte read, claim,
-- key release or provider approval. No source bytes stored in PostgreSQL.
BEGIN;
CREATE SCHEMA gm_openai_payload_custody_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_payload_custody_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_payload_custody_v1.binding(
 scope_sha text PRIMARY KEY CHECK(scope_sha~'^[a-f0-9]{64}$'),device bigint NOT NULL,inode bigint NOT NULL CHECK(inode>0),owner_uid integer NOT NULL CHECK(owner_uid>0));
CREATE TABLE gm_openai_payload_custody_v1.receipt(
 scope_sha text PRIMARY KEY REFERENCES gm_openai_commitment_v1.commitment(scope_sha), payload_sha text NOT NULL,
 device bigint NOT NULL,inode bigint NOT NULL CHECK(inode>0),size_bytes bigint NOT NULL CHECK(size_bytes BETWEEN 1 AND 1048576),owner_uid integer NOT NULL,
 source_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),recorded timestamptz NOT NULL DEFAULT clock_timestamp());
ALTER TABLE gm_openai_payload_custody_v1.binding ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_openai_payload_custody_v1.binding FORCE ROW LEVEL SECURITY;
ALTER TABLE gm_openai_payload_custody_v1.receipt ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_openai_payload_custody_v1.receipt FORCE ROW LEVEL SECURITY;
REVOKE ALL ON ALL TABLES IN SCHEMA gm_openai_payload_custody_v1 FROM PUBLIC;
CREATE POLICY owner_binding ON gm_openai_payload_custody_v1.binding FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
CREATE POLICY source_binding ON gm_openai_payload_custody_v1.binding FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND scope_sha=current_setting('smarton.gm_payload_scope',true));
CREATE POLICY source_receipt ON gm_openai_payload_custody_v1.receipt FOR INSERT TO snapshot_owner WITH CHECK(session_user='gm_plan_projector' AND scope_sha=current_setting('smarton.gm_payload_scope',true) AND source_xid=pg_current_xact_id());
CREATE POLICY same_transaction_source_commitment ON gm_openai_commitment_v1.commitment FOR SELECT TO snapshot_owner USING(session_user='gm_plan_projector' AND source_xid=pg_current_xact_id() AND scope_sha=current_setting('smarton.gm_payload_scope',true));
CREATE FUNCTION gm_openai_payload_custody_v1.record_exact(h text,p text,dd bigint,di bigint,d bigint,i bigint,n bigint,u integer) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE b gm_openai_payload_custody_v1.binding%ROWTYPE;c gm_openai_commitment_v1.commitment%ROWTYPE;
BEGIN
 IF session_user<>'gm_plan_projector' OR gm_openai_materialize_v1.source_completed(h) IS DISTINCT FROM true THEN RETURN false;END IF;
 PERFORM set_config('smarton.gm_payload_scope',h,true);
 SELECT * INTO b FROM gm_openai_payload_custody_v1.binding WHERE scope_sha=h;
 IF NOT FOUND OR (b.device,b.inode,b.owner_uid) IS DISTINCT FROM (dd,di,u) OR d<>dd OR i=b.inode OR n NOT BETWEEN 1 AND 1048576 THEN RETURN false;END IF;
 SELECT * INTO c FROM gm_openai_commitment_v1.commitment WHERE scope_sha=h;
 IF NOT FOUND OR c.source_xid<>pg_current_xact_id() OR c.payload_sha IS DISTINCT FROM p OR c.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN false;END IF;
 INSERT INTO gm_openai_payload_custody_v1.receipt(scope_sha,payload_sha,device,inode,size_bytes,owner_uid)
 VALUES(h,p,d,i,n,u) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_payload_custody_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_payload_custody_v1 TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_openai_payload_custody_v1.record_exact(text,text,bigint,bigint,bigint,bigint,bigint,integer) TO gm_plan_projector;
COMMIT;
