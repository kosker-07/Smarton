-- Independently proved GM source/custody materialization -> exact immutable
-- projected request/payload metadata commitment. NO hold, grant, wire, raw
-- source or plaintext key. Source role only, successful same transaction.
BEGIN;
DO $p$ BEGIN
 IF to_regprocedure('gm_openai_materialize_v1.source_completed(text)') IS NULL
 OR to_regprocedure('gm_openai_materialize_v1.scope_locked(text)') IS NULL THEN RAISE EXCEPTION 'GM commitment materialization proof required';END IF;
END $p$;
CREATE SCHEMA gm_openai_commitment_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_commitment_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_commitment_v1.commitment(
 scope_sha text PRIMARY KEY CHECK(scope_sha~'^[a-f0-9]{64}$'),base_sha text NOT NULL CHECK(base_sha~'^[a-f0-9]{64}$'),plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),
 tenant text NOT NULL,subject text NOT NULL,job text NOT NULL,worker text NOT NULL,generation bigint NOT NULL,
 authority_sha text NOT NULL CHECK(authority_sha~'^[a-f0-9]{64}$'),authority_body text NOT NULL CHECK(octet_length(authority_body) BETWEEN 1 AND 16384),
 schema_sha text NOT NULL CHECK(schema_sha~'^[a-f0-9]{64}$'),request_sha text NOT NULL CHECK(request_sha~'^[a-f0-9]{64}$'),payload_sha text NOT NULL CHECK(payload_sha~'^[a-f0-9]{64}$'),
 seal_sha text NOT NULL CHECK(seal_sha~'^[a-f0-9]{64}$'),source_tuple_sha text NOT NULL CHECK(source_tuple_sha~'^[a-f0-9]{64}$'),
 expiry bigint NOT NULL,source_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(tenant,subject,job,generation),CHECK(authority_sha=encode(sha256(convert_to(authority_body,'UTF8')),'hex')));
ALTER TABLE gm_openai_commitment_v1.commitment ENABLE ROW LEVEL SECURITY;
ALTER TABLE gm_openai_commitment_v1.commitment FORCE ROW LEVEL SECURITY;
REVOKE ALL ON gm_openai_commitment_v1.commitment FROM PUBLIC;
CREATE POLICY commitment_insert ON gm_openai_commitment_v1.commitment FOR INSERT TO snapshot_owner WITH CHECK(session_user='gm_plan_projector' AND source_xid=pg_current_xact_id());
CREATE POLICY commitment_read ON gm_openai_commitment_v1.commitment FOR SELECT TO snapshot_owner USING(session_user='snapshot_owner');
CREATE FUNCTION gm_openai_commitment_v1.record_exact(h text,body_value text,schema_value text,request_value text,payload_value text,expires bigint) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;e gm_commitment_v1.enrollment%ROWTYPE;j jsonb;hashes text;derived text;
BEGIN
 IF session_user<>'gm_plan_projector' OR body_value IS NULL OR octet_length(body_value) NOT BETWEEN 1 AND 16384
 OR coalesce(schema_value,'')!~'^[a-f0-9]{64}$' OR coalesce(request_value,'')!~'^[a-f0-9]{64}$' OR coalesce(payload_value,'')!~'^[a-f0-9]{64}$'
 OR expires IS NULL OR expires<=extract(epoch FROM clock_timestamp()) OR gm_openai_materialize_v1.source_completed(h) IS DISTINCT FROM true THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_materialize_v1.scope_locked(h);
 IF NOT FOUND OR expires>a.expiry OR encode(sha256(convert_to(body_value,'UTF8')),'hex') IS DISTINCT FROM a.authority_sha THEN RETURN false;END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_commitment_v1.enrollment_sha(e) IS DISTINCT FROM a.base_sha THEN RETURN false;END IF;
 j:=body_value::jsonb;
 IF jsonb_typeof(j) IS DISTINCT FROM 'object' OR (j->>'role',j->>'provider',j->>'model',j->>'scope_grant_id',j->'key'->>'tenant',j->'key'->>'subject',j->'key'->>'job_id',j->'key'->>'worker_actor',(j->'key'->>'lease_generation')::bigint)
 IS DISTINCT FROM ('GM','openai',a.model,e.scope,a.tenant,a.subject,a.job,a.worker,a.generation)
 OR expires>least((j->>'deadline')::bigint,(j->>'lease_until')::bigint,(j->>'grant_expires_at')::bigint,(j->>'reservation_expires_at')::bigint)
 OR jsonb_typeof(j->'role_job'->'inputs') IS DISTINCT FROM 'array' OR jsonb_array_length(j->'role_job'->'inputs')<>6 THEN RETURN false;END IF;
 IF (SELECT jsonb_agg(jsonb_build_array(x->>'kind',x->>'id',x->>'digest') ORDER BY x->>'kind') FROM jsonb_array_elements(j->'role_job'->'inputs') x)
 IS DISTINCT FROM (SELECT jsonb_agg(jsonb_build_array(x->>0,x->>1,x->>2) ORDER BY x->>0) FROM jsonb_array_elements(e.sources) x) THEN RETURN false;END IF;
 -- Exact canonical Python _json(request authority + ordered input digests
 -- + canonical reply schema SHA). body_value itself is independently pinned.
 SELECT '['||string_agg(to_jsonb(x->>'digest')::text,',' ORDER BY ord)||']' INTO hashes
 FROM jsonb_array_elements(j->'role_job'->'inputs') WITH ORDINALITY z(x,ord);
 derived:=encode(sha256(convert_to('{"authority":'||body_value||',"input_hashes":'||hashes||',"schema_sha256":"'||schema_value||'"}','UTF8')),'hex');
 IF derived IS DISTINCT FROM request_value OR gm_openai_materialize_v1.source_completed(h) IS DISTINCT FROM true THEN RETURN false;END IF;
 INSERT INTO gm_openai_commitment_v1.commitment(scope_sha,base_sha,plan_sha,tenant,subject,job,worker,generation,authority_sha,authority_body,schema_sha,request_sha,payload_sha,seal_sha,source_tuple_sha,expiry)
 VALUES(h,a.base_sha,a.plan_sha,a.tenant,a.subject,a.job,a.worker,a.generation,a.authority_sha,body_value,schema_value,request_value,payload_value,a.seal,a.source_tuple,expires) ON CONFLICT DO NOTHING;
 RETURN FOUND;
EXCEPTION WHEN data_exception THEN RETURN false;
END;$f$;
REVOKE ALL ON FUNCTION gm_openai_commitment_v1.record_exact(text,text,text,text,text,bigint) FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_commitment_v1 TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_openai_commitment_v1.record_exact(text,text,text,text,text,bigint) TO gm_plan_projector;
COMMIT;
