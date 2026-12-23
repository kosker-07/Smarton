-- Provisional 019: controlled migration admin only, after exact 018.
BEGIN;
SET LOCAL ROLE snapshot_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE POLICY profile_session_read ON snapshot_v1.customer_session FOR SELECT TO snapshot_owner
 USING(session_user IN ('profile_reader','profile_writer','profile_approver') AND encode(token_digest,'hex')=current_setting('smarton.profile_session_digest',true));
CREATE POLICY profile_session_lock ON snapshot_v1.customer_session FOR UPDATE TO snapshot_owner
 USING(session_user IN ('profile_reader','profile_writer','profile_approver') AND encode(token_digest,'hex')=current_setting('smarton.profile_session_digest',true)) WITH CHECK(false);
CREATE POLICY profile_member_read ON snapshot_v1.membership FOR SELECT TO snapshot_owner
 USING(session_user IN ('profile_reader','profile_writer','profile_approver') AND EXISTS(SELECT 1 FROM snapshot_v1.customer_session s WHERE s.tenant_id=membership.tenant_id AND s.subject=membership.subject AND encode(s.token_digest,'hex')=current_setting('smarton.profile_session_digest',true)));
CREATE POLICY profile_member_lock ON snapshot_v1.membership FOR UPDATE TO snapshot_owner
 USING(session_user IN ('profile_reader','profile_writer','profile_approver') AND EXISTS(SELECT 1 FROM snapshot_v1.customer_session s WHERE s.tenant_id=membership.tenant_id AND s.subject=membership.subject AND encode(s.token_digest,'hex')=current_setting('smarton.profile_session_digest',true))) WITH CHECK(false);
CREATE FUNCTION snapshot_v1.resolve_profile_session(d bytea) RETURNS TABLE(tenant text,subject text)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE ss snapshot_v1.customer_session%ROWTYPE; mm snapshot_v1.membership%ROWTYPE;
 BEGIN
   IF session_user NOT IN ('profile_reader','profile_writer','profile_approver') OR d IS NULL OR octet_length(d)<>32 THEN RETURN; END IF;
   -- The original caller setting is never used: exact digest selected here.
   PERFORM set_config('smarton.profile_session_digest',encode(d,'hex'),true);
   IF NOT snapshot_v1.recovery_is_open() THEN RETURN; END IF;
   SELECT s.* INTO ss FROM snapshot_v1.customer_session s WHERE s.token_digest=d;
   IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN; END IF;
   PERFORM set_config('smarton.tenant',ss.tenant_id,true);
   SELECT s.* INTO ss FROM snapshot_v1.customer_session s WHERE s.token_digest=d FOR SHARE;
   IF NOT FOUND OR ss.revoked_at IS NOT NULL OR NOT ss.mfa OR ss.issued_at>clock_timestamp() OR ss.expires_at<=clock_timestamp() THEN RETURN; END IF;
   SELECT m.* INTO mm FROM snapshot_v1.membership m WHERE m.tenant_id=ss.tenant_id AND m.subject=ss.subject FOR SHARE;
   IF NOT FOUND OR NOT mm.active OR mm.member_role<>'viewer' OR ss.expires_at<=clock_timestamp() THEN RETURN; END IF;
   RETURN QUERY SELECT ss.tenant_id::text,ss.subject::text;
 END;
 $fn$;
REVOKE ALL ON FUNCTION snapshot_v1.resolve_profile_session(bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO profile_owner;
GRANT EXECUTE ON FUNCTION snapshot_v1.resolve_profile_session(bytea) TO profile_owner;
RESET ROLE;
CREATE SCHEMA profile_v1 AUTHORIZATION profile_owner;
SET LOCAL ROLE profile_owner;
SET LOCAL search_path=pg_catalog,pg_temp;
REVOKE ALL ON SCHEMA profile_v1 FROM PUBLIC;
CREATE TABLE profile_v1.profile (
 tenant_id text NOT NULL, kind text NOT NULL CHECK(kind IN ('product','brand','market','price','goal')),
 version bigint NOT NULL CHECK(version BETWEEN 1 AND 9007199254740991), source_key text NOT NULL,
 payload jsonb NOT NULL, payload_sha256 text NOT NULL CHECK(payload_sha256 ~ '^[a-f0-9]{64}$'),
 valid_until bigint NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(), subject text NOT NULL,
 PRIMARY KEY(tenant_id,kind,version), UNIQUE(tenant_id,kind,source_key));
CREATE TABLE profile_v1.approval (
 approval_digest bytea PRIMARY KEY CHECK(octet_length(approval_digest)=32), tenant_id text NOT NULL, subject text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('product','brand','market','price','goal')),
 operation text NOT NULL CHECK(operation IN ('import','revoke')), source_key text, payload_sha256 text, valid_until bigint, target_version bigint,
 expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '10 minutes'),
 CHECK((operation='import' AND source_key IS NOT NULL AND payload_sha256 IS NOT NULL AND payload_sha256 ~ '^[a-f0-9]{64}$' AND valid_until IS NOT NULL AND target_version IS NULL)
 OR (operation='revoke' AND source_key IS NULL AND payload_sha256 IS NULL AND valid_until IS NULL AND target_version IS NOT NULL)));
CREATE TABLE profile_v1.approval_use (
 approval_digest bytea PRIMARY KEY REFERENCES profile_v1.approval(approval_digest), tenant_id text NOT NULL,
 kind text NOT NULL, version bigint NOT NULL, operation text NOT NULL CHECK(operation IN ('import','revoke')),
 subject text NOT NULL, recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(tenant_id,kind,version) REFERENCES profile_v1.profile(tenant_id,kind,version));
CREATE TABLE profile_v1.revocation (
 tenant_id text NOT NULL, kind text NOT NULL, version bigint NOT NULL,
 approval_digest bytea UNIQUE NOT NULL REFERENCES profile_v1.approval(approval_digest), subject text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,kind,version), FOREIGN KEY(tenant_id,kind,version) REFERENCES profile_v1.profile(tenant_id,kind,version));
DO $pol$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['profile','approval','approval_use','revocation'] LOOP
  EXECUTE format('ALTER TABLE profile_v1.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE profile_v1.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format($q$CREATE POLICY profile_read ON profile_v1.%I FOR SELECT TO profile_owner USING(session_user IN ('profile_reader','profile_writer','profile_approver') AND tenant_id=nullif(current_setting('smarton.profile_tenant',true),''))$q$,t);
 END LOOP;
 EXECUTE $q$CREATE POLICY approval_insert ON profile_v1.approval FOR INSERT TO profile_owner WITH CHECK(session_user='profile_approver' AND tenant_id=nullif(current_setting('smarton.profile_tenant',true),''))$q$;
 FOREACH t IN ARRAY ARRAY['profile','approval_use','revocation'] LOOP
  EXECUTE format($q$CREATE POLICY profile_insert ON profile_v1.%I FOR INSERT TO profile_owner WITH CHECK(session_user='profile_writer' AND tenant_id=nullif(current_setting('smarton.profile_tenant',true),''))$q$,t);
 END LOOP;
END $pol$;
REVOKE ALL ON ALL TABLES IN SCHEMA profile_v1 FROM PUBLIC;
-- All public operations bind and overwrite the private context using only a digest.
CREATE FUNCTION profile_v1._bind(d bytea) RETURNS TABLE(tenant text,subject text)
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE t text; sub text;
 BEGIN
   PERFORM set_config('smarton.profile_tenant','',true);
   SELECT x.tenant,x.subject INTO t,sub FROM snapshot_v1.resolve_profile_session(d) x;
   IF NOT FOUND THEN RETURN; END IF;
   PERFORM set_config('smarton.profile_tenant',t,true);
   RETURN QUERY SELECT t,sub;
 END;
 $fn$;
CREATE FUNCTION profile_v1._payload_ok(k text,p jsonb) RETURNS boolean
 LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE field text; v jsonb; raw text; n numeric; allowed text[];
 BEGIN
   IF p IS NULL OR jsonb_typeof(p)<>'object' OR p='{}'::jsonb OR octet_length(p::text)>4096 THEN RETURN false; END IF;
   allowed:=CASE k WHEN 'product' THEN ARRAY['title','description','price_cents','currency','age_min','age_max']
     WHEN 'brand' THEN ARRAY['name','slogan','logo_ref','primary_color'] WHEN 'market' THEN ARRAY['region','language','segment','size']
     WHEN 'price' THEN ARRAY['price_cents','currency','denominator','interval'] WHEN 'goal' THEN ARRAY['registrations','completions','subscribers','retention'] ELSE ARRAY[]::text[] END;
   FOR field,v IN SELECT * FROM jsonb_each(p) LOOP
     IF NOT field=ANY(allowed) OR jsonb_typeof(v) NOT IN ('string','number') THEN RETURN false; END IF;
     raw:=v#>>'{}';
     IF field IN ('price_cents','age_min','age_max','size','registrations','completions','subscribers','retention') THEN
       IF jsonb_typeof(v)<>'number' THEN RETURN false; END IF; n:=raw::numeric;
       IF n<0 OR n>9007199254740991 OR (field<>'retention' AND n<>trunc(n))
       OR (field IN ('age_min','age_max') AND n>18) OR (field='retention' AND n>100) THEN RETURN false; END IF;
     ELSE
       IF jsonb_typeof(v)<>'string' OR raw !~ '[^[:space:]]' OR raw ~ '[[:cntrl:]]' THEN RETURN false; END IF;
       IF field IN ('title','description','name','slogan') THEN
         -- Defense in depth only: trusted operator approves this exact public marketing payload before any write.
         IF char_length(raw)>(CASE WHEN field='description' THEN 500 ELSE 120 END)
           OR raw ~* '(password|credential|api[ _-]?key|access[ _-]?token|secret|date[ _-]?of[ _-]?birth|born[ ]|birthdate|passport|kimlik|doğum tarihi|[[:alnum:]_.+-]+@[[:alnum:].-]+|https?://|[0-9][0-9 ()+.-]{8,}[0-9])' THEN RETURN false; END IF;
       ELSIF field='currency' AND raw !~ '^[A-Z]{3}$' THEN RETURN false;
       ELSIF field='logo_ref' AND raw !~ '^ref-[a-f0-9]{32}$' THEN RETURN false;
       ELSIF field='primary_color' AND raw !~ '^#[A-Fa-f0-9]{6}$' THEN RETURN false;
       ELSIF field='region' AND raw !~ '^([A-Z]{2}|GLOBAL)$' THEN RETURN false;
       ELSIF field='language' AND raw NOT IN ('TR','EN','AR','RU','UK') THEN RETURN false;
       ELSIF field='segment' AND raw NOT IN ('parents','families','educators','schools','general') THEN RETURN false;
       ELSIF field='denominator' AND raw NOT IN ('account','subscription','family','unit') THEN RETURN false;
       ELSIF field='interval' AND raw NOT IN ('once','monthly','annual','weekly') THEN RETURN false;
       END IF;
     END IF;
   END LOOP;
   IF p?'age_min' AND p?'age_max' AND (p->>'age_min')::numeric>(p->>'age_max')::numeric THEN RETURN false; END IF;
   RETURN true;
 END;
 $fn$;
CREATE FUNCTION profile_v1._hash(p jsonb) RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp
 AS $$ SELECT encode(sha256(convert_to(p::text,'UTF8')),'hex') $$;
CREATE FUNCTION profile_v1._source_ok(s text) RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp
 AS $$ SELECT coalesce(s ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' AND s !~* '(secret|password|credential|token|api[_-]?key)',false) $$;
CREATE FUNCTION profile_v1.approve_import(d bytea,a bytea,k text,s text,p jsonb,vuntil bigint,ttl integer) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE t text; sub text; nowsec bigint:=extract(epoch from clock_timestamp())::bigint;
 BEGIN
  IF session_user<>'profile_approver' OR a IS NULL OR octet_length(a)<>32 OR NOT profile_v1._source_ok(s)
    OR profile_v1._payload_ok(k,p) IS DISTINCT FROM true OR vuntil IS NULL OR vuntil<=nowsec OR vuntil>nowsec+366*86400
    OR ttl IS NULL OR ttl NOT BETWEEN 1 AND 600 THEN RETURN false; END IF;
  SELECT x.tenant,x.subject INTO t,sub FROM profile_v1._bind(d) x; IF NOT FOUND THEN RETURN false; END IF;
  INSERT INTO profile_v1.approval(approval_digest,tenant_id,subject,kind,operation,source_key,payload_sha256,valid_until,expires_at)
   VALUES(a,t,sub,k,'import',s,profile_v1._hash(p),vuntil,clock_timestamp()+ttl*interval '1 second') ON CONFLICT DO NOTHING;
  RETURN FOUND;
 END; $fn$;
CREATE FUNCTION profile_v1.approve_revoke(d bytea,a bytea,k text,v bigint,ttl integer) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE t text; sub text;
 BEGIN
  IF session_user<>'profile_approver' OR a IS NULL OR octet_length(a)<>32 OR k IS NULL OR k NOT IN ('product','brand','market','price','goal')
   OR v IS NULL OR v NOT BETWEEN 1 AND 9007199254740991 OR ttl IS NULL OR ttl NOT BETWEEN 1 AND 600 THEN RETURN false; END IF;
  SELECT x.tenant,x.subject INTO t,sub FROM profile_v1._bind(d) x; IF NOT FOUND THEN RETURN false; END IF;
  IF NOT EXISTS(SELECT 1 FROM profile_v1.profile q WHERE q.tenant_id=t AND q.kind=k AND q.version=v) THEN RETURN false; END IF;
  INSERT INTO profile_v1.approval(approval_digest,tenant_id,subject,kind,operation,target_version,expires_at)
   VALUES(a,t,sub,k,'revoke',v,clock_timestamp()+ttl*interval '1 second') ON CONFLICT DO NOTHING;
  RETURN FOUND;
 END; $fn$;
CREATE FUNCTION profile_v1.read_profile(d bytea,k text,v bigint) RETURNS TABLE(status integer,body jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE t text; sub text; q profile_v1.profile%ROWTYPE;
 BEGIN
  IF session_user<>'profile_reader' THEN RETURN QUERY SELECT 403,'{}'::jsonb; RETURN; END IF;
  SELECT x.tenant,x.subject INTO t,sub FROM profile_v1._bind(d) x;
  IF NOT FOUND THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
  IF k IS NULL OR k NOT IN ('product','brand','market','price','goal') THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
  IF v IS NULL OR v NOT BETWEEN 1 AND 9007199254740991 THEN RETURN QUERY SELECT 400,'{}'::jsonb; RETURN; END IF;
  SELECT x.* INTO q FROM profile_v1.profile x WHERE x.tenant_id=t AND x.kind=k AND x.version=v
    AND NOT EXISTS(SELECT 1 FROM profile_v1.revocation r WHERE (r.tenant_id,r.kind,r.version)=(x.tenant_id,x.kind,x.version));
  IF NOT FOUND THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
  IF q.valid_until<=extract(epoch FROM clock_timestamp())::bigint THEN RETURN QUERY SELECT 409,jsonb_build_object('status','UNKNOWN'); RETURN; END IF;
  RETURN QUERY SELECT 200,jsonb_build_object('kind',q.kind,'version',q.version,'source_key',q.source_key,'payload',q.payload,
     'payload_sha256',q.payload_sha256,'valid_until',q.valid_until);
 END; $fn$;
-- Current means the highest approved revision, including revoked/expired rows.
-- Never resurrect an older approved value when the newest is unavailable.
CREATE FUNCTION profile_v1.read_latest_profile(d bytea,k text) RETURNS TABLE(status integer,body jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE t text; sub text; q record;
 BEGIN
  IF session_user<>'profile_reader' THEN RETURN QUERY SELECT 403,'{}'::jsonb; RETURN; END IF;
  SELECT x.tenant,x.subject INTO t,sub FROM profile_v1._bind(d) x;
  IF NOT FOUND THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
  IF k IS NULL OR k NOT IN ('product','brand','market','price','goal') THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
  -- A single statement selects the version and revocation state on one snapshot.
  SELECT x.*,EXISTS(SELECT 1 FROM profile_v1.revocation r
      WHERE (r.tenant_id,r.kind,r.version)=(x.tenant_id,x.kind,x.version)) AS revoked
    INTO q FROM profile_v1.profile x WHERE x.tenant_id=t AND x.kind=k ORDER BY x.version DESC LIMIT 1;
  IF NOT FOUND OR q.revoked THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
  IF q.valid_until<=extract(epoch FROM clock_timestamp())::bigint THEN RETURN QUERY SELECT 409,jsonb_build_object('status','UNKNOWN'); RETURN; END IF;
  RETURN QUERY SELECT 200,jsonb_build_object('kind',q.kind,'version',q.version,'source_key',q.source_key,'payload',q.payload,
     'payload_sha256',q.payload_sha256,'valid_until',q.valid_until);
 END; $fn$;
CREATE FUNCTION profile_v1.import_profile(d bytea,a bytea,k text,s text,p jsonb,vuntil bigint) RETURNS TABLE(status integer,body jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE t text; sub text; ap profile_v1.approval%ROWTYPE; oldrow profile_v1.profile%ROWTYPE; used profile_v1.approval_use%ROWTYPE;
  h text; nextv bigint; nowsec bigint:=extract(epoch from clock_timestamp())::bigint;
 BEGIN
  IF session_user<>'profile_writer' THEN RETURN QUERY SELECT 403,'{}'::jsonb; RETURN; END IF;
  SELECT x.tenant,x.subject INTO t,sub FROM profile_v1._bind(d) x;
  IF NOT FOUND THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
  IF a IS NULL OR octet_length(a)<>32 OR NOT profile_v1._source_ok(s) OR profile_v1._payload_ok(k,p) IS DISTINCT FROM true
   OR vuntil IS NULL OR vuntil<=nowsec OR vuntil>nowsec+366*86400 THEN RETURN QUERY SELECT 400,'{}'::jsonb; RETURN; END IF;
  h:=profile_v1._hash(p);
  -- Every writer for this derived tenant/kind is serialized. Lock collision only over-serializes; it cannot authorize.
  PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||k,54119019));
  SELECT x.* INTO ap FROM profile_v1.approval x WHERE x.approval_digest=a AND x.tenant_id=t AND x.subject=sub
   AND x.kind=k AND x.operation='import' AND x.source_key=s AND x.payload_sha256=h AND x.valid_until=vuntil;
  IF NOT FOUND OR ap.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 403,'{}'::jsonb; RETURN; END IF;
  SELECT x.* INTO oldrow FROM profile_v1.profile x WHERE x.tenant_id=t AND x.kind=k AND x.source_key=s;
  IF FOUND THEN
    IF oldrow.payload_sha256<>h OR oldrow.valid_until<>vuntil OR EXISTS(SELECT 1 FROM profile_v1.revocation r WHERE (r.tenant_id,r.kind,r.version)=(t,k,oldrow.version))
    THEN RETURN QUERY SELECT 409,'{}'::jsonb; RETURN; END IF;
    SELECT x.* INTO used FROM profile_v1.approval_use x WHERE x.approval_digest=a;
    IF FOUND THEN
      IF (used.tenant_id,used.kind,used.version,used.operation,used.subject) IS DISTINCT FROM (t,k,oldrow.version,'import'::text,sub)
      THEN RETURN QUERY SELECT 403,'{}'::jsonb; RETURN; END IF;
    ELSE
      INSERT INTO profile_v1.approval_use(approval_digest,tenant_id,kind,version,operation,subject) VALUES(a,t,k,oldrow.version,'import',sub);
    END IF;
    RETURN QUERY SELECT 200,jsonb_build_object('version',oldrow.version,'source_key',s,'payload_sha256',h,'deduplicated',true); RETURN;
  END IF;
  IF EXISTS(SELECT 1 FROM profile_v1.approval_use x WHERE x.approval_digest=a) THEN RETURN QUERY SELECT 403,'{}'::jsonb; RETURN; END IF;
  SELECT coalesce(max(x.version),0)+1 INTO nextv FROM profile_v1.profile x WHERE x.tenant_id=t AND x.kind=k;
  IF nextv>9007199254740991 THEN RETURN QUERY SELECT 409,'{}'::jsonb; RETURN; END IF;
  INSERT INTO profile_v1.profile(tenant_id,kind,version,source_key,payload,payload_sha256,valid_until,subject) VALUES(t,k,nextv,s,p,h,vuntil,sub);
  INSERT INTO profile_v1.approval_use(approval_digest,tenant_id,kind,version,operation,subject) VALUES(a,t,k,nextv,'import',sub);
  RETURN QUERY SELECT 200,jsonb_build_object('version',nextv,'source_key',s,'payload_sha256',h,'deduplicated',false);
 END; $fn$;
CREATE FUNCTION profile_v1.revoke_profile(d bytea,a bytea,k text,v bigint) RETURNS TABLE(status integer,body jsonb)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE t text; sub text; ap profile_v1.approval%ROWTYPE;
 BEGIN
  IF session_user<>'profile_writer' THEN RETURN QUERY SELECT 403,'{}'::jsonb; RETURN; END IF;
  SELECT x.tenant,x.subject INTO t,sub FROM profile_v1._bind(d) x;
  IF NOT FOUND THEN RETURN QUERY SELECT 401,'{}'::jsonb; RETURN; END IF;
  IF a IS NULL OR octet_length(a)<>32 OR k IS NULL OR k NOT IN ('product','brand','market','price','goal') OR v IS NULL OR v NOT BETWEEN 1 AND 9007199254740991
   THEN RETURN QUERY SELECT 400,'{}'::jsonb; RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(t||':'||k,54119019));
  SELECT x.* INTO ap FROM profile_v1.approval x WHERE x.approval_digest=a AND x.tenant_id=t AND x.subject=sub AND x.kind=k AND x.operation='revoke' AND x.target_version=v;
  IF NOT FOUND OR ap.expires_at<=clock_timestamp() THEN RETURN QUERY SELECT 403,'{}'::jsonb; RETURN; END IF;
  IF NOT EXISTS(SELECT 1 FROM profile_v1.profile x WHERE x.tenant_id=t AND x.kind=k AND x.version=v)
   OR EXISTS(SELECT 1 FROM profile_v1.revocation x WHERE x.tenant_id=t AND x.kind=k AND x.version=v) THEN RETURN QUERY SELECT 404,'{}'::jsonb; RETURN; END IF;
  IF EXISTS(SELECT 1 FROM profile_v1.approval_use x WHERE x.approval_digest=a) THEN RETURN QUERY SELECT 403,'{}'::jsonb; RETURN; END IF;
  INSERT INTO profile_v1.revocation(tenant_id,kind,version,approval_digest,subject) VALUES(t,k,v,a,sub);
  INSERT INTO profile_v1.approval_use(approval_digest,tenant_id,kind,version,operation,subject) VALUES(a,t,k,v,'revoke',sub);
  RETURN QUERY SELECT 200,jsonb_build_object('version',v,'revoked',true);
 END; $fn$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA profile_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA profile_v1 TO profile_reader,profile_writer,profile_approver;
GRANT EXECUTE ON FUNCTION profile_v1.read_profile(bytea,text,bigint),profile_v1.read_latest_profile(bytea,text) TO profile_reader;
GRANT EXECUTE ON FUNCTION profile_v1.import_profile(bytea,bytea,text,text,jsonb,bigint),profile_v1.revoke_profile(bytea,bytea,text,bigint) TO profile_writer;
GRANT EXECUTE ON FUNCTION profile_v1.approve_import(bytea,bytea,text,text,jsonb,bigint,integer),profile_v1.approve_revoke(bytea,bytea,text,bigint,integer) TO profile_approver;
RESET ROLE;
COMMIT;
