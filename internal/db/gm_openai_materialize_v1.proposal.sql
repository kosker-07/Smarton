-- Review-only positive source materialization for a separate GM commitment
-- broker, never a worker/hold/provider route. Independent raw-purpose approvals,
-- real source and independent committed custody transaction lockers required.
BEGIN;
DO $p$ BEGIN
 IF to_regprocedure('gm_raw_openai_purpose_v1.hold_precondition()') IS NULL
 OR to_regprocedure('gm_witness_ext.pgrowlocks(text)') IS NULL
 OR to_regprocedure('profile_v1.gm_plan_locked_profile_payloads()') IS NULL
 OR NOT EXISTS(SELECT 1 FROM pg_roles r WHERE rolname='gm_openai_storage_reader' AND rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) THEN RAISE EXCEPTION 'GM materialization prerequisites';END IF;
END $p$;
CREATE SCHEMA gm_openai_materialize_v1 AUTHORIZATION snapshot_owner;
REVOKE ALL ON SCHEMA gm_openai_materialize_v1 FROM PUBLIC;
SET LOCAL ROLE snapshot_owner; SET LOCAL search_path=pg_catalog,pg_temp;
CREATE TABLE gm_openai_materialize_v1.source_marker(
 scope_sha text PRIMARY KEY CHECK(scope_sha~'^[a-f0-9]{64}$'),plan_sha text NOT NULL CHECK(plan_sha~'^[a-f0-9]{64}$'),
 base_sha text NOT NULL CHECK(base_sha~'^[a-f0-9]{64}$'),custody_sha text NOT NULL CHECK(custody_sha~'^[a-f0-9]{64}$'),
 tenant text NOT NULL,expiry bigint NOT NULL,source_uid bigint NOT NULL CHECK(source_uid>0),custody_uid bigint NOT NULL CHECK(custody_uid>0),
 store_device bigint NOT NULL CHECK(store_device>=0),store_inode bigint NOT NULL CHECK(store_inode>0),CHECK(source_uid<>custody_uid));
-- No FK to locked source marker: independent custody registration must
-- commit before raw disclosure and remain durable even on source rollback.
CREATE TABLE gm_openai_materialize_v1.registration(
 scope_sha text PRIMARY KEY,source_xid xid NOT NULL,source_pid integer NOT NULL CHECK(source_pid>0),
 source_virtual text NOT NULL CHECK(source_virtual~'^[0-9]+/[0-9]+$'),expiry bigint NOT NULL,
 registered_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),finished_at timestamptz);
CREATE TABLE gm_openai_materialize_v1.profile_emission(
 scope_sha text PRIMARY KEY,source_xid xid8 NOT NULL DEFAULT pg_current_xact_id());
CREATE TABLE gm_openai_materialize_v1.file_receipt(
 scope_sha text NOT NULL,kind text NOT NULL CHECK(kind IN ('A01_competitor_profile','A02_market_matrix','A13_attribution_evidence','A14_performance_report')),
 file_name text NOT NULL CHECK(file_name~'^[a-f0-9]{64}\.json$'),digest text NOT NULL CHECK(digest~'^[a-f0-9]{64}$'),size_bytes integer NOT NULL CHECK(size_bytes BETWEEN 1 AND 16384),PRIMARY KEY(scope_sha,kind));
DO $p$ DECLARE t text;BEGIN
 FOREACH t IN ARRAY ARRAY['source_marker','registration','profile_emission','file_receipt'] LOOP
 EXECUTE format('ALTER TABLE gm_openai_materialize_v1.%I ENABLE ROW LEVEL SECURITY',t);
 EXECUTE format('ALTER TABLE gm_openai_materialize_v1.%I FORCE ROW LEVEL SECURITY',t);
 EXECUTE format('REVOKE ALL ON gm_openai_materialize_v1.%I FROM PUBLIC',t);
 EXECUTE format('CREATE POLICY exact_read ON gm_openai_materialize_v1.%I FOR SELECT TO snapshot_owner USING(session_user IN (''snapshot_owner'',''gm_plan_projector'',''gm_openai_storage_reader''))',t);
 END LOOP;
 CREATE POLICY offline_marker ON gm_openai_materialize_v1.source_marker FOR INSERT TO snapshot_owner WITH CHECK(session_user='snapshot_owner');
 CREATE POLICY source_lock ON gm_openai_materialize_v1.source_marker FOR UPDATE TO snapshot_owner USING(session_user='gm_plan_projector') WITH CHECK(false);
 CREATE POLICY custody_register ON gm_openai_materialize_v1.registration FOR INSERT TO snapshot_owner WITH CHECK(session_user='gm_openai_storage_reader' AND finished_at IS NULL);
 CREATE POLICY custody_lock ON gm_openai_materialize_v1.registration FOR UPDATE TO snapshot_owner USING(session_user='gm_openai_storage_reader' AND finished_at IS NULL) WITH CHECK(session_user='gm_openai_storage_reader' AND finished_at IS NOT NULL);
 CREATE POLICY source_emit ON gm_openai_materialize_v1.profile_emission FOR INSERT TO snapshot_owner WITH CHECK(session_user='gm_plan_projector' AND source_xid=pg_current_xact_id());
 CREATE POLICY custody_receipt ON gm_openai_materialize_v1.file_receipt FOR INSERT TO snapshot_owner WITH CHECK(session_user='gm_openai_storage_reader');
END $p$;
CREATE POLICY gm_openai_materialize_custody_scope ON gm_raw_openai_purpose_v1.enrollment FOR SELECT TO snapshot_owner
 USING(session_user='gm_openai_storage_reader' AND EXISTS(SELECT 1 FROM gm_openai_materialize_v1.source_marker m WHERE m.scope_sha=gm_raw_openai_purpose_v1.record_sha(enrollment)));
CREATE POLICY gm_openai_materialize_custody_decision ON gm_raw_openai_purpose_v1.decision FOR SELECT TO snapshot_owner
 USING(session_user='gm_openai_storage_reader' AND EXISTS(SELECT 1 FROM gm_openai_materialize_v1.source_marker m WHERE m.scope_sha=decision.scope_sha));
CREATE FUNCTION gm_openai_materialize_v1.pins() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT count(*)=3 AND coalesce(bool_and(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=v.h AND p.prosecdef=v.d AND p.provolatile='v' AND pg_get_userbyid(p.proowner)=v.owner_name
 AND p.proconfig IS NOT NULL AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp'
 AND NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner AND NOT(v.external_role IS NOT NULL AND a.grantee=to_regrole(v.external_role)::oid AND a.privilege_type='EXECUTE' AND NOT a.is_grantable))),false)
 FROM (VALUES
 ('gm_raw_openai_purpose_v1.hold_precondition()','4d40f30f57e3f7bd9a67fbf42c1cd8e6227c4bcb56f4fe1d0ebeed9a566c0397',true,'snapshot_owner','gm_plan_projector'),
 ('profile_v1.gm_plan_locked_profile_payloads()','b682b3559cc7e00c66a8420e2bc5a5e1aa49521ee95ffca885113b415bcb1801',false,'profile_owner',NULL),
 ('gm_commitment_v1.profile_scope()','487aabfafce9821d100c6ab7c644d730a520e1fc161dae4bbce4e01331de6ccb',true,'snapshot_owner','profile_owner')
 ) v(sig,h,d,owner_name,external_role) JOIN pg_proc p ON p.oid=to_regprocedure(v.sig)
 $f$;
DO $p$ BEGIN IF gm_openai_materialize_v1.pins() IS DISTINCT FROM true THEN RAISE EXCEPTION 'GM exact source/custody prerequisites drift';END IF;END $p$;
CREATE FUNCTION gm_openai_materialize_v1.role_exact(r name) RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT r IN ('gm_plan_projector','gm_openai_storage_reader')
 AND EXISTS(SELECT 1 FROM pg_roles p WHERE p.rolname=r AND p.rolcanlogin AND NOT(p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolinherit OR p.rolreplication) AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=p.oid OR m.roleid=p.oid))
 AND has_schema_privilege(r,'gm_openai_materialize_v1','USAGE') AND NOT has_schema_privilege(r,'gm_openai_materialize_v1','CREATE')
 AND NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_witness_ext') AND (has_schema_privilege(r,n.oid,'USAGE') OR has_schema_privilege(r,n.oid,'CREATE')))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_witness_ext') AND has_function_privilege(r,p.oid,'EXECUTE'))
 AND (r='gm_plan_projector' OR NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('gm_commitment_v1','gm_custody_v1','gm_projection_v1','gm_witness_v1','gm_managed_openai_v1','gm_raw_openai_purpose_v1','gm_form2_v1','gm_raw_purpose_v1') AND has_function_privilege(r,p.oid,'EXECUTE')))
 AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1','gm_openai_materialize_v1','gm_raw_openai_purpose_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(r,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(r,c.oid,'DELETE,TRUNCATE,TRIGGER')))
 AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='gm_openai_materialize_v1' AND has_function_privilege(r,p.oid,'EXECUTE')
 AND NOT p.oid=ANY(CASE WHEN r='gm_plan_projector' THEN ARRAY[to_regprocedure('gm_openai_materialize_v1.binding_exact(text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,text,text,text,text,bigint,text,text,text,jsonb)')::oid,to_regprocedure('gm_openai_materialize_v1.source_enter(text)')::oid,to_regprocedure('gm_openai_materialize_v1.source_current(text)')::oid,to_regprocedure('gm_openai_materialize_v1.source_rows(text)')::oid,to_regprocedure('gm_openai_materialize_v1.source_completed(text)')::oid]
 ELSE ARRAY[to_regprocedure('gm_openai_materialize_v1.binding_exact(text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,text,text,text,text,bigint,text,text,text,jsonb)')::oid,to_regprocedure('gm_openai_materialize_v1.custody_register(text)')::oid,to_regprocedure('gm_openai_materialize_v1.custody_enter(text)')::oid,to_regprocedure('gm_openai_materialize_v1.custody_current(text)')::oid,to_regprocedure('gm_openai_materialize_v1.custody_file_allowed(text,text,text,text)')::oid,to_regprocedure('gm_openai_materialize_v1.custody_file(text,text,text,text,integer)')::oid,to_regprocedure('gm_openai_materialize_v1.custody_finish(text)')::oid] END))
 $f$;
CREATE FUNCTION gm_openai_materialize_v1.scope_locked(h text) RETURNS SETOF gm_raw_openai_purpose_v1.enrollment LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;m gm_openai_materialize_v1.source_marker%ROWTYPE;
BEGIN
 IF gm_openai_materialize_v1.role_exact(session_user) IS DISTINCT FROM true OR gm_openai_materialize_v1.pins() IS DISTINCT FROM true OR snapshot_v1.recovery_is_open() IS DISTINCT FROM true
 OR NOT pg_try_advisory_xact_lock_shared(726485108::bigint) OR NOT pg_try_advisory_xact_lock_shared(726485109::bigint) THEN RETURN;END IF;
 SELECT * INTO m FROM gm_openai_materialize_v1.source_marker x WHERE x.scope_sha=h;
 IF NOT FOUND OR m.expiry<=extract(epoch FROM clock_timestamp()) THEN RETURN;END IF;
 SELECT * INTO a FROM gm_raw_openai_purpose_v1.enrollment WHERE singleton;
 IF NOT FOUND OR gm_raw_openai_purpose_v1.record_sha(a) IS DISTINCT FROM h OR gm_raw_openai_purpose_v1.record_approved(a) IS DISTINCT FROM true
 OR (m.plan_sha,m.base_sha,m.custody_sha,m.tenant,m.expiry,m.source_uid,m.custody_uid,m.store_device,m.store_inode) IS DISTINCT FROM (a.plan_sha,a.base_sha,a.custody_sha,a.tenant,a.expiry,a.source_uid,a.storage_uid,a.store_device,a.store_inode)
 THEN RETURN;END IF;
 RETURN NEXT a;
END;$f$;
CREATE FUNCTION gm_openai_materialize_v1.binding_exact(h text,b text,plan_value text,seal_value text,source_value text,authority_value text,suid bigint,cuid bigint,device bigint,inode bigint,raw_expiry bigint,requested bigint,t text,s text,j text,w text,g bigint,scope_value text,provider_value text,model_value text,sources_value jsonb) RETURNS boolean
 LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT EXISTS(SELECT 1 FROM gm_openai_materialize_v1.scope_locked(h) a WHERE (a.base_sha,a.plan_sha,a.seal,a.source_tuple,a.authority_sha,a.source_uid,a.storage_uid,a.store_device,a.store_inode,a.expiry)=(b,plan_value,seal_value,source_value,authority_value,suid,cuid,device,inode,raw_expiry)
 AND (a.tenant,a.subject,a.job,a.worker,a.generation,a.provider,a.model,a.sources)=(t,s,j,w,g,provider_value,model_value,sources_value)
 AND EXISTS(SELECT 1 FROM gm_commitment_v1.enrollment e WHERE singleton AND gm_commitment_v1.enrollment_sha(e)=a.base_sha AND e.scope=scope_value)
 AND requested IS NOT NULL AND requested<=a.expiry AND requested>extract(epoch FROM clock_timestamp()))
 $f$;
CREATE FUNCTION gm_openai_materialize_v1.source_enter(h text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;g record;
BEGIN
 IF session_user<>'gm_plan_projector' THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_materialize_v1.scope_locked(h);
 IF NOT FOUND OR EXISTS(SELECT 1 FROM gm_openai_materialize_v1.registration x WHERE x.scope_sha=h) THEN RETURN false;END IF;
 -- Same actual six-source, form2, owner, key/config/current plan locks.
 SELECT * INTO g FROM gm_raw_openai_purpose_v1.hold_precondition();
 IF NOT FOUND OR (g.scope_sha256,g.plan_sha256,g.expires_at,g.raw_approved,g.raw_access_authorized,g.hold_authorized,g.execution_authorized)
 IS DISTINCT FROM (h,a.plan_sha,a.expiry,true,false,false,false) THEN RETURN false;END IF;
 PERFORM 1 FROM gm_openai_materialize_v1.source_marker x WHERE x.scope_sha=h FOR UPDATE NOWAIT;
 RETURN FOUND AND a.expiry>extract(epoch FROM clock_timestamp());
END;$f$;
CREATE FUNCTION gm_openai_materialize_v1.live_source(h text) RETURNS TABLE(source_xid xid,source_pid integer,source_virtual text) LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;mtid tid;lr record;vx text;
BEGIN
 SELECT * INTO a FROM gm_openai_materialize_v1.scope_locked(h);IF NOT FOUND THEN RETURN;END IF;
 SELECT x.ctid INTO mtid FROM gm_openai_materialize_v1.source_marker x WHERE x.scope_sha=h;IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO lr FROM gm_witness_ext.pgrowlocks('gm_openai_materialize_v1.source_marker') x WHERE x.locked_row=mtid;
 IF NOT FOUND OR lr.multi IS DISTINCT FROM false OR cardinality(lr.xids)<>1 OR cardinality(lr.pids)<>1 OR lr.modes IS DISTINCT FROM ARRAY['For Update']::text[] THEN RETURN;END IF;
 PERFORM pg_stat_clear_snapshot();
 SELECT x.virtualtransaction INTO vx FROM pg_locks x WHERE x.pid=lr.pids[1] AND x.locktype='transactionid' AND x.transactionid=lr.xids[1] AND x.mode='ExclusiveLock' AND x.granted;
 IF NOT FOUND OR vx IS NULL OR NOT EXISTS(SELECT 1 FROM pg_stat_activity x WHERE x.pid=lr.pids[1] AND x.datname=current_database() AND x.usename='gm_plan_projector')
 OR (SELECT count(*) FROM pg_locks x WHERE x.pid=lr.pids[1] AND x.virtualtransaction=vx AND x.locktype='advisory' AND x.mode='ShareLock' AND x.granted AND x.classid=0::oid AND x.objid IN (726485108::oid,726485109::oid) AND x.objsubid=1)<>2
 OR NOT EXISTS(SELECT 1 FROM pg_locks x WHERE x.pid=lr.pids[1] AND x.virtualtransaction=vx AND x.locktype='advisory' AND x.mode='ShareLock' AND x.granted AND x.objsubid=1 AND x.classid=((hashtextextended('customer_strategy_limit:'||a.tenant,0)>>32)&4294967295)::oid AND x.objid=(hashtextextended('customer_strategy_limit:'||a.tenant,0)&4294967295)::oid)
 THEN RETURN;END IF;
 RETURN QUERY SELECT lr.xids[1],lr.pids[1],vx;
END;$f$;
CREATE FUNCTION gm_openai_materialize_v1.custody_register(h text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;w record;last_value record;
BEGIN
 IF session_user<>'gm_openai_storage_reader' THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_materialize_v1.scope_locked(h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO w FROM gm_openai_materialize_v1.live_source(h);IF NOT FOUND OR w.source_pid=pg_backend_pid() THEN RETURN false;END IF;
 INSERT INTO gm_openai_materialize_v1.registration(scope_sha,source_xid,source_pid,source_virtual,expiry) VALUES(h,w.source_xid,w.source_pid,w.source_virtual,a.expiry) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO last_value FROM gm_openai_materialize_v1.live_source(h);
 IF NOT FOUND OR (last_value.source_xid,last_value.source_pid,last_value.source_virtual) IS DISTINCT FROM (w.source_xid,w.source_pid,w.source_virtual) THEN RAISE EXCEPTION 'source transaction changed';END IF;
 RETURN true;
END;$f$;
CREATE FUNCTION gm_openai_materialize_v1.custody_locked(h text,own boolean) RETURNS boolean LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;r gm_openai_materialize_v1.registration%ROWTYPE;w record;lr record;rtid tid;
BEGIN
 IF session_user<>'gm_openai_storage_reader' THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_materialize_v1.scope_locked(h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO r FROM gm_openai_materialize_v1.registration x WHERE x.scope_sha=h;
 IF NOT FOUND OR r.finished_at IS NOT NULL OR r.expiry<>a.expiry OR r.registered_xid=pg_current_xact_id() THEN RETURN false;END IF;
 SELECT * INTO w FROM gm_openai_materialize_v1.live_source(h);
 IF NOT FOUND OR (w.source_xid,w.source_pid,w.source_virtual) IS DISTINCT FROM (r.source_xid,r.source_pid,r.source_virtual) THEN RETURN false;END IF;
 IF NOT own THEN PERFORM 1 FROM gm_openai_materialize_v1.registration x WHERE x.scope_sha=h AND x.finished_at IS NULL FOR UPDATE NOWAIT;IF NOT FOUND THEN RETURN false;END IF;END IF;
 SELECT x.ctid INTO rtid FROM gm_openai_materialize_v1.registration x WHERE x.scope_sha=h;
 SELECT * INTO lr FROM gm_witness_ext.pgrowlocks('gm_openai_materialize_v1.registration') x WHERE x.locked_row=rtid;
 RETURN FOUND AND lr.multi IS FALSE AND cardinality(lr.xids)=1 AND lr.pids IS NOT DISTINCT FROM ARRAY[pg_backend_pid()]::integer[]
 AND lr.modes IS NOT DISTINCT FROM ARRAY['For Update']::text[] AND EXISTS(SELECT 1 FROM pg_locks x WHERE x.pid=pg_backend_pid() AND x.locktype='transactionid' AND x.transactionid=lr.xids[1] AND x.mode='ExclusiveLock' AND x.granted);
END;$f$;
CREATE FUNCTION gm_openai_materialize_v1.custody_enter(h text) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$ SELECT gm_openai_materialize_v1.custody_locked(h,false) $f$;
CREATE FUNCTION gm_openai_materialize_v1.custody_current(h text) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$ SELECT gm_openai_materialize_v1.custody_locked(h,true) $f$;
CREATE FUNCTION gm_openai_materialize_v1.source_current(h text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;r gm_openai_materialize_v1.registration%ROWTYPE;w record;lr record;rtid tid;
BEGIN
 IF session_user<>'gm_plan_projector' THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_materialize_v1.scope_locked(h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO w FROM gm_openai_materialize_v1.live_source(h);IF NOT FOUND OR w.source_pid<>pg_backend_pid() THEN RETURN false;END IF;
 SELECT * INTO r FROM gm_openai_materialize_v1.registration x WHERE x.scope_sha=h;
 IF NOT FOUND OR r.finished_at IS NOT NULL OR r.expiry<>a.expiry OR (r.source_xid,r.source_pid,r.source_virtual) IS DISTINCT FROM (w.source_xid,w.source_pid,w.source_virtual) THEN RETURN false;END IF;
 SELECT x.ctid INTO rtid FROM gm_openai_materialize_v1.registration x WHERE x.scope_sha=h;
 SELECT * INTO lr FROM gm_witness_ext.pgrowlocks('gm_openai_materialize_v1.registration') x WHERE x.locked_row=rtid;
 IF NOT FOUND OR lr.multi IS DISTINCT FROM false OR cardinality(lr.xids)<>1 OR cardinality(lr.pids)<>1 OR lr.pids[1]=pg_backend_pid() OR lr.modes IS DISTINCT FROM ARRAY['For Update']::text[] THEN RETURN false;END IF;
 PERFORM pg_stat_clear_snapshot();
 RETURN EXISTS(SELECT 1 FROM pg_stat_activity x JOIN pg_locks l ON l.pid=x.pid WHERE x.pid=lr.pids[1] AND x.datname=current_database() AND x.usename='gm_openai_storage_reader' AND l.locktype='transactionid' AND l.transactionid=lr.xids[1] AND l.mode='ExclusiveLock' AND l.granted)
 AND (SELECT count(*) FROM pg_locks l WHERE l.pid=lr.pids[1] AND l.locktype='advisory' AND l.mode='ShareLock' AND l.granted AND l.classid=0::oid AND l.objid IN (726485108::oid,726485109::oid) AND l.objsubid=1)=2;
END;$f$;
-- profile_owner-only call; actual login is projector, not profile_owner.
CREATE FUNCTION gm_openai_materialize_v1.profile_gate(h text) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$ SELECT gm_openai_materialize_v1.source_current(h) $f$;
REVOKE ALL ON FUNCTION gm_openai_materialize_v1.profile_gate(text) FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_materialize_v1 TO profile_owner;
GRANT EXECUTE ON FUNCTION gm_openai_materialize_v1.profile_gate(text) TO profile_owner;
RESET ROLE;SET LOCAL ROLE profile_owner;
CREATE FUNCTION profile_v1.gm_openai_materialize_payloads(h text) RETURNS TABLE(kind text,payload bytea)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE s record;r record;brand bytea;goals bytea;caps bytea;
BEGIN
 IF session_user<>'gm_plan_projector' OR gm_openai_materialize_v1.profile_gate(h) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO s FROM gm_commitment_v1.profile_scope();IF NOT FOUND THEN RETURN;END IF;
 FOR r IN SELECT * FROM profile_v1.gm_plan_locked_profile_payloads() LOOP
  IF r.kind_value='brand' AND brand IS NULL THEN brand:=r.payload;
  ELSIF r.kind_value='goal' AND goals IS NULL THEN goals:=r.payload;
  ELSE RETURN;END IF;
 END LOOP;
 IF brand IS NULL OR goals IS NULL OR encode(sha256(brand),'hex') IS DISTINCT FROM s.brand_sha OR encode(sha256(goals),'hex') IS DISTINCT FROM s.goal_sha THEN RETURN;END IF;
 caps:=convert_to(jsonb_build_object('goals',convert_from(goals,'UTF8')::jsonb,'currency','USD','owner_cap_minor',s.owner_cap,'customer_cap_minor',s.customer_cap,'measured_server_charge_minor',s.server_charge,'period_start',to_char(s.period_value,'YYYY-MM-DD'),'goal_version',s.goal_version)::text,'UTF8');
 IF (encode(sha256(brand),'hex'),encode(sha256(caps),'hex')) IS DISTINCT FROM (s.expected_brand,s.expected_goals) OR gm_openai_materialize_v1.profile_gate(h) IS DISTINCT FROM true THEN RETURN;END IF;
 RETURN QUERY VALUES('versioned_brand_facts',brand),('approved_goals_caps',caps);
END;$f$;
REVOKE ALL ON FUNCTION profile_v1.gm_openai_materialize_payloads(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION profile_v1.gm_openai_materialize_payloads(text) TO snapshot_owner;
RESET ROLE;SET LOCAL ROLE snapshot_owner;
CREATE FUNCTION gm_openai_materialize_v1.source_rows(h text) RETURNS TABLE(tenant text,subject text,job text,worker text,scope_id text,kind text,receipt text,digest text,source_job text,source_generation bigint,producer text,payload bytea,expiry bigint,verified boolean)
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;e gm_commitment_v1.enrollment%ROWTYPE;v record;x jsonb;brand bytea;goals bytea;raw_value bytea;n int:=0;
BEGIN
 IF gm_openai_materialize_v1.source_current(h) IS DISTINCT FROM true THEN RETURN;END IF;
 SELECT * INTO a FROM gm_openai_materialize_v1.scope_locked(h);IF NOT FOUND THEN RETURN;END IF;
 SELECT * INTO e FROM gm_commitment_v1.enrollment WHERE singleton;IF NOT FOUND OR gm_commitment_v1.enrollment_sha(e) IS DISTINCT FROM a.base_sha THEN RETURN;END IF;
 INSERT INTO gm_openai_materialize_v1.profile_emission(scope_sha) VALUES(h) ON CONFLICT DO NOTHING;IF NOT FOUND THEN RETURN;END IF;
 FOR v IN SELECT * FROM profile_v1.gm_openai_materialize_payloads(h) LOOP
  IF v.kind='versioned_brand_facts' AND brand IS NULL THEN brand:=v.payload;
  ELSIF v.kind='approved_goals_caps' AND goals IS NULL THEN goals:=v.payload;
  ELSE RAISE EXCEPTION 'profile response mismatch';END IF;
 END LOOP;
 IF brand IS NULL OR goals IS NULL OR gm_openai_materialize_v1.source_current(h) IS DISTINCT FROM true THEN RAISE EXCEPTION 'profile access denied';END IF;
 FOR x IN SELECT z FROM jsonb_array_elements(e.sources) z ORDER BY z->>0 LOOP
  raw_value:=CASE x->>0 WHEN 'versioned_brand_facts' THEN brand WHEN 'approved_goals_caps' THEN goals ELSE NULL END;
  IF raw_value IS NOT NULL AND (octet_length(raw_value) NOT BETWEEN 1 AND 16384 OR encode(sha256(raw_value),'hex') IS DISTINCT FROM x->>2) THEN RAISE EXCEPTION 'profile digest differs';END IF;
  RETURN QUERY SELECT e.tenant,e.subject,e.job,e.worker,e.scope,x->>0,x->>1,x->>2,x->>3,(x->>4)::bigint,x->>5,raw_value,a.expiry,true;
  n:=n+1;
 END LOOP;
 IF n<>6 OR gm_openai_materialize_v1.source_current(h) IS DISTINCT FROM true THEN RAISE EXCEPTION 'source materialization fence';END IF;
END;$f$;
-- Trusted custody process records exact file digest after its immutable-fd
-- read; database does not claim to independently read a filesystem.
CREATE FUNCTION gm_openai_materialize_v1.custody_file_allowed(h text,k text,name_value text,d text) RETURNS boolean LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
 SELECT gm_openai_materialize_v1.custody_locked(h,true) AND EXISTS(SELECT 1 FROM gm_openai_materialize_v1.scope_locked(h) a JOIN LATERAL jsonb_array_elements(a.files) x ON (x->>0,x->>1,x->>2)=(k,name_value,d))
 $f$;
CREATE FUNCTION gm_openai_materialize_v1.custody_file(h text,k text,name_value text,d text,n integer) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;
BEGIN
 IF gm_openai_materialize_v1.custody_file_allowed(h,k,name_value,d) IS DISTINCT FROM true OR n IS NULL OR n NOT BETWEEN 1 AND 16384 THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_materialize_v1.scope_locked(h);IF NOT FOUND OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(a.files) x WHERE (x->>0,x->>1,x->>2)=(k,name_value,d)) THEN RETURN false;END IF;
 INSERT INTO gm_openai_materialize_v1.file_receipt VALUES(h,k,name_value,d,n) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END;$f$;
CREATE FUNCTION gm_openai_materialize_v1.custody_finish(h text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF gm_openai_materialize_v1.custody_locked(h,true) IS DISTINCT FROM true OR (SELECT count(*) FROM gm_openai_materialize_v1.file_receipt x WHERE x.scope_sha=h)<>4 THEN RETURN false;END IF;
 UPDATE gm_openai_materialize_v1.registration x SET finished_at=clock_timestamp() WHERE x.scope_sha=h AND x.finished_at IS NULL;
 RETURN FOUND;
END;$f$;
CREATE FUNCTION gm_openai_materialize_v1.source_completed(h text) RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE a gm_raw_openai_purpose_v1.enrollment%ROWTYPE;w record;r gm_openai_materialize_v1.registration%ROWTYPE;
BEGIN
 IF session_user<>'gm_plan_projector' THEN RETURN false;END IF;
 SELECT * INTO a FROM gm_openai_materialize_v1.scope_locked(h);IF NOT FOUND THEN RETURN false;END IF;
 SELECT * INTO w FROM gm_openai_materialize_v1.live_source(h);IF NOT FOUND OR w.source_pid<>pg_backend_pid() THEN RETURN false;END IF;
 SELECT * INTO r FROM gm_openai_materialize_v1.registration x WHERE x.scope_sha=h;
 IF NOT FOUND OR r.finished_at IS NULL OR (r.source_xid,r.source_pid,r.source_virtual) IS DISTINCT FROM (w.source_xid,w.source_pid,w.source_virtual) THEN RETURN false;END IF;
 RETURN EXISTS(SELECT 1 FROM gm_openai_materialize_v1.profile_emission x WHERE x.scope_sha=h AND x.source_xid=pg_current_xact_id())
 AND (SELECT count(*) FROM gm_openai_materialize_v1.file_receipt x JOIN LATERAL jsonb_array_elements(a.files) z ON (z->>0,z->>1,z->>2)=(x.kind,x.file_name,x.digest) WHERE x.scope_sha=h)=4;
END;$f$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA gm_openai_materialize_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA gm_openai_materialize_v1 TO gm_plan_projector,gm_openai_storage_reader;
GRANT EXECUTE ON FUNCTION gm_openai_materialize_v1.binding_exact(text,text,text,text,text,text,bigint,bigint,bigint,bigint,bigint,bigint,text,text,text,text,bigint,text,text,text,jsonb) TO gm_plan_projector,gm_openai_storage_reader;
GRANT EXECUTE ON FUNCTION gm_openai_materialize_v1.source_enter(text),gm_openai_materialize_v1.source_current(text),gm_openai_materialize_v1.source_rows(text),gm_openai_materialize_v1.source_completed(text) TO gm_plan_projector;
GRANT EXECUTE ON FUNCTION gm_openai_materialize_v1.custody_register(text),gm_openai_materialize_v1.custody_enter(text),gm_openai_materialize_v1.custody_current(text),gm_openai_materialize_v1.custody_file_allowed(text,text,text,text),gm_openai_materialize_v1.custody_file(text,text,text,text,integer),gm_openai_materialize_v1.custody_finish(text) TO gm_openai_storage_reader;
COMMIT;
