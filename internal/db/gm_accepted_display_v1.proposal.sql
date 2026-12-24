-- The approved draft stays readable after the finished work's run time is over, and only then by its own approval.
-- Proposal, installed by nobody. Read docs/GM_ACCEPTED_DISPLAY_V1.md first.
-- 009, W10 and every existing function stay byte for byte as they are. New work, acceptance, promotion and sending
-- keep their run-time limit. Without a display approval the answer stays 404.
BEGIN;
DO $pre$ DECLARE r text; BEGIN
 IF to_regclass('snapshot_v1.gm_accepted_display') IS NOT NULL OR to_regprocedure('snapshot_v1.read_gm_customer_draft(bytea)') IS NULL THEN
  RAISE EXCEPTION 'accepted display prerequisites'; END IF;
 FOREACH r IN ARRAY ARRAY['gm_customer_draft_reader','gm_display_approver'] LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_roles x WHERE rolname=r AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication)
   AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=x.oid OR m.roleid=x.oid)) THEN RAISE EXCEPTION 'accepted display prerequisites'; END IF;
 END LOOP;
END $pre$;
CREATE FUNCTION pg_temp.swap(d text,old text,new text,times int) RETURNS text LANGUAGE plpgsql AS $s$ BEGIN
 IF (length(d)-length(replace(d,old,'')))/length(old)<>times THEN RAISE EXCEPTION 'final draft rules differ from the reviewed ones' USING DETAIL=old; END IF;
 RETURN replace(d,old,new); END $s$;
CREATE TEMP TABLE shown_copy(n int,old text,args text,new text,sha text[]) ON COMMIT DROP;
INSERT INTO shown_copy VALUES
  (1,'artifact_admitted','text,text,text,bigint','gm_shown_admitted',ARRAY['40292804413bcb7906e17f75714f1afe7ecc4588fec9655e0295e7aef0eb298a']),
  (2,'gm_final_a14_review_aggregate_source','text,text,text,bigint','gm_shown_a14_aggregate',ARRAY['0b4e3eeaa250cde26f06062a55678d5130c98ecb693199f96625453fc6f0eb15']),
  (3,'gm_final_a14_review_source_rows','text,text,text,text,bigint,text,bigint,text','gm_shown_a14_rows',ARRAY['32b14f3f5282d5282093bd75b5f5f4ba1f246228e38059e846745d5f418362e8','bfb10656d0b7b28e61217742ba4f8235307d5504fc1b25e38fd199c493d9f7fc']),
  (4,'gm_final_a14_review_sources_current','text,text,text,text,bigint,text,bigint,text','gm_shown_a14_current',ARRAY['02ec187a4b74da0bfc158644e5f047896bfc5178540d26489ae577317a63f09f']),
  (5,'gm_final_review_a02_a14_rows','text,text,text,bigint,text,text','gm_shown_a02_a14_rows',ARRAY['ae8443d5a57bb80e6fdf4f99bc9f23ed41576d48f14d428e325884d40793d0ea']),
  (6,'gm_final_a02_a14_accepted_current','text,text,text,bigint,text,text','gm_shown_a02_a14_current',ARRAY['9c94a6f17ba574947f34eca01a60fb0d83d8f4f1f215e7856a231d45151511eb']),
  (7,'gm_final_gm_a02_a14_handoff_current','text,text,text,text','gm_shown_handoff_current',ARRAY['670f4f47d06776d93f366705bb153975448c9d59e6cce97ba8ef1b54dc690b8b']),
  (8,'gm_final_gm_handoff_status','text,text,text,text','gm_shown_handoff_status',ARRAY['4b43fbe22d69df529654383a459a6a3ed6502046bd65ceaa269530dcbb473a19']),
  (9,'gm_final_source_rows','text,text,text,bigint,text','gm_shown_source_rows',ARRAY['ff422fcf37d6f905767fd1263dc3a3e6f542e7fe2cc81d95c32c48d6e929e964','dbc648a6da997715b34de9e68048c77f1cdef43dfd82d3f19de1fd39497a98ac']),
  (10,'gm_final_receipts_current','text,text,text,bigint,text,text','gm_shown_receipts_current',ARRAY['5f60159ab07d6c0e21c87b7561ec348c2770870b50591b45476fb71a1a0e0de5']),
  (11,'read_gm_customer_draft','bytea','read_gm_accepted_draft_v1',ARRAY['166cfa8f6c5166d6cc45e3cf22019c0675e094476ec0e79acd6817ed32727ca5']);
GRANT SELECT ON shown_copy TO snapshot_owner;
GRANT EXECUTE ON FUNCTION pg_temp.swap(text,text,text,int) TO snapshot_owner;
SET LOCAL ROLE snapshot_owner;SET LOCAL search_path=pg_catalog,pg_temp;
-- One private, independently provisioned approver DB login for this database.
-- The role alone does not identify a tenant/person. An offline operator using
-- snapshot_owner enrolls exactly one currently authorized independent person.
-- No enrollment = no approval/display. The approver cannot change this row.
CREATE TABLE snapshot_v1.gm_display_principal(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 tenant_id snapshot_v1.label NOT NULL,approver snapshot_v1.label NOT NULL,
 active boolean NOT NULL DEFAULT true,
 FOREIGN KEY(tenant_id,approver) REFERENCES snapshot_v1.membership(tenant_id,subject)
);
ALTER TABLE snapshot_v1.gm_display_principal ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.gm_display_principal FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.gm_display_principal FROM PUBLIC,gm_display_approver,gm_customer_draft_reader;
CREATE POLICY gm_display_principal_read ON snapshot_v1.gm_display_principal FOR SELECT TO snapshot_owner
 USING(session_user IN ('snapshot_owner','gm_display_approver')
  OR (session_user='gm_customer_draft_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),'')));
CREATE POLICY gm_display_principal_enroll ON snapshot_v1.gm_display_principal FOR INSERT TO snapshot_owner
 WITH CHECK(session_user='snapshot_owner' AND active
  AND tenant_id=nullif(current_setting('smarton.tenant',true),'')
  AND EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=gm_display_principal.tenant_id
   AND m.subject=gm_display_principal.approver AND m.active AND m.member_role='gm_display_approver'));
-- A normal operator can disable this principal permanently; no online rebind
-- or re-enable and no approver/reader writes. Rotation needs a reviewed migration.
CREATE POLICY gm_display_principal_disable ON snapshot_v1.gm_display_principal FOR UPDATE TO snapshot_owner
 USING(session_user='snapshot_owner' AND active) WITH CHECK(session_user='snapshot_owner' AND NOT active);
CREATE POLICY gm_display_principal_lock ON snapshot_v1.gm_display_principal FOR UPDATE TO snapshot_owner
 USING(active AND (session_user='gm_display_approver'
  OR (session_user='gm_customer_draft_reader' AND tenant_id=nullif(current_setting('smarton.tenant',true),''))))
 WITH CHECK(false);
-- One separate decision per accepted draft: who may show exactly which content, to which program, until when.
CREATE TABLE snapshot_v1.gm_accepted_display(
 tenant_id snapshot_v1.label NOT NULL,subject snapshot_v1.label NOT NULL,job_id text NOT NULL,generation bigint NOT NULL CHECK(generation IN (1,2)),
 artifact_sha256 text NOT NULL CHECK(artifact_sha256~'^[a-f0-9]{64}$'),projection_sha256 bytea NOT NULL CHECK(octet_length(projection_sha256)=32),
 reviewer snapshot_v1.label NOT NULL,approver snapshot_v1.label NOT NULL CHECK(approver<>reviewer AND approver<>subject),
 consumer text NOT NULL CHECK(consumer='gm_customer_draft_reader'),
 approved_at timestamptz NOT NULL,expires_at timestamptz NOT NULL,revoked_at timestamptz,
 CHECK(expires_at>approved_at AND expires_at<=approved_at+interval '24 hours'),
 PRIMARY KEY(tenant_id,subject,job_id,generation),
 FOREIGN KEY(tenant_id,subject,job_id,generation) REFERENCES snapshot_v1.gm_customer_draft_projection(tenant_id,subject,job_id,generation)
);
ALTER TABLE snapshot_v1.gm_accepted_display ENABLE ROW LEVEL SECURITY;
ALTER TABLE snapshot_v1.gm_accepted_display FORCE ROW LEVEL SECURITY;
REVOKE ALL ON snapshot_v1.gm_accepted_display FROM PUBLIC;
DO $pol$ DECLARE tab text;mine constant text:='tenant_id=nullif(current_setting(''smarton.tenant'',true),'''')';
 own constant text:=' AND subject=nullif(current_setting(''smarton.gm_subject'',true),'''')'; BEGIN
 FOREACH tab IN ARRAY ARRAY['membership','queue_job','queue_grant','artifact_receipt','gm_customer_draft_projection','gm_accepted_display'] LOOP
  EXECUTE format('CREATE POLICY gm_display_approve_read ON snapshot_v1.%I FOR SELECT TO snapshot_owner USING(session_user=''gm_display_approver'' AND %s%s)',tab,mine,
   CASE tab WHEN 'membership' THEN '' WHEN 'artifact_receipt' THEN replace(own,'subject=','job_subject=') ELSE own END);
 END LOOP;
 EXECUTE format('CREATE POLICY gm_display_insert ON snapshot_v1.gm_accepted_display FOR INSERT TO snapshot_owner WITH CHECK(session_user=''gm_display_approver'' AND revoked_at IS NULL AND %s%s)',mine,own);
 EXECUTE format('CREATE POLICY gm_display_revoke ON snapshot_v1.gm_accepted_display FOR UPDATE TO snapshot_owner USING(session_user=''gm_display_approver'' AND %s%s) WITH CHECK(session_user=''gm_display_approver'' AND revoked_at IS NOT NULL AND %s%s)',mine,own,mine,own);
 EXECUTE format('CREATE POLICY gm_display_read ON snapshot_v1.gm_accepted_display FOR SELECT TO snapshot_owner USING(session_user=''gm_customer_draft_reader'' AND %s%s)',mine,own);
 EXECUTE format('CREATE POLICY gm_display_lock ON snapshot_v1.gm_accepted_display FOR UPDATE TO snapshot_owner USING(session_user=''gm_customer_draft_reader'' AND %s%s) WITH CHECK(false)',mine,own);
END $pol$;
-- The existing rules, copied from the installed and pinned functions under new names, with these differences only:
--   * the run time of finished work is not asked again (two places: the 009 check and the A14 expiry list);
--   * only ACCEPTED work counts, where the originals also allow RUNNING or REVIEW_PENDING;
--   * only the customer draft reader may use them;
--   * the reader takes the newest draft with a display approval instead of the newest work of any kind.
-- Every other expiry, revocation, generation, hash, role and reviewer check is the original text.
DO $copy$
DECLARE r record;o record;d text;pins text;
 gate constant text:='session_user NOT IN (''gm_final_review_writer'',''gm_final_status_reader'',''gm_final_source_reader'',''gm_customer_draft_writer'',''gm_customer_draft_reader'')';
BEGIN
 FOR r IN SELECT * FROM shown_copy ORDER BY n LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('snapshot_v1.'||r.old||'('||r.args||')') AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=ANY(r.sha)
   AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.prosecdef=(r.old='read_gm_customer_draft') AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp') THEN
   RAISE EXCEPTION 'final draft rules differ from the reviewed ones' USING DETAIL=r.old; END IF;
  d:=pg_get_functiondef(to_regprocedure('snapshot_v1.'||r.old||'('||r.args||')'));
  IF r.old='read_gm_customer_draft' THEN d:=pg_temp.swap(d,'snapshot_v1.gm_final_receipts_current(','snapshot_v1.gm_shown_current(',2);
   -- The newest draft with a display approval, not the newest work: a new request does not hide it. If that approval is over
   -- or taken back nothing older comes back.
   d:=pg_temp.swap(d,'FROM snapshot_v1.queue_job WHERE tenant_id=ss.tenant_id AND subject=ss.subject AND kind=''strategy_draft'' ORDER BY created_at DESC,request_key DESC LIMIT 1 FOR SHARE',
    'FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.kind=''strategy_draft'' AND EXISTS(SELECT 1 FROM snapshot_v1.gm_accepted_display d WHERE d.tenant_id=x.tenant_id AND d.subject=x.subject AND d.job_id=x.request_key) ORDER BY x.created_at DESC,x.request_key DESC LIMIT 1 FOR SHARE OF x',1);
   d:=pg_temp.swap(d,' OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=ss.tenant_id AND x.subject=ss.subject AND x.kind=''strategy_draft'' AND (x.created_at>j.created_at OR (x.created_at=j.created_at AND x.request_key<>j.request_key)))','',1);
  END IF;
  IF r.old='artifact_admitted' THEN
   d:=pg_temp.swap(d,' AND j.deadline>instant AND ',' AND ',1);
   d:=pg_temp.swap(d,'j.state IN (''RUNNING'',''REVIEW_PENDING'',''ACCEPTED'')','j.state=''ACCEPTED''',1);
  ELSIF r.old='gm_final_a14_review_source_rows' THEN
   d:=pg_temp.swap(d,' floor(extract(epoch FROM q.deadline))::bigint,',' ',1);
  ELSIF r.old IN ('gm_final_source_rows','gm_final_review_a02_a14_rows') THEN
   d:=pg_temp.swap(d,'q.state NOT IN (''REVIEW_PENDING'',''ACCEPTED'')','q.state<>''ACCEPTED''',1);
  END IF;
  IF position('gm_final_review_writer' in d)>0 THEN d:=pg_temp.swap(d,gate,'session_user<>''gm_customer_draft_reader''',1); END IF;
  FOR o IN SELECT * FROM shown_copy LOOP d:=replace(d,'snapshot_v1.'||o.old||'(','snapshot_v1.'||o.new||'('); END LOOP;
  IF d ~ 'FROM q\.deadline|j\.deadline' THEN RAISE EXCEPTION 'run time still asked' USING DETAIL=r.old; END IF;
  PERFORM set_config('check_function_bodies','off',true);
  EXECUTE d;
  EXECUTE 'REVOKE ALL ON FUNCTION snapshot_v1.'||r.new||'('||r.args||') FROM PUBLIC';
 END LOOP;
 -- If one of the originals changes later, the copies must be reviewed again: the reader closes until then.
 SELECT encode(sha256(convert_to(string_agg(p.oid::regprocedure::text||p.prosrc,'' ORDER BY c.n),'UTF8')),'hex') INTO pins
  FROM shown_copy c JOIN pg_proc p ON p.oid=to_regprocedure('snapshot_v1.'||c.old||'('||c.args||')');
 EXECUTE format($q$CREATE FUNCTION snapshot_v1.gm_shown_rules_unchanged() RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT coalesce(encode(sha256(convert_to(string_agg(p.oid::regprocedure::text||p.prosrc,'' ORDER BY c.n),'UTF8')),'hex')=%L,false)
 FROM unnest(%L::text[]) WITH ORDINALITY c(sig,n) JOIN pg_proc p ON p.oid=to_regprocedure(c.sig)$f$$q$,pins,
  (SELECT array_agg('snapshot_v1.'||c.old||'('||c.args||')' ORDER BY c.n) FROM shown_copy c));
END $copy$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_shown_rules_unchanged() FROM PUBLIC;
-- The separate approval first, then all copied rules, then the approval's clock once more.
CREATE FUNCTION snapshot_v1.gm_shown_current(t text,s text,j text,g bigint,digest_value text,reviewer_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SET search_path=pg_catalog,pg_temp AS $f$
DECLARE d snapshot_v1.gm_accepted_display%ROWTYPE;
BEGIN
 IF session_user<>'gm_customer_draft_reader' OR t IS DISTINCT FROM nullif(current_setting('smarton.tenant',true),'') OR s IS DISTINCT FROM nullif(current_setting('smarton.gm_subject',true),'')
  OR NOT snapshot_v1.gm_shown_rules_unchanged() THEN RETURN false; END IF;
 SELECT * INTO d FROM snapshot_v1.gm_accepted_display WHERE tenant_id=t AND subject=s AND job_id=j AND generation=g FOR SHARE;
 IF NOT FOUND OR d.revoked_at IS NOT NULL OR d.consumer<>session_user OR d.artifact_sha256<>digest_value OR d.reviewer<>reviewer_value
  OR d.approved_at>clock_timestamp() OR d.expires_at<=clock_timestamp()
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_display_principal p WHERE p.singleton AND p.active AND p.tenant_id=t AND p.approver=d.approver FOR SHARE)
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=d.approver AND m.active AND m.member_role='gm_display_approver')
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_customer_draft_projection p WHERE p.tenant_id=t AND p.subject=s AND p.job_id=j AND p.generation=g
   AND p.artifact_sha256=d.artifact_sha256 AND p.reviewer=d.reviewer AND p.projection_sha256=d.projection_sha256)
  OR NOT snapshot_v1.gm_shown_receipts_current(t,s,j,g,digest_value,reviewer_value) THEN RETURN false; END IF;
 RETURN d.expires_at>clock_timestamp();
END;$f$;
-- The projection can only exist when every original rule, run time included, held at that moment. This adds a second person's decision.
CREATE FUNCTION snapshot_v1.approve_gm_display(t text,s text,j text,g bigint,digest_value text,projection_value text,approver_value text,until_value timestamptz) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE q snapshot_v1.queue_job%ROWTYPE;v snapshot_v1.artifact_receipt%ROWTYPE;e snapshot_v1.artifact_receipt%ROWTYPE;d snapshot_v1.artifact_receipt%ROWTYPE;n bigint;
BEGIN
 IF session_user<>'gm_display_approver' OR t IS NULL OR s IS NULL OR j IS NULL OR g IS NULL OR digest_value IS NULL OR projection_value IS NULL OR projection_value!~'^[a-f0-9]{64}$'
  OR approver_value IS NULL OR until_value IS NULL OR NOT snapshot_v1.recovery_is_open() THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.gm_display_principal p WHERE p.singleton AND p.active AND p.tenant_id=t AND p.approver=approver_value FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.gm_subject',s,true);
 SELECT * INTO q FROM snapshot_v1.queue_job WHERE tenant_id=t AND subject=s AND request_key=j;
 IF NOT FOUND OR q.state<>'ACCEPTED' OR q.generation<>g OR q.draft_sha256 IS DISTINCT FROM digest_value OR q.reviewer IS NULL
  OR EXISTS(SELECT 1 FROM snapshot_v1.queue_job x WHERE x.tenant_id=t AND x.subject=s AND x.request_key<>j AND x.created_at>=q.created_at) THEN RETURN false; END IF;
 SELECT * INTO d FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND receipt_id='draft-'||digest_value AND digest=digest_value AND actor_id=q.producer;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO v FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND target_id=d.receipt_id AND target_sha256=digest_value
  AND actor_id=q.reviewer AND actor_role='A15' AND kind='A15_exact_artifact_verdict' AND provenance='INDEPENDENT_VERDICT' AND verdict='PASS';
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT * INTO e FROM snapshot_v1.artifact_receipt WHERE tenant_id=t AND job_subject=s AND job_key=j AND generation=g AND receipt_id=v.evidence_id AND provenance='VERIFIED_TEST_EVIDENCE';
 IF NOT FOUND OR approver_value IN (s,q.producer,q.reviewer,e.actor_id)
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=approver_value AND m.active AND m.member_role='gm_display_approver')
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.gm_customer_draft_projection p WHERE p.tenant_id=t AND p.subject=s AND p.job_id=j AND p.generation=g AND p.artifact_sha256=digest_value
   AND p.reviewer=q.reviewer AND encode(p.projection_sha256,'hex')=projection_value) THEN RETURN false; END IF;
 -- Too long is refused, never silently shortened. All other source limits are asked again at every read.
 IF until_value<=clock_timestamp() OR until_value>least(clock_timestamp()+interval '24 hours',d.issued_at+interval '24 hours')
  OR NOT EXISTS(SELECT 1 FROM snapshot_v1.queue_grant x WHERE x.tenant_id=t AND x.subject=s AND x.active AND x.expires_at>=until_value) THEN RETURN false; END IF;
 INSERT INTO snapshot_v1.gm_accepted_display VALUES(t,s,j,g,digest_value,decode(projection_value,'hex'),q.reviewer,approver_value,'gm_customer_draft_reader',clock_timestamp(),until_value) ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS n=ROW_COUNT;RETURN n=1;
END;$f$;
-- Taken back for good: the same draft cannot be approved a second time.
CREATE FUNCTION snapshot_v1.revoke_gm_display(t text,s text,j text,g bigint,approver_value text) RETURNS boolean
 LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
BEGIN
 IF session_user<>'gm_display_approver' OR t IS NULL OR s IS NULL OR approver_value IS NULL THEN RETURN false; END IF;
 PERFORM 1 FROM snapshot_v1.gm_display_principal p WHERE p.singleton AND p.active AND p.tenant_id=t AND p.approver=approver_value FOR SHARE;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM set_config('smarton.tenant',t,true);PERFORM set_config('smarton.gm_subject',s,true);
 IF NOT EXISTS(SELECT 1 FROM snapshot_v1.membership m WHERE m.tenant_id=t AND m.subject=approver_value AND m.active AND m.member_role='gm_display_approver') THEN RETURN false; END IF;
 UPDATE snapshot_v1.gm_accepted_display SET revoked_at=clock_timestamp() WHERE tenant_id=t AND subject=s AND job_id=j AND generation=g AND revoked_at IS NULL;
 RETURN FOUND;
END;$f$;
REVOKE ALL ON FUNCTION snapshot_v1.gm_shown_current(text,text,text,bigint,text,text),snapshot_v1.approve_gm_display(text,text,text,bigint,text,text,text,timestamptz),
 snapshot_v1.revoke_gm_display(text,text,text,bigint,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA snapshot_v1 TO gm_display_approver;
GRANT EXECUTE ON FUNCTION snapshot_v1.approve_gm_display(text,text,text,bigint,text,text,text,timestamptz),snapshot_v1.revoke_gm_display(text,text,text,bigint,text) TO gm_display_approver;
-- The reader keeps exactly one function.
REVOKE EXECUTE ON FUNCTION snapshot_v1.read_gm_customer_draft(bytea) FROM gm_customer_draft_reader;
GRANT EXECUTE ON FUNCTION snapshot_v1.read_gm_accepted_draft_v1(bytea) TO gm_customer_draft_reader;
RESET ROLE;DROP FUNCTION pg_temp.swap(text,text,text,int);
COMMIT;
