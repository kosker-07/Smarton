"""Bounded read-only metadata owner failure categories, disposable fixture only.

No owner_scope invocation, role assumption, GUC impersonation, grant, write,
approval or RPC substitute. Root witness is canonical row/catalog visibility;
it does NOT prove SECURITY DEFINER RLS visibility in the real owner session.
"""
import json,os
ROOT_SQL="""
WITH i AS (SELECT %s::text t,%s::text s,%s::text k,%s::text j,%s::text w,
 %s::text owner_actor,%s::text operator_actor,%s::text reviewer_actor,%s::text broker_actor,
 %s::text manifest_sha,%s::text native_sha,%s::text scratch_sha,%s::text intent_sha,%s::text approval_sha,%s::bigint expiry,%s::bigint lease),
 b AS (SELECT b.* FROM current115_metadata_review_scope_v1.approved_scope b WHERE b.slot),
 p AS (SELECT p.* FROM snapshot_v1.customer_strategy_principal p,i WHERE p.tenant_id=i.t AND p.duty='POLICY' AND p.active),
 r AS (SELECT r.* FROM snapshot_v1.customer_strategy_run r,i WHERE (r.tenant_id,r.subject,r.request_key)=(i.t,i.s,i.k)),
 m AS (SELECT m.* FROM snapshot_v1.customer_strategy_manifest m,i WHERE (m.tenant_id,m.subject,m.request_key)=(i.t,i.s,i.k)),
 q AS (SELECT q.* FROM snapshot_v1.queue_grant q,i WHERE (q.tenant_id,q.subject)=(i.t,i.s)),
 j AS (SELECT j.* FROM snapshot_v1.queue_job j,i WHERE (j.tenant_id,j.subject,j.request_key)=(i.t,i.s,i.j)),
 p0 AS (SELECT p0.* FROM snapshot_v1.customer_strategy_run_policy p0,i WHERE p0.tenant_id=i.t ORDER BY p0.version DESC LIMIT 1),
 l AS (SELECT l.* FROM snapshot_v1.customer_strategy_limit l,i WHERE l.tenant_id=i.t ORDER BY l.version DESC LIMIT 1),
 qpol AS (SELECT pp.polcmd,pg_get_expr(pp.polqual,pp.polrelid) qual FROM pg_policy pp
   WHERE pp.polrelid='snapshot_v1.queue_job'::regclass AND
   (0::oid=ANY(pp.polroles) OR (SELECT oid FROM pg_roles WHERE rolname='snapshot_owner')=ANY(pp.polroles)))
SELECT jsonb_build_object(
 'root_peer',current_database()='smarton' AND current_user='smarton_admin' AND session_user='smarton_admin' AND inet_client_addr() IS NULL,
 'scope_exact',EXISTS(SELECT FROM b,i WHERE b.approval_sha=i.approval_sha AND b.intent_sha=i.intent_sha AND b.scratch_sha=i.scratch_sha AND b.reviewer_decision_only AND NOT b.enrollment_authorized AND NOT b.transport_authorized
  AND (b.intent->>'tenant_id',b.intent->>'subject',b.intent->>'request_key',b.intent->>'job_id',b.intent->>'worker_actor',b.intent->>'owner_actor',b.intent->>'operator_actor',b.intent->>'proposed_metadata_reviewer_actor',b.intent->>'proposed_broker_actor',b.intent->>'manifest_sha',b.intent->>'native_approval_sha')
  =(i.t,i.s,i.k,i.j,i.w,i.owner_actor,i.operator_actor,i.reviewer_actor,i.broker_actor,i.manifest_sha,i.native_sha)),
 'scope_unrevoked',NOT EXISTS(SELECT FROM current115_metadata_review_scope_v1.revoked),
 'scope_live',EXISTS(SELECT FROM b WHERE b.operator_approval_until>extract(epoch FROM clock_timestamp())),
 'scope_profile_exact',EXISTS(SELECT FROM b WHERE current115_metadata_review_scope_v1.profile_matches(b.intent) IS TRUE),
 'expiry_future',EXISTS(SELECT FROM i WHERE to_timestamp(i.expiry)>clock_timestamp()),
 'expiry_scope_bounded',EXISTS(SELECT FROM b,i WHERE i.expiry<=b.operator_approval_until AND i.expiry=(b.intent->>'requested_review_until')::bigint),
 'expiry_lease_bounded',EXISTS(SELECT FROM j,i WHERE to_timestamp(i.expiry)<=j.lease_until AND i.expiry<=i.lease),
 'lease_current',EXISTS(SELECT FROM j,i WHERE j.lease_until>clock_timestamp() AND floor(extract(epoch FROM j.lease_until))::bigint=i.lease),
 'input_shape',EXISTS(SELECT FROM i WHERE i.s~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' AND i.k~'^[a-f0-9]{48}$' AND i.j~'^[a-f0-9]{48}$' AND i.manifest_sha~'^[a-f0-9]{64}$' AND i.native_sha~'^[a-f0-9]{64}$' AND i.scratch_sha~'^[a-f0-9]{64}$' AND i.intent_sha~'^[a-f0-9]{64}$' AND i.reviewer_actor~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$' AND i.broker_actor~'^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$'),
 'stage_key_exact',EXISTS(SELECT FROM i WHERE i.j=snapshot_v1.customer_strategy_stage_key(i.k,'A01')),
 'recovery_gate_catalog_present',to_regprocedure('snapshot_v1.recovery_is_open()') IS NOT NULL,
 'recovery_gate_contains_row_lock',EXISTS(SELECT FROM pg_proc x WHERE x.oid=to_regprocedure('snapshot_v1.recovery_is_open()') AND (strpos(lower(x.prosrc),'for share')>0 OR strpos(lower(x.prosrc),'for update')>0 OR strpos(lower(x.prosrc),'for key share')>0 OR strpos(lower(x.prosrc),'for no key update')>0)),
 'policy_principal',EXISTS(SELECT FROM p,i WHERE p.actor=i.owner_actor),
 'owner_membership',EXISTS(SELECT FROM p,i JOIN snapshot_v1.membership x ON x.tenant_id=i.t AND x.subject=i.owner_actor WHERE p.actor=i.owner_actor AND x.active AND x.member_role='customer_strategy_owner'),
 'run_exact',EXISTS(SELECT FROM r,i WHERE r.policy_version IS NOT NULL AND r.operator=i.operator_actor AND r.operator NOT IN(i.owner_actor,i.s) AND i.owner_actor<>i.s),
 'start_principal',EXISTS(SELECT FROM i JOIN snapshot_v1.customer_strategy_principal x ON x.tenant_id=i.t AND x.duty='START' AND x.actor=i.operator_actor AND x.active),
 'operator_membership',EXISTS(SELECT FROM i JOIN snapshot_v1.membership x ON x.tenant_id=i.t AND x.subject=i.operator_actor AND x.active AND x.member_role='customer_strategy_operator'),
 'viewer_membership',EXISTS(SELECT FROM i JOIN snapshot_v1.membership x ON x.tenant_id=i.t AND x.subject=i.s AND x.active AND x.member_role='viewer'),
 'queue_grant_active',EXISTS(SELECT FROM q WHERE q.active),
 'map_exact',EXISTS(SELECT FROM i WHERE snapshot_v1.customer_strategy_manifest_map_exact(i.t,i.s,i.k) IS TRUE),
 'run_open_root_rows',EXISTS(SELECT FROM r,p0 WHERE p0.version=r.policy_version AND p0.max_minutes>=r.minutes AND p0.valid_until>clock_timestamp() AND r.deadline>clock_timestamp()),
 'manifest_exact',EXISTS(SELECT FROM m,r,i WHERE (m.owner_actor,m.operator_actor,m.run_policy_version)=(i.owner_actor,i.operator_actor,r.policy_version)
   AND snapshot_v1.customer_strategy_manifest_valid(m.envelope,m.total_cap_micro) IS TRUE
   AND encode(sha256(convert_to(m.envelope::text,'UTF8')),'hex')=i.manifest_sha
   AND (m.envelope->'A01'->>'provider',m.envelope->'A01'->>'model')=('openai','gpt-approved-test')),
 'manifest_legacy_policy_column_absent',NOT EXISTS(SELECT FROM pg_attribute WHERE attrelid='snapshot_v1.customer_strategy_manifest'::regclass AND attname='policy_version' AND NOT attisdropped),
 'manifest_actual_run_policy_column_present',EXISTS(SELECT FROM pg_attribute WHERE attrelid='snapshot_v1.customer_strategy_manifest'::regclass AND attname='run_policy_version' AND atttypid='integer'::regtype AND attnotnull AND NOT attisdropped),
 'manifest_actual_run_policy_version_matches',EXISTS(SELECT FROM m,r WHERE m.run_policy_version=r.policy_version),
 'canonical_writer_version_mapping',EXISTS(SELECT FROM pg_proc x WHERE x.oid=to_regprocedure('snapshot_v1.approve_customer_strategy_manifest(text,text,timestamptz,bigint,jsonb)') AND strpos(x.prosrc,'p.actor,r.operator,r.policy_version,l.version,expires,cap,e,now_at')>0 AND strpos(x.prosrc,'v.version<>r.policy_version')>0),
 'manifest_expected_limit_column_present',EXISTS(SELECT FROM pg_attribute WHERE attrelid='snapshot_v1.customer_strategy_manifest'::regclass AND attname='limit_version' AND NOT attisdropped),
 'owner_scope_references_missing_policy_column',EXISTS(SELECT FROM pg_proc x WHERE x.oid=to_regprocedure('current115_metadata_owner_v1.owner_scope(text,text,text,text,text,text,timestamptz)') AND strpos(x.prosrc,'m.policy_version')>0) AND NOT EXISTS(SELECT FROM pg_attribute WHERE attrelid='snapshot_v1.customer_strategy_manifest'::regclass AND attname='policy_version' AND NOT attisdropped),
 'owner_scope_exact_corrected_policy_predicate',EXISTS(SELECT FROM pg_proc x WHERE x.oid=to_regprocedure('current115_metadata_owner_v1.owner_scope(text,text,text,text,text,text,timestamptz)') AND strpos(x.prosrc,'(m.owner_actor,m.operator_actor,m.run_policy_version) IS DISTINCT FROM (principal.actor,run.operator,run.policy_version)')>0 AND strpos(x.prosrc,'l.version<>m.limit_version')>0),
 'owner_scope_references_missing_limit_column',EXISTS(SELECT FROM pg_proc x WHERE x.oid=to_regprocedure('current115_metadata_owner_v1.owner_scope(text,text,text,text,text,text,timestamptz)') AND strpos(x.prosrc,'m.limit_version')>0) AND NOT EXISTS(SELECT FROM pg_attribute WHERE attrelid='snapshot_v1.customer_strategy_manifest'::regclass AND attname='limit_version' AND NOT attisdropped),
 'manifest_unrevoked',NOT EXISTS(SELECT FROM i JOIN snapshot_v1.customer_strategy_manifest_revoked x ON (x.tenant_id,x.subject,x.request_key)=(i.t,i.s,i.k)),
 'policy_version_exact',EXISTS(SELECT FROM p0,r WHERE p0.version=r.policy_version),
 'limit_version_positive',EXISTS(SELECT FROM l,m WHERE l.version=m.limit_version AND l.max_open>0 AND l.max_day>0),
 'queue_running_generation_owner',EXISTS(SELECT FROM j,i WHERE j.state='RUNNING' AND j.generation=1 AND j.lease_owner=i.w AND j.lease_until IS NOT NULL),
 'expiry_all_prior_bounds',EXISTS(SELECT FROM i,r,l,q,p0,m,j WHERE to_timestamp(i.expiry)<=least(r.deadline,l.valid_until,q.expires_at,p0.valid_until,m.expires_at,j.lease_until)),
 'actors_distinct',EXISTS(SELECT FROM i WHERE (SELECT count(DISTINCT actor) FROM unnest(ARRAY[i.s,i.owner_actor,i.operator_actor,i.w,i.reviewer_actor,i.broker_actor]) actor)=6),
 'owner_insert_no_conflict',NOT EXISTS(SELECT FROM i JOIN current115_metadata_owner_v1.owner_decision d ON (d.tenant_id,d.subject,d.request_key)=(i.t,i.s,i.k) OR d.intent_sha=i.intent_sha),
 'record_definer_snapshot_owner',EXISTS(SELECT FROM pg_proc x WHERE x.oid=to_regprocedure('current115_metadata_owner_v1.record_owner_decision(text,text,text,text,text,text,text,text,text,timestamptz)') AND x.prosecdef AND pg_get_userbyid(x.proowner)='snapshot_owner'),
 'owner_scope_invoker_snapshot_owner',EXISTS(SELECT FROM pg_proc x WHERE x.oid=to_regprocedure('current115_metadata_owner_v1.owner_scope(text,text,text,text,text,text,timestamptz)') AND NOT x.prosecdef AND pg_get_userbyid(x.proowner)='snapshot_owner'),
 'queue_forced_rls',EXISTS(SELECT FROM pg_class x WHERE x.oid='snapshot_v1.queue_job'::regclass AND x.relrowsecurity AND x.relforcerowsecurity),
 'queue_owner_select_privilege',has_table_privilege('snapshot_owner','snapshot_v1.queue_job','SELECT'),
 'queue_owner_update_privilege',has_table_privilege('snapshot_owner','snapshot_v1.queue_job','UPDATE'),
 'queue_owner_select_policy',EXISTS(SELECT FROM qpol WHERE polcmd IN('r','*')),
 'queue_owner_update_policy',EXISTS(SELECT FROM qpol WHERE polcmd IN('w','*')),
 'queue_select_policy_mentions_limit_admin',EXISTS(SELECT FROM qpol WHERE polcmd IN('r','*') AND strpos(coalesce(qual,''),'customer_strategy_limit_admin')>0),
 'queue_update_policy_mentions_limit_admin',EXISTS(SELECT FROM qpol WHERE polcmd IN('w','*') AND strpos(coalesce(qual,''),'customer_strategy_limit_admin')>0),
 'scope_remaining_seconds',coalesce((SELECT greatest(-1,least(3600,floor(b.operator_approval_until-extract(epoch FROM clock_timestamp()))::int)) FROM b),-1),
 'lease_remaining_seconds',coalesce((SELECT greatest(-1,least(3600,floor(extract(epoch FROM j.lease_until-clock_timestamp()))::int)) FROM j),-1),
 'requested_remaining_seconds',(SELECT greatest(-1,least(3600,floor(i.expiry-extract(epoch FROM clock_timestamp()))::int)) FROM i))
"""
OWNER_SQL="""
SELECT jsonb_build_object(
 'actual_owner_session',current_database()='smarton' AND current_user='customer_strategy_limit_admin' AND session_user='customer_strategy_limit_admin' AND inet_client_addr() IS NOT NULL,
 'actual_owner_tls',coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false),
 'record_rpc_execute',has_function_privilege(current_user,'current115_metadata_owner_v1.record_owner_decision(text,text,text,text,text,text,text,text,text,timestamptz)','EXECUTE'),
 'record_schema_usage',has_schema_privilege(current_user,'current115_metadata_owner_v1','USAGE'),
 'owner_scope_direct_execute',has_function_privilege(current_user,'current115_metadata_owner_v1.owner_scope(text,text,text,text,text,text,timestamptz)','EXECUTE'),
 'queue_direct_select',has_table_privilege(current_user,'snapshot_v1.queue_job','SELECT'),
 'queue_direct_update',has_table_privilege(current_user,'snapshot_v1.queue_job','UPDATE'))
"""
ROOT_KEYS=frozenset(("root_peer","scope_exact","scope_unrevoked","scope_live","scope_profile_exact","expiry_future","expiry_scope_bounded","expiry_lease_bounded","lease_current","input_shape","stage_key_exact","recovery_gate_catalog_present","recovery_gate_contains_row_lock","policy_principal","owner_membership","run_exact","start_principal","operator_membership","viewer_membership","queue_grant_active","map_exact","run_open_root_rows","manifest_exact","manifest_legacy_policy_column_absent","manifest_actual_run_policy_column_present","manifest_actual_run_policy_version_matches","canonical_writer_version_mapping","manifest_expected_limit_column_present","owner_scope_references_missing_policy_column","owner_scope_exact_corrected_policy_predicate","owner_scope_references_missing_limit_column","manifest_unrevoked","policy_version_exact","limit_version_positive","queue_running_generation_owner","expiry_all_prior_bounds","actors_distinct","owner_insert_no_conflict","record_definer_snapshot_owner","owner_scope_invoker_snapshot_owner","queue_forced_rls","queue_owner_select_privilege","queue_owner_update_privilege","queue_owner_select_policy","queue_owner_update_policy","queue_select_policy_mentions_limit_admin","queue_update_policy_mentions_limit_admin","scope_remaining_seconds","lease_remaining_seconds","requested_remaining_seconds"))
OWNER_KEYS=frozenset(("actual_owner_session","actual_owner_tls","record_rpc_execute","record_schema_usage","owner_scope_direct_execute","queue_direct_select","queue_direct_update"))
TIME_KEYS=frozenset(("scope_remaining_seconds","lease_remaining_seconds","requested_remaining_seconds"))
def safe_result(value,keys):
    # Strict allowlist, never pass through arbitrary fields or SQL errors.
    if type(value) is not dict or set(value)!=keys:return None
    if any(type(v) is not (int if k in TIME_KEYS else bool) or (k in TIME_KEYS and not -1<=v<=3600) for k,v in value.items()):return None
    return value
def root_witness(panel,params):
    try:
        if not (os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_NATIVE_METADATA_UI_DISPOSABLE_ONLY")=="yes"):return None
        with panel.admin_connect("smarton") as c:
            c.execute("SET TRANSACTION READ ONLY")
            c.execute("SET LOCAL statement_timeout = '1200ms'")
            row=c.execute(ROOT_SQL,params).fetchone()
            result=safe_result(row[0],ROOT_KEYS) if row else None
            c.rollback()
            return result
    except Exception:return None
def report_owner_witness(panel,owner_connection,*,approved,scope_digest,intent,authority):
    # Invoked only from already validated legitimate native scope; no new
    # authorization based on this diagnostic, and no decision retry.
    try:
        k=authority.key
        params=(k.tenant,k.subject,intent["request_key"],k.job_id,k.worker_actor,intent["owner_actor"],intent["operator_actor"],
          intent["proposed_metadata_reviewer_actor"],intent["proposed_broker_actor"],intent["manifest_sha"],intent["native_approval_sha"],
          intent["scratch_identity_commitment_sha"],approved["intent_sha"],scope_digest,intent["requested_review_until"],authority.lease_until)
        root=root_witness(panel,params)
    except Exception:root=None
    try:
        owner_connection.execute("SET TRANSACTION READ ONLY")
        owner_connection.execute("SET LOCAL statement_timeout = '500ms'")
        row=owner_connection.execute(OWNER_SQL).fetchone()
        owner=safe_result(row[0],OWNER_KEYS) if row else None
    except Exception:owner=None
    finally:
        # No owner GUC or transaction state survives this diagnostic.
        owner_connection.rollback()
    print(json.dumps({"metadata_owner_readonly_diagnostic":True,"root_canonical_rows":root,"actual_owner_session":owner,
      "definer_rls_row_visibility_proven":False,"recovery_gate_state_proven_by_diagnostic":False,"decision_attempted_by_diagnostic":False,"production":False},sort_keys=True),flush=True)
