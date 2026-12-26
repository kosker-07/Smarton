"""Actual PG16 default-off scoped metadata model; no real identity/approval.

Only synthetic JSON shape input and denied operations. No grants, role
activation, challenge/review/epoch/binding/provider row or credential.
"""
import hashlib,importlib.util,json,os
from pathlib import Path
SCHEMA="current115_metadata_admission_v1"
def sha(v):return hashlib.sha256(v.encode("ascii")).hexdigest()
def synthetic_intent():
    root=Path(__file__).resolve().parents[2]
    path=root/"tests/unit/test_current115_a01_metadata_review_intent.py"
    spec=importlib.util.spec_from_file_location("synthetic_metadata_intent_fixture",path)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    from internal.runtime.current115_a01_metadata_review_intent import prepare_review_intent
    return prepare_review_intent(mod.fixture(),now=mod.NOW).canonical_record.decode("ascii")
def snapshot(sql,admin):
    q="""SELECT encode(sha256(convert_to(jsonb_build_object(
    'functions',(SELECT jsonb_agg(jsonb_build_array(p.oid,p.prosrc,p.proowner,p.proacl,p.proconfig,p.prosecdef,p.provolatile) ORDER BY p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%'),
    'tables',(SELECT jsonb_agg(jsonb_build_array(c.oid,c.relowner,c.relacl,c.relrowsecurity,c.relforcerowsecurity) ORDER BY c.oid) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%'),
    'triggers',(SELECT jsonb_agg(jsonb_build_array(t.oid,t.tgrelid,t.tgfoid,t.tgtype,t.tgenabled,t.tgisinternal,t.tgconstraint,t.tgargs::text,t.tgqual::text) ORDER BY t.oid) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%'),
    'policies',(SELECT jsonb_agg(jsonb_build_array(p.oid,p.polrelid,p.polcmd,p.polroles,p.polpermissive,p.polqual::text,p.polwithcheck::text) ORDER BY p.oid) FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%'),
    'constraints',(SELECT jsonb_agg(jsonb_build_array(co.oid,co.contype,co.conrelid,co.confrelid,co.convalidated,pg_get_constraintdef(co.oid,true)) ORDER BY co.oid) FROM pg_constraint co JOIN pg_class c ON c.oid=co.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') OR n.nspname LIKE 'gm_%'),
    'roles',(SELECT jsonb_agg(jsonb_build_array(a.oid,a.rolname,a.rolcanlogin,a.rolpassword IS NULL,a.rolsuper,a.rolbypassrls,a.rolinherit,a.rolcreaterole,a.rolcreatedb,a.rolreplication,has_database_privilege(a.oid,'smarton','CONNECT'),r.rolconfig) ORDER BY a.oid) FROM pg_authid a JOIN pg_roles r ON r.oid=a.oid),
    'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.roleid,m.member,m.grantor) FROM pg_auth_members m))::text,'UTF8')),'hex')"""
    return sql(admin,q)
def inspect(sql,admin,check,apply_sql,profile,cmd,db):
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
    assert os.getenv("SMARTON_CURRENT115_METADATA_ADMISSION_REVIEW_ONLY")=="yes"
    d=json.loads(cmd("docker","inspect",db))[0]
    check("metadata_admission_network_none",d["HostConfig"]["NetworkMode"]=="none" and not d["HostConfig"]["PortBindings"])
    before=snapshot(sql,admin)
    check("metadata_admission_identity_service_absent_before",sql(admin,"SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL")=="t")
    apply_sql("internal/db/current115_metadata_admission_v1.proposal.sql")
    check("metadata_admission_all_legacy_catalog_unchanged",snapshot(sql,admin)==before)
    check("metadata_admission_default_off",sql(admin,"SELECT "+SCHEMA+".enabled()")=="f")
    check("metadata_admission_no_identity_role_activation",sql(admin,"SELECT to_regrole('customer_strategy_metadata_review_service') IS NULL AND NOT "+SCHEMA+".reviewer_service()")=="t")
    check("metadata_admission_four_forced_rls_tables",sql(admin,"SELECT count(*)=4 AND bool_and(relrowsecurity AND relforcerowsecurity AND pg_get_userbyid(relowner)='snapshot_owner') FROM pg_class WHERE relnamespace='"+SCHEMA+"'::regnamespace AND relkind='r'")=="t")
    check("metadata_admission_four_immutable_triggers",sql(admin,"SELECT count(*)=4 AND bool_and(tgenabled='O' AND tgtype=27) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE c.relnamespace='"+SCHEMA+"'::regnamespace AND NOT t.tgisinternal")=="t")
    check("metadata_admission_db_allocated_epoch_shape",sql(admin,"SELECT attidentity='a' FROM pg_attribute WHERE attrelid='"+SCHEMA+".enrollment'::regclass AND attname='epoch'")=="t")
    sequence=sql(admin,"SELECT pg_get_serial_sequence('"+SCHEMA+".enrollment','epoch')")
    check("metadata_admission_sequence_not_called_initial",sql(admin,"SELECT last_value||'|'||is_called FROM "+sequence)=="1|false")
    check("metadata_admission_explicit_action_durable_shape",sql(admin,"SELECT count(*)=2 AND bool_and(attnotnull) FROM pg_attribute WHERE attrelid='"+SCHEMA+".review_decision'::regclass AND attname IN ('action_sha','action_until') AND NOT attisdropped")=="t")
    check("metadata_admission_no_new_role_function_grants",sql(admin,"SELECT NOT EXISTS(SELECT FROM pg_proc p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE p.pronamespace='"+SCHEMA+"'::regnamespace AND a.grantee<>p.proowner)")=="t")
    raw=synthetic_intent()
    def parse(v):return sql(admin,"SELECT "+SCHEMA+".parse_intent($fixture$"+v+"$fixture$,'"+sha(v)+"') IS NOT NULL")
    check("metadata_admission_actual_sql_pure_intent_shape",parse(raw)=="t")
    doc=json.loads(raw)
    for key,value in (("actual_broker_epoch",1),("broker_binding_present",True),("native_approval_purpose","SMARTON_CURRENT115_NATIVE_PROSPECTIVE_A01_ACCEPT_DISPOSABLE_V1"),("stage","GM"),("payload_bytes","not-allowed"),("proposed_broker_actor",doc["intent"]["worker_actor"])):
        bad=json.loads(raw);bad["intent"][key]=value
        check("metadata_admission_intent_reject_"+key,parse(json.dumps(bad,sort_keys=True,separators=(",",":")))=="f")
    check("metadata_admission_intent_reject_duplicate",parse(raw.replace('"generation":1','"generation":1,"generation":1'))=="f")
    check("metadata_admission_no_actual_owner_decision",sql(admin,"SELECT "+SCHEMA+".owner_current("+SCHEMA+".parse_intent($fixture$"+raw+"$fixture$,'"+sha(raw)+"'),'"+sha(raw)+"')")=="f")
    v=doc["intent"];s,k,j,t,w=(v[x] for x in ("subject","request_key","job_id","tenant_id","worker_actor"))
    nonce="c"*64;policy="d"*64;identity="e"*64;action="f"*64
    opened="SELECT "+SCHEMA+".open_review('"+s+"','"+k+"',$fixture$"+raw+"$fixture$,'"+sha(raw)+"','"+nonce+"','"+policy+"',clock_timestamp()+interval '10 seconds')"
    reviewed="SELECT "+SCHEMA+".approve_verified_review('"+nonce+"','"+sha(raw)+"','"+t+"','"+v["proposed_metadata_reviewer_actor"]+"','"+policy+"','"+action+"',floor(extract(epoch FROM clock_timestamp()))::bigint+10,'"+identity+"',clock_timestamp()+interval '10 seconds')"
    enrolled="SELECT "+SCHEMA+".enroll('"+t+"','"+s+"','"+k+"','"+j+"','"+w+"',1,'"+v["request_sha"]+"') IS NULL"
    check("metadata_admission_operator_default_denied",sql(admin,opened)=="f")
    check("metadata_admission_reviewer_default_denied",sql(admin,reviewed)=="f")
    check("metadata_admission_runtime_default_denied_no_epoch",sql(admin,enrolled)=="t")
    check("metadata_admission_read_challenge_default_denied",sql(admin,"SELECT "+SCHEMA+".read_review_challenge('"+nonce+"') IS NULL")=="t")
    check("metadata_admission_owner_revoke_wrong_session_denied",sql(admin,"SELECT "+SCHEMA+".revoke_metadata('"+s+"','"+k+"')")=="f")
    z=sql(admin,"BEGIN; SET LOCAL smarton.metadata_admit_tenant='wrong'; "+opened+"; "+reviewed+"; "+enrolled+"; SELECT current_setting('smarton.metadata_admit_tenant',true); ROLLBACK")
    check("metadata_admission_denied_transaction_rollback_scope",z.splitlines().count("f")==2 and "t" in z.splitlines() and "wrong" in z.splitlines())
    z=sql(admin,"BEGIN; SET LOCAL ROLE snapshot_owner; SELECT session_user||'|'||current_user; "+enrolled+"; ROLLBACK")
    check("metadata_admission_set_role_not_runtime",admin+"|snapshot_owner" in z.splitlines() and "t" in z.splitlines())
    check("metadata_admission_no_epoch_on_repeat_rollback",sql(admin,enrolled)=="t" and sql(admin,"SELECT last_value||'|'||is_called FROM "+sequence)=="1|false")
    check("metadata_admission_zero_all_new_old_provider_rows",sql(admin,"SELECT (SELECT count(*) FROM "+SCHEMA+".review_challenge)+(SELECT count(*) FROM "+SCHEMA+".review_decision)+(SELECT count(*) FROM "+SCHEMA+".enrollment)+(SELECT count(*) FROM "+SCHEMA+".revoked)+(SELECT count(*) FROM snapshot_v1.manifest_broker_binding)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0")
    check("metadata_admission_final_all_legacy_catalog_unchanged",snapshot(sql,admin)==before)
    print(json.dumps({"current115_new_metadata_allocator_review_only":True,"actual_pg":16,"identity_service_activated":False,"reviewer_decision":0,"allocated_epoch":None,"enrollment":0,"legacy_binding":0,"provider_calls":0,"production":False},sort_keys=True),flush=True)
