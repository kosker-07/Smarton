"""Actual stopped current115 local-peer gate negatives, no positive binding.

Root-approved disposable review only. Temporarily grants ONLY new wrapper
functions to exact existing roles (passwordless, Unix peer, network none),
never old callbacks. Restores new ACL and CONNECT in finally. Negative-only
operator record cannot authorize any actual native request or wire.
"""
import fcntl,hashlib,json,os,stat,tempfile,time
from pathlib import Path
ROLES=("role_attempt_runtime","production_usage_reviewer")
SCHEMA="current115_a01_review_v1"
WIRE=SCHEMA+".wire_step(text,text,text,text,text,bigint,bigint,bytea,text,text,text)"
OBSERVE=SCHEMA+".observe(text,text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,text,bigint,bigint,bigint)"
CONFIRM=SCHEMA+".confirm(text,text,text,text,text,text,text,text,text,text,bigint,bigint,bigint)"
PURPOSE="SMARTON_CURRENT115_A01_WRAPPER_NEGATIVE_PROBE_ONLY_V1"
PLAN="e7af213ff0d9f08c307894823d2347a206c26b5ab932fab58b50f56b9e562b58"
SQL_BLOB="b67209b3e8caba5a709c65d75ecca40d75a82ed5"
def sha(b):return hashlib.sha256(b).hexdigest()
def check_fd(fd,expected,record):
    a=os.fstat(fd);assert os.geteuid()==0 and fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY
    assert stat.S_ISREG(a.st_mode) and (a.st_uid,a.st_gid,a.st_nlink,stat.S_IMODE(a.st_mode))==(0,0,1,0o400) and 0<a.st_size<8192
    raw=os.pread(fd,8192,0);b=os.fstat(fd)
    ident=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    assert ident(a)==ident(b) and len(raw)==a.st_size and sha(raw)==expected and json.loads(raw)==record
    assert record["purpose"]==PURPOSE and record["native_request"] is None and record["binding"] is False and int(time.time())<record["expires"]
def inspect(sql,hba,admin,check,profile,cmd,db,root):
    assert os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
    assert os.getenv("SMARTON_CURRENT115_A01_WRAPPER_NEGATIVE_PROBE_ONLY")=="yes"
    d=json.loads(cmd("docker","inspect",db))[0]
    check("a01_gate_negative_exact_container_no_network_or_ports",d["HostConfig"]["NetworkMode"]=="none" and not d["HostConfig"]["PortBindings"] and db.startswith("prospective-install-"))
    raw=(root/"internal/db/current115_a01_review_wrapper_v1.proposal.sql").read_bytes()
    check("a01_gate_negative_exact_reviewed_wrapper_blob",hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==SQL_BLOB)
    check("a01_gate_negative_independent_archive_plan",profile.core.PLAN_SHA==PLAN)
    profile_schema="smarton_openai_a14_corrected_dormant_prospective_boundary"
    identity=json.loads(sql(admin,"SELECT json_build_array(current_database(),current_user,session_user,inet_client_addr() IS NULL,current_setting('listen_addresses'),system_identifier::text) FROM pg_control_system()"))
    check("a01_gate_negative_actual_admin_local_peer",identity[:5]==["smarton",admin,admin,True,""])
    marker=json.loads(sql(admin,"SELECT json_build_array(scope,system_identifier,plan_sha256) FROM "+profile_schema+".marker"))
    journal=json.loads(sql(admin,"SELECT json_build_array(count(*),encode(sha256(convert_to(string_agg(ordinal::text||'|'||event||'|'||phase||'|'||actor||'|'||source_sha256||'|'||catalog_sha256,E'\\n' ORDER BY ordinal,event),'UTF8')),'hex')) FROM "+profile_schema+".journal"))
    check("a01_gate_negative_actual_marker_journal",marker==["SMARTON_FRESH_OPENAI_A14_CORRECTED_DORMANT_STRATEGY_GA4_SCHEMA_REVIEW_V1",identity[5],PLAN] and journal[0]==230)
    before=sql(admin,"SELECT coalesce(json_object_agg(sig,v),'{}')::text FROM (SELECT p.oid::regprocedure::text sig,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl) v FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace) q")
    scope_before=sql(admin,"SELECT count(*) FROM current115_a01_review_v1.binding")
    check("a01_gate_negative_binding_empty",scope_before=="0")
    roleq="SELECT count(*)=2 FROM pg_authid WHERE rolname IN ('role_attempt_runtime','production_usage_reviewer') AND rolcanlogin AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')"
    check("a01_gate_negative_roles_initially_dormant",sql(admin,roleq)=="t")
    record=dict(purpose=PURPOSE,cluster=identity[5],plan=PLAN,journal=journal[1],container=d["Id"],wrapper_blob=SQL_BLOB,roles=list(ROLES),native_request=None,binding=False,expires=int(time.time())+300)
    with tempfile.TemporaryDirectory(prefix="smarton-a01-negative-approval-") as directory:
        path=Path(directory)/"approval.json";data=json.dumps(record,sort_keys=True,separators=(",",":")).encode()
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
        try:assert os.write(fd,data)==len(data);os.fsync(fd)
        finally:os.close(fd)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            check_fd(fd,sha(data),record)
            check("a01_gate_negative_protected_scope_approval",True)
            # Only new wrapper ACL, never original private callback grants.
            sql(admin,"GRANT CONNECT ON DATABASE smarton TO role_attempt_runtime,production_usage_reviewer; GRANT USAGE ON SCHEMA "+SCHEMA+" TO role_attempt_runtime,production_usage_reviewer; GRANT EXECUTE ON FUNCTION "+WIRE+","+OBSERVE+" TO role_attempt_runtime; GRANT EXECUTE ON FUNCTION "+CONFIRM+" TO production_usage_reviewer")
            try:
                check("a01_gate_negative_original_functions_unchanged_after_new_grants",sql(admin,"SELECT coalesce(json_object_agg(sig,v),'{}')::text FROM (SELECT p.oid::regprocedure::text sig,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl) v FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace) q")==before)
                for role,expected in ((ROLES[0],2),(ROLES[1],1)):
                    check_fd(fd,sha(data),record)
                    check("a01_gate_negative_exact_new_acl_"+role,sql(admin,"SELECT count(*)="+str(expected)+" FROM pg_proc p WHERE p.pronamespace='"+SCHEMA+"'::regnamespace AND has_function_privilege('"+role+"',p.oid,'EXECUTE')")=="t")
                    hba(role)
                    check("a01_gate_negative_actual_nested_session_login_"+role,sql(role,"SELECT current_user||'|'||session_user||'|'||(inet_client_addr() IS NULL)::text")==role+"|"+role+"|true")
                    q="SELECT current_setting('log_parameter_max_length')||'|'||current_setting('log_parameter_max_length_on_error')"
                    check("a01_gate_negative_zero_parameter_logging_"+role,sql(role,q)=="0|0")
                    dummy="'fixture-tenant','fixture-subject','"+"a"*48+"','fixture-worker',1,1,decode('"+("cd"*32)+"','hex'),'"+("b"*64)+"','"+("c"*64)+"','gpt-approved-test'"
                    base="BEGIN; SELECT set_config('smarton.tenant','fixture-tenant',true); SELECT set_config('smarton.attempt_worker','fixture-worker',true); "
                    end="; SELECT 'CLEAN='||(nullif(current_setting('smarton.current115_a01_tenant',true),'') IS NULL AND nullif(current_setting('smarton.current115_a01_subject',true),'') IS NULL AND nullif(current_setting('smarton.current115_a01_job',true),'') IS NULL)::text; ROLLBACK"
                    def denied(label,expression,start=base):
                        z=sql(role,start+"SELECT 'GATE='||("+expression+")::text"+end)
                        check("a01_gate_negative_"+label,"GATE=false" in z.splitlines() and "CLEAN=true" in z.splitlines())
                    if role==ROLES[0]:
                        for op in ("consume","consumed_current","arm","admit","current","unknown","other"):
                            denied("actual_runtime_empty_binding_"+op,SCHEMA+".wire_step('"+op+"',"+dummy+")")
                        denied("actual_runtime_null_op",SCHEMA+".wire_step(NULL,"+dummy+")")
                        for val,name in (("fixture-tenant","wrong_tenant"),("fixture-worker","wrong_worker"),("gpt-approved-test","wrong_model")):
                            denied("actual_runtime_"+name,SCHEMA+".wire_step('arm',"+dummy.replace("'"+val+"'","'wrong'")+")")
                        denied("actual_runtime_null_scope",SCHEMA+".wire_step('arm',"+dummy.replace("'fixture-subject'","NULL")+")")
                        denied("actual_runtime_observe_empty_binding",SCHEMA+".observe("+dummy+",'"+("d"*64)+"','"+("e"*64)+"','"+("f"*64)+"','"+("a"*64)+"',10,5,15)")
                        z=sql(role,base+"SELECT set_config('smarton.current115_a01_tenant','spoofed',true); SELECT 'GATE='||"+SCHEMA+".wire_step('arm',"+dummy+")::text; SELECT 'SPOOF_UNCHANGED='||(current_setting('smarton.current115_a01_tenant',true)='spoofed')::text; ROLLBACK")
                        check("a01_gate_negative_preset_wrapper_guc_denied_and_not_used","GATE=false" in z.splitlines() and "SPOOF_UNCHANGED=true" in z.splitlines())
                        sql(role,"SELECT snapshot_v1.broker_consume_launch('t','s','j','w',1,1,decode('00','hex'))",ok=False)
                        check("a01_gate_negative_runtime_original_private_callback_denied",True)
                    else:
                        conf="'fixture-tenant','fixture-subject','"+"a"*48+"','"+("b"*64)+"','"+("c"*64)+"','"+("d"*64)+"','"+("e"*64)+"','"+("f"*64)+"','"+("a"*64)+"','"+("b"*64)+"',10,5,15"
                        denied("actual_reviewer_empty_binding",SCHEMA+".confirm("+conf+")")
                        denied("actual_reviewer_wrong_tenant",SCHEMA+".confirm("+conf.replace("'fixture-tenant'","'wrong'")+")")
                        denied("actual_reviewer_null_scope",SCHEMA+".confirm("+conf.replace("'fixture-subject'","NULL")+")")
                        sql(role,"SELECT snapshot_v1.confirm_managed_a01_response("+conf+")",ok=False)
                        check("a01_gate_negative_reviewer_original_private_callback_denied",True)
                    sql(role,"SELECT * FROM "+SCHEMA+".binding",ok=False);check("a01_gate_negative_no_raw_binding_acl_"+role,True)
                    sql(role,"SELECT "+SCHEMA+".scope_clean()",ok=False);check("a01_gate_negative_no_generic_helper_acl_"+role,True)
                    hba(admin)
                check_fd(fd,sha(data),record)
                check("a01_gate_negative_zero_binding_dispatch_attempt_usage",sql(admin,"SELECT (SELECT count(*) FROM current115_a01_review_v1.binding)+(SELECT count(*) FROM current115_a01_review_v1.revoked)+(SELECT count(*) FROM snapshot_v1.role_attempt)+(SELECT count(*) FROM snapshot_v1.production_dispatch)+(SELECT count(*) FROM snapshot_v1.production_usage_receipt)+(SELECT count(*) FROM snapshot_v1.manifest_broker_consumed)+(SELECT count(*) FROM snapshot_v1.manifest_broker_wire_admission)")=="0")
            finally:
                hba(admin)
                sql(admin,"REVOKE EXECUTE ON FUNCTION "+WIRE+","+OBSERVE+" FROM role_attempt_runtime; REVOKE EXECUTE ON FUNCTION "+CONFIRM+" FROM production_usage_reviewer; REVOKE USAGE ON SCHEMA "+SCHEMA+" FROM role_attempt_runtime,production_usage_reviewer; REVOKE CONNECT ON DATABASE smarton FROM role_attempt_runtime,production_usage_reviewer")
                check("a01_gate_negative_exact_worker_reviewer_retired",sql(admin,roleq)=="t")
                check("a01_gate_negative_new_wrapper_owner_only_restored",sql(admin,"SELECT count(*)=9 AND bool_and(NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)) FROM pg_proc p WHERE p.pronamespace='"+SCHEMA+"'::regnamespace")=="t")
                check("a01_gate_negative_prior_catalog_unchanged_after_retire",sql(admin,"SELECT coalesce(json_object_agg(sig,v),'{}')::text FROM (SELECT p.oid::regprocedure::text sig,json_build_array(encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),p.proowner,p.prosecdef,p.provolatile,p.proconfig,p.proacl) v FROM pg_proc p WHERE p.pronamespace='snapshot_v1'::regnamespace) q")==before)
        finally:os.close(fd)
    print("CURRENT115_A01_GATE_NEGATIVE_RESULT actual_runtime_peer=true actual_reviewer_peer=true new_grants_retired=true old_acl_unchanged=true actual_binding=false provider_calls=0 production=false positive=false",flush=True)
