"""Fresh isolated PG16, real kernel peer role and journal restart tests."""
from copy import deepcopy
import json,os,secrets,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from deploy.smarton import customer_strategy_openai_a14_corrected_dormant_install_review as profile
m=profile.core
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
CHECKS=[]
def check(name,condition):
    if name in CHECKS or not condition:raise AssertionError(name)
    CHECKS.append(name)
def cmd(*args,data=None,ok=True,timeout=240,expected_reason=None):
    r=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
    if (r.returncode==0)!=ok:
        # Fixture-only bounded operator reasons; never print input or argv.
        for line in r.stderr.decode(errors="replace").splitlines():
            if line.startswith(( "OPENAI_FAULT_DIAGNOSTIC ","OPENAI_PHASE_HOLD ","OPENAI_DIAGNOSTIC ","SMARTon prospective OpenAI A14 corrected dormant schema operator rejected","SMARTon prospective schema operator rejected")):
                print(line,flush=True)
        raise AssertionError("fixture command outcome "+str(args[:2])+" exit "+str(r.returncode))
    if expected_reason is not None and expected_reason not in r.stderr:raise AssertionError("wrong negative reason")
    return r.stdout
def main():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("GITHUB_REPOSITORY")=="kosker-07/Smarton"
    assert len(sys.argv)==2
    image=sys.argv[1];suffix=secrets.token_hex(5);db="prospective-install-"+suffix;volume=db+"-data";sock=db+"-socket"
    creds={"version":1,"clusterNonce":secrets.token_hex(32),"passwords":{r:secrets.token_hex(32) for r in m.CREDENTIAL_ROLES}}
    encode=lambda v:json.dumps(v,separators=(",",":")).encode()
    try:
        root_image_uid=cmd("docker","run","--rm","--network","none","--entrypoint","id",PG,"-u","postgres")
        check("actual_pinned_postgres_uid",root_image_uid.strip()==b"70")
        for v in (volume,sock):cmd("docker","volume","create",v)
        cmd("docker","run","-d","--name",db,"--network","none","-v",volume+":/var/lib/postgresql/data","-v",sock+":/var/run/postgresql",
            "-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","POSTGRES_USER=smarton_admin","-e","POSTGRES_DB=smarton",
            "-e","POSTGRES_PASSWORD="+secrets.token_hex(32),PG,"-c","listen_addresses=","-c","password_encryption=scram-sha-256",
            "-c","log_statement=none","-c","log_min_error_statement=panic","-c","log_parameter_max_length=0","-c","log_parameter_max_length_on_error=0")
        def wait_process():
            for _ in range(150):
                p=subprocess.run(["docker","exec",db,"sh","-ec",'test "$(cat /proc/1/comm)" = postgres && pg_isready -h /var/run/postgresql -U smarton_admin -d smarton >/dev/null'],capture_output=True,timeout=5)
                if not p.returncode:return
                time.sleep(.2)
            raise AssertionError("fresh local postgres readiness")
        wait_process()
        info=json.loads(cmd("docker","inspect",db))[0]
        check("actual_database_network_none_no_ports",info["HostConfig"]["NetworkMode"]=="none" and not info["HostConfig"]["PortBindings"])
        def sql(actor,query,ok=True):
            return cmd("docker","exec","-u","postgres",db,"psql","-XAtw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U",actor,"-c",query,ok=ok).decode().strip()
        def hba(actor):
            h=f"local smarton {actor} peer map=prospective_schema\nlocal all all reject\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n"
            ident=f"prospective_schema postgres {actor}\n"
            for name,text in (("pg_hba.conf",h),("pg_ident.conf",ident)):
                cmd("docker","exec","-i","-u","postgres",db,"sh","-ec",'cat > "$PGDATA/'+name+'"',data=text.encode())
            cmd("docker","exec","-u","postgres",db,"pg_ctl","reload","-D","/var/lib/postgresql/data/pgdata")
            for _ in range(80):
                p=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtw","-h","/var/run/postgresql","-d","smarton","-U",actor,"-c","SELECT current_user"],capture_output=True,timeout=5)
                if p.returncode==0 and p.stdout.decode().strip()==actor:break
                time.sleep(.1)
            else:raise AssertionError("single local peer transition")
            wrong=m.OWNER if actor==m.ADMIN else m.ADMIN
            sql(wrong,"SELECT 1",ok=False)
        def invoke(phase,value=creds,ok=True,user="70:70",base_profile=False,prior_profile=False,late_profile=False,v4_profile=False,metadata_profile=False,a02_profile=False,v8_profile=False,a14_profile=False,old115=False,fault=False):
            args=["docker","run","--rm","-i","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
                "--user",user,"-v",sock+":/var/run/postgresql","-v",str(ROOT)+":/review:ro",
                "-e",("SMARTON_OPENAI_A14_COMPOSED_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1" if a14_profile else "SMARTON_OPENAI_V8_COMPOSED_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1" if v8_profile else "SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1" if base_profile else ("SMARTON_OPENAI_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1" if prior_profile else ("SMARTON_OPENAI_LATE_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1" if late_profile else ("SMARTON_OPENAI_V4_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1" if v4_profile else ("SMARTON_OPENAI_METADATA_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1" if metadata_profile else ("SMARTON_OPENAI_A02_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1" if a02_profile else "SMARTON_OPENAI_A14_CORRECTED_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1")))))),"-e","SMARTON_OPENAI_SCHEMA_DIAGNOSTIC_FIXTURE_ONLY=yes","--entrypoint","/usr/bin/python3"]
            if old115 or a14_profile:args+=["-v",str(ROOT/profile.HISTORICAL_ROUTE)+":/review/"+profile.ROUTE_PATH+":ro"]
            if old115:
                args[args.index("SMARTON_OPENAI_A14_CORRECTED_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1")]="SMARTON_OPENAI_A14_RESPONSE_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1"
            if fault:args+=["-e","GITHUB_ACTIONS=true","-e","SMARTON_A14_CORRECTED_DORMANT_INSTALL_FAULT_FIXTURE_ONLY=yes","-e","SMARTON_A14_CORRECTED_DORMANT_INSTALL_FAULT_TARGET="+fault]
            args+=[image,"-I",("/review/tests/deploy/customer_strategy_openai_a14_corrected_dormant_install_fault.py" if fault else ("/review/deploy/smarton/customer_strategy_openai_a14_response_dormant_install_review.py" if old115 else "/review/deploy/smarton/customer_strategy_openai_a14_composed_dormant_install_review.py" if a14_profile else "/review/deploy/smarton/customer_strategy_openai_v8_composed_dormant_install_review.py" if v8_profile else "/review/deploy/smarton/customer_strategy_ga4_install_review.py" if base_profile else ("/review/deploy/smarton/customer_strategy_openai_install_review.py" if prior_profile else ("/review/deploy/smarton/customer_strategy_openai_late_install_review.py" if late_profile else ("/review/deploy/smarton/customer_strategy_openai_v4_install_review.py" if v4_profile else ("/review/deploy/smarton/customer_strategy_openai_metadata_install_review.py" if metadata_profile else ("/review/deploy/smarton/customer_strategy_openai_a02_dormant_install_review.py" if a02_profile else "/review/deploy/smarton/customer_strategy_openai_a14_corrected_dormant_install_review.py"))))))),phase]
            out=cmd(*args,data=encode(value),ok=ok,expected_reason=b"fresh database owner" if old115 else None)
            return json.loads(out) if ok else None
        hba(m.ADMIN)
        invoke("bootstrap",ok=False,user="0:0");check("actual_wrong_os_uid_denied",True)
        bad=deepcopy(creds);bad["passwords"][next(iter(m.CREDENTIAL_ROLES))]=bad["clusterNonce"]
        invoke("bootstrap",bad,ok=False);check("actual_duplicate_nonce_credential_denied",True)
        first=invoke("bootstrap");check("fresh_bootstrap_phase",first["completed"]==1 and first["next"]=="canonical-018" and not first["production"])
        check("bootstrap_idempotent_exact",invoke("bootstrap")["alreadyComplete"] is True)
        bad=deepcopy(creds);bad["clusterNonce"]=secrets.token_hex(32);invoke("bootstrap",bad,ok=False);check("wrong_cluster_nonce_denied",True)
        hba(m.OWNER);invoke("verify-024-owner",ok=False);check("out_of_order_group_denied",True)
        f=invoke("canonical-018",fault="canonical");check("actual_a02_dormant_canonical_commit_interrupt",f["rollbackOrDurableIntentVerified"])
        cmd("docker","restart",db);wait_process();hba(m.OWNER)
        x=invoke("canonical-018")
        check("actual_alternate_canonical_018",x["completed"]==2 and x["next"]=="canonical-019")
        cmd("docker","restart",db);wait_process();hba(m.OWNER)
        check("actual_alternate_restart_group_idempotent",invoke("canonical-018")["alreadyComplete"] is True)
        phase=x["next"]
        while phase is not None:
            step=next(s for s in m.STEPS if s.name==phase);hba(step.actor)
            print("GROUP_START "+phase,flush=True)
            try:
                if phase=="proposal-gm_commitment_enrollment_v1":
                    for target in ("a14-response",):
                        f=invoke(phase,fault=target);check("actual_a02_dormant_sql_rollback_"+target,f["rollbackOrDurableIntentVerified"])
                        cmd("docker","restart",db);wait_process();hba(step.actor)
                x=invoke(phase)
            except Exception:
                print("OPENAI_ACTUAL_PREFIX "+sql(step.actor,"SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal WHERE event='complete'"),flush=True)
                if step.actor==m.ADMIN:
                    for g in profile.GUARDS:
                        try:value=sql(m.ADMIN,"SELECT "+g)
                        except Exception:value="query failed"
                        print("OPENAI_GUARD_PROBE "+g+"="+value,flush=True)
                raise
            check("actual_group_"+phase,x["completed"]>0 and not x["production"])
            check("group_replay_"+phase,invoke(phase)["alreadyComplete"] is True)
            phase=x["next"]
        hba(m.ADMIN)
        check("all_phases_exact_journal",sql(m.ADMIN,"SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal")==str(len(m.STEPS)*2))
        check("canonical_23_history",sql(m.ADMIN,"SELECT count(*) FROM snapshot_v1.schema_migrations")=="23")
        check("reader_19_and_only_reader_network_role_credentials",sql(m.ADMIN,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
        check("distinct_alternate_marker_no_base_marker",sql(m.ADMIN,"SELECT to_regnamespace('smarton_openai_a14_corrected_dormant_prospective_boundary') IS NOT NULL AND to_regnamespace('smarton_openai_a13_dormant_prospective_boundary') IS NULL AND to_regnamespace('smarton_openai_a02_dormant_prospective_boundary') IS NULL AND to_regnamespace('smarton_prospective_boundary') IS NULL AND to_regnamespace('smarton_openai_prospective_boundary') IS NULL AND to_regnamespace('smarton_openai_late_prospective_boundary') IS NULL AND to_regnamespace('smarton_openai_v4_prospective_boundary') IS NULL AND to_regnamespace('smarton_openai_metadata_prospective_boundary') IS NULL")=="t")
        invoke("bootstrap",ok=False,old115=True);check("actual_prior_115_profile_adoption_denied",True)
        check("actual_no_historical_115_marker",sql(m.ADMIN,"SELECT to_regnamespace('smarton_openai_a14_response_dormant_prospective_boundary') IS NULL")=="t")
        invoke("bootstrap",ok=False,a14_profile=True);check("actual_prior_114_profile_adoption_denied",True)
        invoke("bootstrap",ok=False,v8_profile=True);check("actual_prior_108_profile_adoption_denied",True)
        invoke("bootstrap",ok=False,a02_profile=True);check("actual_prior_95_profile_adoption_denied",True)
        invoke("bootstrap",ok=False,base_profile=True);check("actual_original_base_profile_adoption_denied",True)
        invoke("bootstrap",ok=False,prior_profile=True);check("actual_prior_86_profile_adoption_denied",True)
        invoke("bootstrap",ok=False,late_profile=True);check("actual_prior_87_profile_adoption_denied",True)
        invoke("bootstrap",ok=False,v4_profile=True);check("actual_prior_89_profile_adoption_denied",True)
        invoke("bootstrap",ok=False,metadata_profile=True);check("actual_prior_92_profile_adoption_denied",True)
        check("actual_all_new_openai_authorities_dormant",sql(m.ADMIN,"SELECT count(*) FROM pg_authid WHERE rolname IN ("+",".join("'"+r+"'" for r in sorted(profile.NEW_ROLES))+") AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')")==str(len(profile.NEW_ROLES)))
        check("actual_all_openai_terminal_catalog_guards",sql(m.ADMIN,"SELECT "+" AND ".join(profile.GUARDS))=="t")
        check("actual_exact_new_A02_current_body",sql(m.ADMIN,"SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.manifest_a02_runtime_current(text,text,text,text,bigint,text)')")==profile.A02_V4)
        check("actual_V4_A02_current_pin",sql(m.ADMIN,"SELECT strpos(prosrc,'"+profile.A02_V4+"')>0 AND strpos(prosrc,'"+profile.OLD_A02+"')=0 FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)')")=="t")
        for sig,(digest,_,_,_) in sorted(profile.ROUTE_PINS.items()):
            check("actual_corrected_route_pin_"+sig,sql(m.ADMIN,"SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('"+sig+"')")==digest)
        check("actual_corrected_route_no_identity_execute",sql(m.ADMIN,"SELECT NOT has_function_privilege('role_attempt_runtime','snapshot_v1.manifest_transport_identity(text,text,text)','EXECUTE')")=="t")
        check("actual_corrected_route_journal_pin",sql(m.ADMIN,"SELECT source_sha256 FROM "+m.SCHEMA+".journal WHERE phase='proposal-customer_strategy_manifest_openai_a14_dispatch_route' AND event='complete'")==profile.ROUTE_SHA256)
        check("actual_exact_A14_route_helper",sql(m.ADMIN,"SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.managed_rpc_stage_current(text,text,text,text,bigint,text,text)')")==profile.HELPER_A14)
        check("actual_no_V3_phase",sql(m.ADMIN,"SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal WHERE phase='proposal-managed_openai_four_attempt_worker_current_v3'")=="0")
        check("actual_GM_raw_and_stage_launch_empty",sql(m.ADMIN,"SELECT (SELECT count(*) FROM gm_raw_openai_purpose_v1.enrollment)+(SELECT count(*) FROM gm_raw_openai_purpose_v1.decision)+(SELECT count(*) FROM snapshot_v1.manifest_stage_launch_approval)+(SELECT count(*) FROM snapshot_v1.manifest_stage_launch_observed)")=="0")
        check("actual_empty_stage_broker_and_GM_materialization",sql(m.ADMIN,"SELECT "+"+".join("(SELECT count(*) FROM "+r+")" for r in profile.GM_TABLES+profile.BROKER_TABLES))=="0")
        check("actual_stage_broker_consume_stays_private",sql(m.ADMIN,"SELECT NOT has_function_privilege('role_attempt_runtime','"+profile.CONSUME+"','EXECUTE') AND NOT has_function_privilege('customer_strategy_stage_transport_broker','"+profile.CONSUME+"','EXECUTE')")=="t")
        check("actual_exact_stage_broker_grants",sql(m.ADMIN,"SELECT "+" AND ".join("has_function_privilege('customer_strategy_stage_transport_broker','"+sig+"','EXECUTE')" for sig in profile.BROKER_RPCS))=="t")
        check("actual_GM_durable_projector_only",sql(m.ADMIN,"SELECT has_function_privilege('gm_plan_projector','"+profile.GM_RECORD+"','EXECUTE') AND NOT has_function_privilege('gm_openai_storage_reader','"+profile.GM_RECORD+"','EXECUTE')")=="t")
        for role in sorted(profile.EXTRA_ROLES):
            sql(role,"SELECT 1",ok=False);check("actual_peer_denied_"+role,True)
        check("actual_empty_stage_wire_response",sql(m.ADMIN,"SELECT "+"+".join("(SELECT count(*) FROM "+r+")" for r in profile.WIRE_TABLES))=="0")
        check("actual_private_wire_receipt_callbacks",sql(m.ADMIN,"SELECT "+" AND ".join("NOT has_function_privilege('role_attempt_runtime','"+sig+"','EXECUTE') AND NOT has_function_privilege('production_usage_reviewer','"+sig+"','EXECUTE')" for sig in profile.WIRE_PRIVATE))=="t")
        check("actual_default_private_wire_profile_excluded",sql(m.ADMIN,"SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal WHERE phase='proposal-customer_strategy_manifest_openai_a02_stage_wire_private_grants'")=="0")
        check("actual_routed_runtime_pin",sql(m.ADMIN,"SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.manifest_a02_runtime_pins()')")==profile.ROUTED_RUNTIME_PINS)
        check("actual_A13_prior_exact_route_pin",sql(m.ADMIN,"SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.manifest_a13_runtime_pins()')")==profile.A13_V8_PINS)
        sql("role_attempt_runtime","SELECT 1",ok=False);check("actual_worker_peer_denied_default",True)
        check("actual_worker_no_password_or_connect",sql(m.ADMIN,"SELECT rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT') FROM pg_authid WHERE rolname='role_attempt_runtime'")=="t")
        out=cmd("docker","run","--rm","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user","70:70","-v",str(ROOT)+":/review:ro","--entrypoint","/usr/bin/python3",image,"-I","-c","import sys,os;sys.path.insert(0,'/review');from internal.runtime import managed_openai_four_late_v9_a14_claim_worker_rpc as w;assert os.geteuid()!=0 and not os.environ.get('SMARTON_ATTEMPT_RPC_ENABLE');raise SystemExit(w.main())",ok=False)
        check("actual_review_worker_default_off",b"worker RPC: HOLD" in out)
        check("actual_A13_route_exact_pin",sql(m.ADMIN,"SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.manifest_a13_runtime_pins()')")==profile.A13_V8_PINS)
        check("actual_current_108_profile_exact_new_response",sql(m.ADMIN,"SELECT to_regprocedure('snapshot_v1.managed_a13_response_prereqs()') IS NOT NULL AND snapshot_v1.managed_a13_response_prereqs()")=="t")
        check("actual_new_gm_scoped_rows_empty",sql(m.ADMIN,"SELECT "+"+".join("(SELECT count(*) FROM "+r+")" for r in profile.GM_TABLES))=="0")
        check("actual_no_gm_claim_callback_grants",sql(m.ADMIN,"SELECT NOT has_function_privilege('gm_hold_writer','gm_openai_claim_only_v1.open_claim(text,text,text,bigint,text)','EXECUTE') AND NOT has_function_privilege('gm_openai_claim_reviewer','gm_openai_claim_only_v1.decide(text,text,text)','EXECUTE') AND NOT has_function_privilege('gm_plan_projector','gm_openai_payload_custody_v1.record_exact(text,text,bigint,bigint,bigint,bigint,bigint,integer)','EXECUTE')")=="t")
        check("actual_new_GM_hard_stop",sql(m.ADMIN,"SELECT count(*) FROM pg_trigger WHERE tgname IN ('zz_gm_openai_grant_stopped','zz_gm_openai_dispatch_stopped','zz_gm_openai_deepseek_stopped') AND tgenabled='O'")=="3")
        check("actual_A14_late_selected",sql(m.ADMIN,"SELECT to_regprocedure('snapshot_v1.approve_manifest_a14_late_plan(text,text,text,jsonb,jsonb)') IS NOT NULL")=="t")
        check("actual_A14_dormant_tables",sql(m.ADMIN,"SELECT "+"+".join("(SELECT count(*) FROM "+r+")" for r in profile.A14_TABLES))=="0")
        check("actual_A14_response_dormant_guard",sql(m.ADMIN,"SELECT snapshot_v1.managed_a14_response_prereqs()")=="t")
        check("actual_A14_private_callbacks",sql(m.ADMIN,"SELECT "+" AND ".join("NOT has_function_privilege('role_attempt_runtime','"+sig+"','EXECUTE') AND NOT has_function_privilege('production_usage_reviewer','"+sig+"','EXECUTE')" for sig in profile.A14_PRIVATE))=="t")
        check("actual_A14_private_grant_phase_excluded",sql(m.ADMIN,"SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal WHERE phase='proposal-customer_strategy_manifest_openai_a14_stage_wire_private_grants'")=="0")
        check("actual_incompatible_workers_hold",all(h!=profile.HELPER_A14 for w in (profile.prior.worker,__import__('internal.runtime.managed_openai_four_late_v9_a14_claim_worker_rpc',fromlist=['x'])) for stage in ('A01','A02','A13','A14') for sig,h,_,_,_ in w.pin_specs(stage) if sig==profile.helper))

        check("actual_A13_no_private_grant_phase",sql(m.ADMIN,"SELECT count(*) FROM smarton_openai_a14_corrected_dormant_prospective_boundary.journal WHERE phase IN ('proposal-customer_strategy_manifest_openai_a13_stage_wire_private_grants','proposal-customer_strategy_manifest_openai_a13_response_review')")=="0")
        check("actual_dormant_six_GA4_and_split_writers",sql(m.ADMIN,"""SELECT count(*) FROM pg_authid WHERE rolname IN ('ga4_core_preflight_reader','ga4_core_consent_reviewer','ga4_core_consent_operator','ga4_core_execution_source','ga4_core_execution_audit','ga4_observation_writer','vault_writer','deepseek_vault_writer') AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')""")=="8")
        sql("snapshot_reader","SELECT 1",ok=False);check("reader_peer_not_migration_admin",True)
        check("admin_no_tcp_listener",sql(m.ADMIN,"SHOW listen_addresses")=="")
        check("no_customer_or_provider_dispatch",sql(m.ADMIN,"SELECT (SELECT count(*) FROM snapshot_v1.customer_session)||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)||'|'||(SELECT count(*) FROM snapshot_v1.ga4_core_execution_run)")=="0|0|0")
        # Replaying the final group must detect terminal catalog drift.
        last=next(s.name for i,s in reversed(list(enumerate(m.STEPS))) if s.actor==m.ADMIN and m.STEPS[i-1].actor!=m.ADMIN)
        sql(m.ADMIN,"GRANT CONNECT ON DATABASE smarton TO ga4_core_execution_source")
        invoke(last,ok=False);check("actual_terminal_catalog_drift_denied",True)
        sql(m.ADMIN,"REVOKE CONNECT ON DATABASE smarton FROM ga4_core_execution_source")
        cmd("docker","restart",db);wait_process();hba(m.ADMIN)
        check("terminal_restart_idempotent",invoke(last)["alreadyComplete"] is True)
        bad=deepcopy(creds);bad["passwords"]["snapshot_reader"]=secrets.token_hex(32)
        invoke(last,bad,ok=False);check("terminal_credential_commitment_drift_denied",True)
        if os.environ.get("SMARTON_FOUR_STAGE_115_PIN_PROBE_ONLY")=="yes":
            from tests.deploy import current115_four_stage_metadata_probe
            current115_four_stage_metadata_probe.inspect(sql,m.ADMIN,check,profile)
        if os.environ.get("SMARTON_CURRENT115_A01_WRAPPER_DORMANT_ONLY")=="yes":
            from tests.deploy import current115_a01_wrapper_dormant_probe
            def wrapper_sql(path):
                assert path=="internal/db/current115_a01_review_wrapper_v1.proposal.sql"
                result=subprocess.run(["docker","exec","-i","-u","postgres",db,"psql","-XAtw","-v","ON_ERROR_STOP=1","-v","VERBOSITY=verbose","-h","/var/run/postgresql","-d","smarton","-U",m.ADMIN,"-f","-"],input=(ROOT/path).read_bytes(),capture_output=True,timeout=40)
                if result.returncode:
                    import re
                    print("CURRENT115_INDEPENDENT_ARCHIVE_PLAN_SHA "+profile.core.PLAN_SHA,flush=True)
                    # Static empty-catalog proposal errors have no parameter data; only report SQLSTATE and fixed SQL diagnostic class.
                    err=result.stderr.decode("utf-8","replace")
                    print("A01_WRAPPER_DORMANT_STATIC_ERROR",json.dumps([re.sub(r"[^a-zA-Z0-9_.: ()-]","?",line)[:180] for line in err.splitlines() if "ERROR:" in line or "FATAL:" in line][:2]),flush=True)
                    diag=re.search(rb"psql:.*?:([0-9]+): ERROR:\s+([0-9A-Z]{5}):",result.stderr)
                    print("A01_WRAPPER_DORMANT_SQL_BLOCKED line="+(diag.group(1).decode() if diag else "unknown")+" sqlstate="+(diag.group(2).decode() if diag else "unknown"),flush=True)
                    raise AssertionError("wrapper proposal installation failed")
                return result.stdout
            current115_a01_wrapper_dormant_probe.inspect(sql,m.ADMIN,check,wrapper_sql,profile)
            if os.environ.get("SMARTON_CURRENT115_A01_WRAPPER_NEGATIVE_PROBE_ONLY")=="yes":
                from tests.deploy import current115_a01_wrapper_gate_negative_case
                current115_a01_wrapper_gate_negative_case.inspect(sql,hba,m.ADMIN,check,profile,cmd,db,ROOT)
        if os.environ.get("SMARTON_SPECIALIST_115_ADDITIVE_ONLY")=="yes":
            from tests.deploy import specialist_115_additive_probe
            def apply_sql(path):
                return cmd("docker","exec","-i","-u","postgres",db,"psql","-XAtw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U",m.ADMIN,"-f","-",data=(ROOT/path).read_bytes())
            specialist_115_additive_probe.inspect(sql,m.ADMIN,check,apply_sql)
        print(json.dumps({"actualPG16":True,"actualKernelPeer":True,"freshVolume":True,"distinctOpenAIProfile":True,"distinctA02DormantProfile":True,"distinctA13DormantProfile":True,"A13WorkerHold":True,"A14WorkerHold":True,"A14WireGrants":0,"A14ResponseGrants":0,"A02WireGrants":0,"A13WireGrants":0,"A02V4ExactCurrent":True,"GMCommitmentDormant":True,"A02BrokerMetadataDormant":True,"phases":len(m.STEPS),
          "checks":CHECKS,"passed":len(CHECKS),"failed":0,"readerRoles":19,"GA4NetworkRolesActivated":0,
          "providerCalls":0,"production":False,"activationAuthorized":False},sort_keys=True))
    finally:
        subprocess.run(["docker","rm","-f",db],capture_output=True,timeout=30)
        for v in (volume,sock):subprocess.run(["docker","volume","rm",v],capture_output=True,timeout=30)
if __name__=="__main__":main()
