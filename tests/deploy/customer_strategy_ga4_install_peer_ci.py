"""Fresh isolated PG16, real kernel peer role and journal restart tests."""
from copy import deepcopy
import json,os,secrets,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from deploy.smarton import customer_strategy_ga4_install_review as m
PG="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
CHECKS=[]
def check(name,condition):
    if name in CHECKS or not condition:raise AssertionError(name)
    CHECKS.append(name)
def cmd(*args,data=None,ok=True,timeout=240):
    r=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
    if (r.returncode==0)!=ok:
        # Fixture-only bounded operator reasons; never print input or argv.
        if "SMARTon prospective schema operator rejected" in r.stderr.decode(errors="replace"):
            print(r.stderr.decode(errors="replace").splitlines()[-1],flush=True)
        raise AssertionError("fixture command outcome "+str(args[:2])+" exit "+str(r.returncode))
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
        def invoke(phase,value=creds,ok=True,user="70:70",fault=None):
            args=["docker","run","--rm","-i","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
                "--user",user,"-v",sock+":/var/run/postgresql","-v",str(ROOT)+":/review:ro",
                "-e","SMARTON_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1","--entrypoint","/usr/bin/python3"]
            if fault:args+=["-e","GITHUB_ACTIONS=true","-e","SMARTON_PROSPECTIVE_INSTALL_FAULT_FIXTURE_ONLY=yes"]
            args+=[image,"-I","/review/tests/deploy/customer_strategy_ga4_install_fault.py" if fault else "/review/deploy/smarton/customer_strategy_ga4_install_review.py",fault or phase]
            out=cmd(*args,data=encode(value),ok=ok)
            return json.loads(out) if ok else None
        hba(m.ADMIN)
        invoke("bootstrap",ok=False,user="0:0");check("actual_wrong_os_uid_denied",True)
        bad=deepcopy(creds);bad["passwords"][next(iter(m.CREDENTIAL_ROLES))]=bad["clusterNonce"]
        invoke("bootstrap",bad,ok=False);check("actual_duplicate_nonce_credential_denied",True)
        first=invoke("bootstrap");check("fresh_bootstrap_phase",first["completed"]==1 and first["next"]=="canonical-018" and not first["production"])
        check("bootstrap_idempotent_exact",invoke("bootstrap")["alreadyComplete"] is True)
        bad=deepcopy(creds);bad["clusterNonce"]=secrets.token_hex(32);invoke("bootstrap",bad,ok=False);check("wrong_cluster_nonce_denied",True)
        hba(m.OWNER);invoke("verify-024-owner",ok=False);check("out_of_order_group_denied",True)
        interrupt=invoke("canonical-018",fault="canonical-interrupt")
        check("actual_canonical_commit_with_durable_intent",interrupt["rollbackOrDurableIntentVerified"])
        # Actual PostgreSQL process restart while one canonical intent remains.
        cmd("docker","restart",db);wait_process();hba(m.OWNER)
        x=invoke("canonical-018")
        check("actual_restart_completed_intent_without_reapply",x["completed"]==2 and x["next"]=="canonical-019")
        check("canonical_group_idempotent",invoke("canonical-018")["alreadyComplete"])
        phase=x["next"]
        while phase is not None:
            step=next(s for s in m.STEPS if s.name==phase);hba(step.actor)
            if phase=="proposal-vault_enrollment_binding":
                f=invoke(phase,fault="proposal-rollback")
                check("actual_proposal_SQL_and_journal_rolled_back",f["rollbackOrDurableIntentVerified"])
            print("GROUP_START "+phase,flush=True)
            x=invoke(phase)
            check("actual_group_"+phase,x["completed"]>0 and not x["production"])
            check("group_replay_"+phase,invoke(phase)["alreadyComplete"] is True)
            phase=x["next"]
        hba(m.ADMIN)
        check("all_phases_exact_journal",sql(m.ADMIN,"SELECT count(*) FROM smarton_prospective_boundary.journal")==str(len(m.STEPS)*2))
        check("canonical_23_history",sql(m.ADMIN,"SELECT count(*) FROM snapshot_v1.schema_migrations")=="23")
        check("reader_19_and_only_reader_network_role_credentials",sql(m.ADMIN,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
        check("actual_dormant_six_GA4_and_split_writers",sql(m.ADMIN,"""SELECT count(*) FROM pg_authid WHERE rolname IN ('ga4_core_preflight_reader','ga4_core_consent_reviewer','ga4_core_consent_operator','ga4_core_execution_source','ga4_core_execution_audit','ga4_observation_writer','vault_writer','deepseek_vault_writer') AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')""")=="8")
        sql("snapshot_reader","SELECT 1",ok=False);check("reader_peer_not_migration_admin",True)
        check("admin_no_tcp_listener",sql(m.ADMIN,"SHOW listen_addresses")=="")
        check("no_customer_or_provider_dispatch",sql(m.ADMIN,"SELECT (SELECT count(*) FROM snapshot_v1.customer_session)||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)||'|'||(SELECT count(*) FROM snapshot_v1.ga4_core_execution_run)")=="0|0|0")
        # Last admin group begins at independently dormant GA4 role creation.
        last=next(s.name for i,s in reversed(list(enumerate(m.STEPS))) if s.actor==m.ADMIN and m.STEPS[i-1].actor!=m.ADMIN)
        sql(m.ADMIN,"GRANT CONNECT ON DATABASE smarton TO ga4_core_execution_source")
        invoke(last,ok=False);check("actual_terminal_catalog_drift_denied",True)
        sql(m.ADMIN,"REVOKE CONNECT ON DATABASE smarton FROM ga4_core_execution_source")
        cmd("docker","restart",db);wait_process();hba(m.ADMIN)
        check("terminal_restart_idempotent",invoke(last)["alreadyComplete"] is True)
        bad=deepcopy(creds);bad["passwords"]["snapshot_reader"]=secrets.token_hex(32)
        invoke(last,bad,ok=False);check("terminal_credential_commitment_drift_denied",True)
        print(json.dumps({"actualPG16":True,"actualKernelPeer":True,"freshVolume":True,"phases":len(m.STEPS),
          "checks":CHECKS,"passed":len(CHECKS),"failed":0,"readerRoles":19,"GA4NetworkRolesActivated":0,
          "providerCalls":0,"production":False,"activationAuthorized":False},sort_keys=True))
    finally:
        subprocess.run(["docker","rm","-f",db],capture_output=True,timeout=30)
        for v in (volume,sock):subprocess.run(["docker","volume","rm",v],capture_output=True,timeout=30)
if __name__=="__main__":main()
