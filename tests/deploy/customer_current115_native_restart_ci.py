"""Disposable hosted-CI restart acceptance. Never a host/prod operator."""
import base64,hashlib,json,os,re,subprocess,sys,time
from pathlib import Path
from urllib.parse import urlsplit

def wait_for(predicate,label,attempts=90,interval=.5):
    for _ in range(attempts):
        if predicate():return
        time.sleep(interval)
    raise AssertionError(label)

def restart_stack(*,cmd,check,dc,info,ip_for,curl,names,rid,public_id,public_app,identity_ip,customer_ip,dbids,jwks,business_volume,identity_admin="smarton_identity",identity_db_names=("smarton_identity","smarton_identity"),consent_jwks=None):
    assert os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("SMARTON_CURRENT115_RESTART_FIXTURE_ONLY")=="yes"
    assert names==["stack-customer-identity-db","stack-consent-identity-db","stack-customer-issuer","stack-consent-issuer","stack-identity-edge","stack-reader","stack-customer-https"]
    captures={n:info(n) for n in names}
    bus=json.loads(cmd("docker","inspect",rid))[0]
    ids={n:d["Id"] for n,d in captures.items()}
    assert all(re.fullmatch(r"[a-f0-9]{64}",i) for i in [*ids.values(),bus["Id"]])
    mounts=lambda d:{m["Name"] for m in d["Mounts"] if m["Type"]=="volume"}
    old_mounts={n:mounts(captures[n]) for n in names[:2]}
    check("restart_three_disjoint_existing_named_volumes",mounts(bus)=={business_volume} and all(len(v)==1 for v in old_mounts.values()) and len({business_volume,*old_mounts[names[0]],*old_mounts[names[1]]})==3)
    for d in [*captures.values(),bus]:
        assert d["Config"]["Labels"]["com.docker.compose.project"]==bus["Config"]["Labels"]["com.docker.compose.project"] and not d["HostConfig"]["PortBindings"]
    check("restart_only_exact_eight_scratch_compose_containers",len(set([*ids.values(),bus["Id"]]))==8)
    volatile="/run/smarton-prospective115-volatile"
    check("restart_private_tls_staging_only_tmpfs",volatile in bus["HostConfig"].get("Tmpfs",{}) and cmd("docker","exec",bus["Id"],"stat","-c","%u:%g:%a",volatile).decode().strip()=="0:70:710" and cmd("docker","exec",bus["Id"],"stat","-c","%u:%g:%a",volatile+"/private").decode().strip().endswith(":700"))
    # Direct special host liveness is intentionally not inferred from HTTP public route.
    def liveness():
        reader_ip=ip_for("stack-reader","stack-reader-ingress")
        r=subprocess.run(["curl","--noproxy","*","--silent","--show-error","--max-time","5","-H","Host: healthcheck.railway.app","-o","/dev/null","-w","%{http_code}","http://"+reader_ip+":8080/health"],capture_output=True,timeout=8)
        return r.returncode==0 and r.stdout==b"200"
    check("restart_initial_process_liveness",liveness())
    check("restart_initial_customer_readiness",curl(customer_ip,"smarton.4you-tech.com",public_app[0],"/ready")[0]==200)
    cmd("docker","stop",rid)
    check("restart_business_db_stopped",not json.loads(cmd("docker","inspect",rid))[0]["State"]["Running"])
    check("restart_process_still_live_without_business_db",liveness())
    status=curl(customer_ip,"smarton.4you-tech.com",public_app[0],"/ready")[0]
    check("restart_readiness_503_not_liveness_when_db_lost",status==503)
    cmd("docker","stop",*[ids[n] for n in reversed(names)])
    check("restart_all_eight_stopped_before_recovery",all(not json.loads(cmd("docker","inspect",i))[0]["State"]["Running"] for i in [*ids.values(),bus["Id"]]))
    # Exercise a rejected rollout candidate against read-only mounts while the
    # exact scratch stack is stopped. No DB process or volume write is possible.
    bind=next(m for m in bus["Mounts"] if m["Destination"]=="/run/smarton-prospective115-runtime")
    assert bind["Type"]=="bind" and bind["RW"] is False
    rejected=subprocess.run(["docker","run","--rm","--network","none","--read-only","--mount","type=volume,src="+business_volume+",dst=/var/lib/postgresql/data,readonly","--mount","type=bind,src="+bind["Source"]+",dst=/run/smarton-prospective115-runtime,readonly","-e","PGDATA=/var/lib/postgresql/data/pgdata","-e","SMARTON_PROSPECTIVE115_RUNTIME_REVIEW_ENABLE=1","-e","SMARTON_PROSPECTIVE115_RUNTIME_APPROVAL_SHA256="+"0"*64,bus["Image"]],capture_output=True,timeout=20)
    check("restart_bad_approval_candidate_refused_readonly",rejected.returncode==78 and b"SMARTon prospective115 TLS runtime HOLD [stage=approval]" in rejected.stderr)
    def state(i):return json.loads(cmd("docker","inspect",i))[0]["State"]
    def restart_db_ready():
        s=state(bus["Id"])
        if not s["Running"]:
            p=subprocess.run(["docker","logs",bus["Id"]],capture_output=True,timeout=10)
            tags=re.findall(rb"SMARTon prospective115 TLS runtime HOLD \[stage=([a-z-]+)\]",p.stdout+p.stderr)
            print(json.dumps({"restart_business_exit":s["ExitCode"],"restart_hold_stage":tags[-1].decode() if tags else "unclassified"},sort_keys=True),flush=True)
            raise AssertionError("restart_business_runtime_stopped")
        return subprocess.run(["docker","exec",bus["Id"],"pg_isready","-h","127.0.0.1","-d","smarton"],capture_output=True,timeout=5).returncode==0
    cmd("docker","start",bus["Id"])
    wait_for(restart_db_ready,"restart_business_db_startup")
    check("restart_exact_business_container_volume",mounts(json.loads(cmd("docker","inspect",bus["Id"]))[0])=={business_volume})
    cmd("docker","start",ids[names[0]],ids[names[1]])
    wait_for(lambda:all(state(ids[n]).get("Health",{}).get("Status")=="healthy" for n in names[:2]),"restart_both_identity_databases_healthy")
    cmd("docker","start",ids[names[2]],ids[names[3]])
    cmd("docker","start",ids[names[4]])
    identity_ip=ip_for("stack-identity-edge","stack-identity-client")
    disc="/.well-known/openid-configuration"
    wait_for(lambda:all(curl(identity_ip,"identity.smarton.4you-tech.com",public_id[0],"/realms/"+r+disc)[0]==200 for r in ["smarton-customers","smarton-ga4-consent"]),"restart_native_discovery")
    check("restart_both_native_branded_identities_ready",True)
    value=lambda data:sorted(json.loads(data)["keys"],key=lambda x:x["kid"])
    rc,jwks_after=curl(identity_ip,"identity.smarton.4you-tech.com",public_id[0],"/realms/smarton-customers/protocol/openid-connect/certs")
    check("restart_exact_native_customer_signing_key_material_preserved",rc==200 and value(jwks_after)==value(jwks))
    if consent_jwks is not None:
        rc,consent_after=curl(identity_ip,"identity.smarton.4you-tech.com",public_id[0],"/realms/smarton-ga4-consent/protocol/openid-connect/certs")
        check("restart_exact_native_consent_signing_key_material_preserved",rc==200 and value(consent_after)==value(consent_jwks))
    for i,n in enumerate(names[:2]):
        d=info(n);q="SELECT (SELECT system_identifier::text FROM pg_control_system())||'|'||(SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) WHERE s.ssl AND a.usename='smarton_identity' AND a.client_addr IS NOT NULL)"
        result=cmd("docker","exec","-u","postgres",d["Id"],"psql","-XAtw","-d",identity_db_names[i],"-U",identity_admin,"-c",q).decode().strip().split("|")
        check("restart_"+n+"_same_cluster_and_private_TLS",result[0]==dbids[i] and int(result[1])>0 and mounts(d)==old_mounts[n])
    check("restart_identity_admin_remains_denied",curl(identity_ip,"identity.smarton.4you-tech.com",public_id[0],"/admin/")[0]==404)
    cmd("docker","start",ids[names[5]])
    wait_for(liveness,"restart_reader_process_liveness")
    cmd("docker","start",ids[names[6]])
    customer_ip=ip_for("stack-customer-https","stack-reader-ingress")
    wait_for(lambda:curl(customer_ip,"smarton.4you-tech.com",public_app[0],"/ready")[0]==200,"restart_branded_customer_ready")
    check("restart_branded_customer_ready_without_provider_authority",curl(customer_ip,"smarton.4you-tech.com",public_app[0],"/v1/session/status")[0]==401 and curl(customer_ip,"smarton.4you-tech.com",public_app[0],"/customer/keys/status")[0]==404)
    check("restart_same_eight_container_ids_no_public_port",all(info(n)["Id"]==ids[n] and not info(n)["HostConfig"]["PortBindings"] for n in names) and not json.loads(cmd("docker","inspect",rid))[0]["HostConfig"]["PortBindings"])
    return customer_ip,identity_ip
