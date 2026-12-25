"""Actual disposable current 115 Compose peer installer. No product runtime or provider."""
import hashlib,json,os,secrets,stat,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
INSTALLER_COMMIT="09208ea1df3c2ba0ad8792bb3b0e72e74b20c00e"
INSTALLER_TREE="e5c37349c0cb251977e2feaf560e21ae508090b8"
SPEC=ROOT/"deploy/smarton/compose.customer-prospective115-peer-review.yaml"
DB="prospective-business-db";OP="prospective115-peer-operator"
CHECKS=[]
def check(n,value):
    if not value or n in CHECKS:raise AssertionError(n)
    CHECKS.append(n)
def cmd(*args,data=None,ok=True,env=None,timeout=240):
    r=subprocess.run(args,input=data,capture_output=True,env=env,timeout=timeout)
    if (r.returncode==0)!=ok:
        for line in r.stderr.decode(errors="replace").splitlines():
            if line.startswith(("OPENAI_PHASE_HOLD ","OPENAI_DIAGNOSTIC ","SMARTon prospective OpenAI A14 corrected dormant schema operator rejected","SMARTon prospective schema operator rejected")):print(line,flush=True)
        raise AssertionError("scratch command "+str(args[:2])+" exit "+str(r.returncode))
    return r.stdout
def main(runtime_test=None):
    assert (os.getenv("GITHUB_ACTIONS"),os.getenv("GITHUB_REPOSITORY"),os.getenv("SMARTON_PROSPECTIVE_COMPOSE_FIXTURE_ONLY"))==("true","kosker-07/Smarton","yes")
    assert os.geteuid()==0
    installer=Path(os.environ["SMARTON_PROSPECTIVE_INSTALLER_SOURCE"])
    check("separate_exact_installer_path",installer.is_absolute() and installer!=ROOT)
    def installer_git(*args):return cmd("git","-c","safe.directory="+str(installer),"-C",str(installer),*args).decode().strip()
    check("exact_independent_installer_commit",installer_git("rev-parse","HEAD")==INSTALLER_COMMIT)
    check("exact_independent_installer_tree",installer_git("rev-parse","HEAD^{tree}")==INSTALLER_TREE)
    check("clean_independent_installer_source",installer_git("status","--porcelain")=="")
    sys.path.insert(0,str(installer))
    from deploy.smarton import customer_strategy_openai_a14_corrected_dormant_install_review as profile
    m=profile.core
    check("actual_installer_import_from_separate_tree",Path(profile.__file__).resolve().is_relative_to(installer))
    p="internal/runtime/gm_openai_payload_vault_review.py"
    def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
    check("current_mixed_checkout_dependency_differs_do_not_repin",m.PINS[p]=="6dce38fa6683056da5a930c2040f6643d51018f9" and blob((installer/p).read_bytes())==m.PINS[p] and blob((ROOT/p).read_bytes())!=m.PINS[p])
    project="smarton-prospective115-"+secrets.token_hex(6)
    with tempfile.TemporaryDirectory(prefix=project+"-") as directory:
        root=Path(directory);root.chmod(0o700)
        source=root/"pinned-review";source.mkdir(mode=0o755)
        archive=cmd("git","-c","safe.directory="+str(installer),"-C",str(installer),"archive","HEAD")
        cmd("tar","-xf","-","-C",str(source),data=archive)
        check("root_owned_review_source",source.stat().st_uid==0 and not source.stat().st_mode&0o022)
        envfile=root/"pg-bootstrap.env"
        envfile.write_text("PGDATA=/var/lib/postgresql/data/pgdata\nPOSTGRES_USER=smarton_admin\nPOSTGRES_DB=smarton\nPOSTGRES_PASSWORD="+secrets.token_hex(32)+"\n")
        envfile.chmod(0o400)
        check("root_owned_bootstrap_inventory",set(x.name for x in root.iterdir())=={"pinned-review","pg-bootstrap.env"} and envfile.stat().st_uid==0 and stat.S_IMODE(envfile.stat().st_mode)==0o400)
        env={**os.environ,"SMARTON_PROSPECTIVE_SUPERVISOR_ROOT":str(root)}
        def dc(*args,**kw):return cmd("docker","compose","-p",project,"-f",str(SPEC),*args,env=env,**kw)
        creds={"version":1,"clusterNonce":secrets.token_hex(32),"passwords":{r:secrets.token_hex(32) for r in m.CREDENTIAL_ROLES}}
        encoded=json.dumps(creds,separators=(",",":")).encode()
        try:
            cfg=json.loads(dc("--profile","*","config","--format","json"))
            default=subprocess.run(["docker","compose","-p",project,"-f",str(SPEC),"config","--services"],env=env,capture_output=True,timeout=30)
            check("actual_default_profile_empty",(default.returncode==0 and not default.stdout.strip()) or (default.returncode!=0 and b"no service selected" in default.stderr.lower()))
            check("only_two_disjoint_current_peer_services",set(cfg["services"])=={DB,OP})
            check("all_profiles_explicit_default_off",all(v.get("profiles") for v in cfg["services"].values()))
            check("no_network_or_public_ports",all(v["network_mode"]=="none" and not v.get("ports") for v in cfg["services"].values()))
            check("operator_read_only_70_no_caps",cfg["services"][OP]["read_only"] is True and cfg["services"][OP]["user"]=="70:70" and cfg["services"][OP]["cap_drop"]==["ALL"])
            check("fresh_volume_slots_not_owner_or_legacy",set(cfg["volumes"])=={"prospective115-business-data","prospective115-local-peer"} and all(not x.get("external") for x in cfg["volumes"].values()))
            check("protected_review_bind_no_auto_create",any(x.get("target")=="/review" and x.get("read_only") is True and not x.get("bind",{}).get("create_host_path",False) for x in cfg["services"][OP]["volumes"]))
            check("source_explicit_bind_no_auto_create",SPEC.read_text().count("bind: {create_host_path: false}")==1)
            moved=root/"pinned-review-away";source.rename(moved)
            try:
                dc("run","--rm","--no-deps","-T",OP,ok=False,data=encoded)
                check("actual_missing_bind_not_implicitly_created",not source.exists())
            finally:moved.rename(source)
            dc("--profile","prospective115-peer-review","up","-d",DB)
            db=dc("ps","-q",DB).decode().strip()
            inspect=json.loads(cmd("docker","inspect",db))[0]
            check("actual_database_container_no_network_ports",inspect["HostConfig"]["NetworkMode"]=="none" and not inspect["HostConfig"]["PortBindings"])
            check("actual_database_own_two_project_volumes",len(inspect["Mounts"])==2 and all(x["Type"]=="volume" and x["Name"].startswith(project+"_") for x in inspect["Mounts"]))
            for _ in range(150):
                p=subprocess.run(["docker","exec","-u","postgres",db,"sh","-ec",'test "$(cat /proc/1/comm)" = postgres && test "$(psql -XAtw -U smarton_admin -d smarton -qc "SELECT 1")" = 1'],capture_output=True,timeout=5)
                if p.returncode==0:break
                time.sleep(.2)
            else:raise AssertionError("fresh exact database readiness")
            def sql(actor,q,ok=True):
                return cmd("docker","exec","-u","postgres",db,"psql","-XAtw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U",actor,"-c",q,ok=ok).decode().strip()
            def hba(actor):
                for name,raw in (("pg_hba.conf",f"local smarton {actor} peer map=prospective_schema\nlocal all all reject\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n"),("pg_ident.conf",f"prospective_schema postgres {actor}\n")):
                    cmd("docker","exec","-i","-u","postgres",db,"sh","-ec",'cat > "$PGDATA/'+name+'"',data=raw.encode())
                cmd("docker","exec","-u","postgres",db,"pg_ctl","reload","-D","/var/lib/postgresql/data/pgdata")
                for _ in range(80):
                    r=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtw","-h","/var/run/postgresql","-d","smarton","-U",actor,"-c","SELECT current_user"],capture_output=True,timeout=5)
                    if r.returncode==0 and r.stdout.decode().strip()==actor:break
                    time.sleep(.1)
                else:raise AssertionError("single local peer transition")
                sql(m.OWNER if actor==m.ADMIN else m.ADMIN,"SELECT 1",ok=False)
            hba(m.ADMIN)
            check("actual_fresh_database_no_tcp",sql(m.ADMIN,"SHOW listen_addresses")=="")
            dc("run","--rm","--no-deps","-T",OP,ok=False,data=encoded)
            check("actual_default_operator_hold",True)
            phase="bootstrap";completed=0
            while phase is not None:
                step=next(x for x in m.STEPS if x.name==phase);hba(step.actor)
                result=json.loads(dc("run","--rm","--no-deps","-T","-e","SMARTON_OPENAI_A14_CORRECTED_DORMANT_PROSPECTIVE_SCHEMA_REVIEW_APPROVED=1","-e","SMARTON_OPENAI_SCHEMA_DIAGNOSTIC_FIXTURE_ONLY=yes",OP,phase,data=encoded))
                check("actual_compose_peer_group_"+phase,result["completed"]>completed and not result["production"] and not result["alreadyComplete"])
                completed=result["completed"];phase=result["next"]
            hba(m.ADMIN)
            check("actual_current115_complete_journal",completed==115 and sql(m.ADMIN,"SELECT count(*) FROM "+m.SCHEMA+".journal")=="230")
            check("actual_current115_terminal_catalog_guards",sql(m.ADMIN,"SELECT "+" AND ".join(profile.GUARDS))=="t")
            check("actual_only_19_reader_passwords",sql(m.ADMIN,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
            check("actual_no_provider_attempt_dispatch_usage",sql(m.ADMIN,"SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant)||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)||'|'||(SELECT count(*) FROM snapshot_v1.production_usage_receipt)")=="0|0|0")
            check("actual_runtime_listener_remains_off",sql(m.ADMIN,"SHOW listen_addresses")=="")
            if runtime_test is not None:runtime_test(root,project,db,sql,dc,creds,profile,check)
            print(json.dumps({"actual_current115_compose_peer_install":True,"phases":completed,"passed":len(CHECKS),"checks":CHECKS,"failed":0,"production":False,"runtime_started":runtime_test is not None,"external_provider_calls":0},sort_keys=True),flush=True)
        finally:dc("--profile","prospective115-peer-review","--profile","prospective115-operator-review","down","-v","--remove-orphans",ok=True)
if __name__=="__main__":main()
