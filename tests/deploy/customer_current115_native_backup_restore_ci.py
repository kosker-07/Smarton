"""Cold physical backup/restore of three disposable current115 PostgreSQL stores.
No production host, existing customer/owner volume, provider, secret export or
runtime activation. All archive bytes remain in the root-only fixture directory.
"""
import hashlib,json,os,re,secrets,shutil,subprocess,sys,tarfile,tempfile,time
from pathlib import Path,PurePosixPath
from customer_current115_native_restart_ci import wait_for

PG="/var/lib/postgresql/data"
MAX_ARCHIVE=1024*1024*1024
def run_checked(args,*,stdin=None,stdout=None,timeout=180):
    p=subprocess.run(args,stdin=stdin,stdout=stdout if stdout is not None else subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if p.returncode:raise AssertionError("backup_fixture_command_failed_"+str(p.returncode))
    return p.stdout
def inspect_container(cmd,id):
    assert re.fullmatch(r"[a-f0-9]{12,64}",id)
    return json.loads(cmd("docker","inspect",id))[0]
def source_mount(info):
    matches=[m for m in info["Mounts"] if m["Destination"]==PG and m["Type"]=="volume"]
    assert len(matches)==1 and matches[0]["Name"] and matches[0]["RW"] is True
    return matches[0]["Name"]
def mount_arg(name,readonly):
    assert re.fullmatch(r"[a-z0-9][a-z0-9_.-]+",name) and len(name)<180
    return "type=volume,source="+name+",target="+PG+",volume-nocopy"+(",readonly" if readonly else "")
def isolated(image,volume,readonly,script):
    assert re.fullmatch(r"sha256:[a-f0-9]{64}",image)
    return ["docker","run","--rm","-i","--network","none","--read-only","--mount",mount_arg(volume,readonly),"--entrypoint","/bin/sh",image,"-ec",script]
def stopped_cluster(image,volume):
    raw=run_checked(isolated(image,volume,True,"pg_controldata "+PG+"/pgdata")).decode()
    ident=re.search(r"^Database system identifier:\s*([0-9]+)$",raw,re.M)
    state=re.search(r"^Database cluster state:\s*(.+)$",raw,re.M)
    assert ident and state and state[1]=="shut down" and re.fullmatch(r"[0-9]{19,20}",ident[1])
    return ident[1]
def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda:stream.read(1024*1024),b""):h.update(block)
    return h.hexdigest()
def archive_manifest(path):
    assert path.stat().st_size<=MAX_ARCHIVE and path.stat().st_size>0
    entries={}
    total=0
    with tarfile.open(path,mode="r:") as tf:
        for member in tf:
            name=member.name.removeprefix("./")
            p=PurePosixPath(name)
            assert not p.is_absolute() and ".." not in p.parts and len(member.name)<4096 and name not in entries
            assert (member.isdir() or member.isfile()) and member.uid>=0 and member.gid>=0 and member.size>=0
            # Physical PostgreSQL fixture has no external tablespace/symlink/hardlink.
            kind="directory" if member.isdir() else "file";h=""
            if member.isfile():
                total+=member.size;assert total<=MAX_ARCHIVE
                stream=tf.extractfile(member);assert stream is not None
                sha=hashlib.sha256()
                for chunk in iter(lambda:stream.read(1024*1024),b""):sha.update(chunk)
                h=sha.hexdigest()
            entries[name]=(kind,member.mode,member.uid,member.gid,member.size,h)
            assert len(entries)<=30000
    assert "pgdata/PG_VERSION" in entries and "pgdata/global/pg_control" in entries and len(entries)>50
    return hashlib.sha256(json.dumps(sorted(entries.items()),separators=(",",":")).encode()).hexdigest(),len(entries)
def backup_file(image,volume,path):
    with path.open("xb") as out:
        os.fchmod(out.fileno(),0o600)
        run_checked(isolated(image,volume,True,"tar -C "+PG+" -cpf - ."),stdout=out)
    path.chmod(0o400)
    stat=path.lstat()
    assert stat.st_uid==stat.st_gid==0 and stat.st_mode&0o777==0o400 and stat.st_nlink==1 and not path.is_symlink()
    return digest(path),archive_manifest(path)
def verified_record(record,purpose,sha):
    assert set(record)=={"purpose","source","image","cluster","archive","sha256","manifest"}
    if record["purpose"]!=purpose or record["sha256"]!=sha:return False
    p=record["archive"]
    stat=p.lstat()
    return stat.st_uid==stat.st_gid==0 and stat.st_mode&0o777==0o400 and stat.st_nlink==1 and not p.is_symlink() and digest(p)==sha and archive_manifest(p)==record["manifest"]
def restore_file(record,purpose,sha,target):
    assert verified_record(record,purpose,sha) and target!=record["source"]
    assert not run_checked(isolated(record["image"],target,True,"find "+PG+" -mindepth 1 -maxdepth 1 -print -quit")).strip()
    with record["archive"].open("rb") as src:
        run_checked(isolated(record["image"],target,False,"tar -C "+PG+" -xpf -"),stdin=src)
def keys(curl,ip,ca,realm):
    code,raw=curl(ip,"identity.smarton.4you-tech.com",ca,"/realms/"+realm+"/protocol/openid-connect/certs")
    assert code==200
    values=json.loads(raw)["keys"]
    assert len(values)>0 and len({v["kid"] for v in values})==len(values)
    return sorted(values,key=lambda x:x["kid"])
def fresh_browser(root,browser,runner,uid,gid,script,check):
    with tempfile.TemporaryDirectory(prefix="smarton-backup-browser-") as bdir:
        d=Path(bdir);os.chown(d,uid,gid);d.chmod(0o700)
        f=d/"plan.json";f.write_text(json.dumps(browser,separators=(",",":")));os.chown(f,uid,gid);f.chmod(0o400)
        p=subprocess.run(["sudo","-n","-u",runner,"env","GITHUB_ACTIONS=true","SMARTON_CURRENT115_RESTART_BROWSER_FIXTURE_ONLY=yes","SMARTON_CURRENT115_BROWSER_PLAN="+str(f),"PLAYWRIGHT_BROWSERS_PATH="+os.environ["PLAYWRIGHT_BROWSERS_PATH"],sys.executable,"-B",str(script)],capture_output=True,timeout=300)
        lines=p.stderr.decode(errors="replace").splitlines()
        probes=[]
        for line in lines:
            if line.startswith("STACK_BROWSER_LOGIN_PROBE "):
                try:
                    x=json.loads(line.removeprefix("STACK_BROWSER_LOGIN_PROBE "))
                    if set(x)=={"label","status","available"} and x["label"] in {"customer","other_tenant","other_person"} and type(x["status"]) is int and (type(x["available"]) is bool or x["available"] is None):probes.append(x)
                except (ValueError,TypeError):pass
        if probes:print(json.dumps({"restored_browser_readonly_login_probes":probes}),flush=True)
        if p.returncode:
            print(json.dumps({"backup_browser_exit":p.returncode,"last_check":next((s.removeprefix("STACK_BROWSER_CHECK ") for s in reversed(lines) if re.fullmatch(r"STACK_BROWSER_CHECK [A-Za-z0-9_]+",s)),""),"assertion":next((s.split("AssertionError: ",1)[1] for s in reversed(lines) if s.startswith("AssertionError: ") and re.fullmatch(r"[A-Za-z0-9_]+",s.split("AssertionError: ",1)[1])),""),"timeout":any("TimeoutError" in s for s in lines),"last_step":next((s.removeprefix("STACK_BROWSER_STEP ") for s in reversed(lines) if re.fullmatch(r"STACK_BROWSER_STEP [A-Za-z0-9_]+",s)),"")}),flush=True)
            raise AssertionError("backup_restored_browser_rejected")
        result=json.loads(p.stdout)
        assert result.pop("actual_restart_native_browser") is True
        check("backup_restored_native_browser_all_checks",result["passed"]==len(set(result["checks"]))==24 and result["failed"]==result["provider_calls"]==0)
        result["actual_backup_restored_native_browser"]=True
        print(json.dumps(result,sort_keys=True),flush=True)
def backup_restore(*,root,cmd,check,info,ip_for,curl,names,rid,volume,runtime_project,baseenv,enabled,stack,runtime_spec,stack_spec,identity_ip,public_id,public_app,dbids,browser,runner,uid,gid,browser_script,query):
    assert os.geteuid()==0 and os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton" and os.getenv("SMARTON_CURRENT115_BACKUP_FIXTURE_ONLY")=="yes"
    assert names==["stack-customer-identity-db","stack-consent-identity-db","stack-customer-issuer","stack-consent-issuer","stack-identity-edge","stack-reader","stack-customer-https"]
    roles=("business","customer_identity","consent_identity")
    bus=inspect_container(cmd,rid)
    original={n:info(n) for n in names}
    source={r:x for r,x in zip(roles,(bus,original[names[0]],original[names[1]]),strict=True)}
    old_ids={x["Id"] for x in [bus,*original.values()]}
    check("backup_source_exact_eight_private_running_containers",len(old_ids)==8 and all(x["State"]["Running"] and not x["HostConfig"]["PortBindings"] and x["Config"]["Labels"]["com.docker.compose.project"]==runtime_project for x in [bus,*original.values()]))
    old_vol={r:source_mount(x) for r,x in source.items()}
    check("backup_source_exact_three_disjoint_named_volumes",old_vol["business"]==volume and len(set(old_vol.values()))==3 and all(n.startswith(runtime_project+"_") for n in (old_vol["customer_identity"],old_vol["consent_identity"])))
    realms=("smarton-customers","smarton-ga4-consent")
    before_keys={r:keys(curl,identity_ip,public_id[0],r) for r in realms}
    # Source becomes offline and remains stopped throughout restoration. Stop
    # front door first to avoid any new request/identity transaction while capturing.
    for n in reversed(names):cmd("docker","stop",original[n]["Id"])
    cmd("docker","stop",bus["Id"])
    check("backup_all_source_containers_stopped",all(not inspect_container(cmd,i)["State"]["Running"] for i in old_ids))
    source_clusters={r:stopped_cluster(source[r]["Image"],old_vol[r]) for r in roles}
    check("backup_three_clean_pg16_distinct_source_clusters",len(set(source_clusters.values()))==3 and [source_clusters[r] for r in roles[1:]]==dbids)
    token=secrets.token_hex(5);target_project=runtime_project+"-restore-"+token;new_net=target_project+"-private";target_vol={r:target_project+"-"+r for r in roles}
    assert re.fullmatch(r"[a-z0-9][a-z0-9_-]+",target_project) and not (set(old_vol.values())&set(target_vol.values()))
    custody=root/("backup-custody-"+token);custody.mkdir(mode=0o700)
    new_runtime=root/("restore-runtime-"+token);new_runtime.mkdir(mode=0o700)
    records={};created=[];network_created=False;target_env=None
    try:
        # Never emit archive content, signing keys, password hashes or filenames.
        for r in roles:
            p=custody/(r+".tar");sha,manifest=backup_file(source[r]["Image"],old_vol[r],p)
            records[r]={"purpose":r,"source":old_vol[r],"image":source[r]["Image"],"cluster":source_clusters[r],"archive":p,"sha256":sha,"manifest":manifest}
        check("backup_exact_three_root_private_verified_manifests",all(verified_record(records[r],r,records[r]["sha256"]) for r in roles) and len({records[r]["sha256"] for r in roles})==3)
        check("backup_wrong_digest_and_cross_store_record_denied",not verified_record(records["business"],"business","0"*64) and not verified_record(records["customer_identity"],"consent_identity",records["customer_identity"]["sha256"]))
        for r in roles:
            target=target_vol[r]
            # No reuse. Random names must be absent, then uniquely tagged.
            probe=subprocess.run(["docker","volume","inspect",target],capture_output=True,timeout=10)
            assert probe.returncode!=0
            cmd("docker","volume","create","--label","smarton.scratch.restore="+token,"--label","smarton.scratch.purpose="+r,target);created.append(target)
            detail=json.loads(cmd("docker","volume","inspect",target))[0]
            assert detail["Name"]==target and detail["Labels"]["smarton.scratch.restore"]==token and detail["Labels"]["smarton.scratch.purpose"]==r
            restore_file(records[r],r,records[r]["sha256"],target)
            # Independently repack restored cold store; exact path/content,
            # mode/UID/GID inventory must equal archived source before startup.
            copy=custody/(r+"-verify.tar");_,manifest=backup_file(records[r]["image"],target,copy)
            check("backup_restored_"+r+"_exact_file_manifest",manifest==records[r]["manifest"])
            copy.unlink()
            check("backup_restored_"+r+"_identical_clean_cluster",stopped_cluster(records[r]["image"],target)==records[r]["cluster"])
        cmd("docker","network","create","--internal","--label","smarton.scratch.restore="+token,new_net);network_created=True
        network=json.loads(cmd("docker","network","inspect",new_net))[0]
        assert network["Internal"] is True and network["Labels"]["smarton.scratch.restore"]==token
        cidr=network["IPAM"]["Config"][0]["Subnet"]
        old_root=Path(baseenv["SMARTON_PROSPECTIVE115_RUNTIME_ROOT"])
        old_approval=(old_root/"approval.txt").read_text().splitlines()
        assert len(old_approval)==5 and old_approval[1]==source_clusters["business"] and old_approval[4]!=cidr
        for file in ("server.pem","server.key","server-ca.pem","client-ca.pem","client-crl.pem"):
            p=new_runtime/file;p.write_bytes((old_root/file).read_bytes());p.chmod(0o400)
        approval=new_runtime/"approval.txt";approval.write_text("\n".join([*old_approval[:4],cidr])+"\n");approval.chmod(0o400)
        check("backup_restore_new_scoped_private_network_same_immutable_cluster_journal_plan",approval.read_text().splitlines()[:4]==old_approval[:4] and (old_root/"approval.txt").read_text().splitlines()==old_approval)
        # The two identities remain separately assigned to the exact distinct
        # restored volumes. No production name or old volume mounted.
        override=root/("restore-"+token+".json")
        override.write_text(json.dumps({"volumes":{"stack-customer-identity-data":{"external":True,"name":target_vol["customer_identity"]},"stack-consent-identity-data":{"external":True,"name":target_vol["consent_identity"]}}}));override.chmod(0o400)
        target_env={**baseenv,**enabled,"SMARTON_PROSPECTIVE115_RUNTIME_ROOT":str(new_runtime),"SMARTON_PROSPECTIVE115_INSTALLED_VOLUME":target_vol["business"],"SMARTON_PROSPECTIVE115_PRIVATE_NETWORK":new_net,"SMARTON_PROSPECTIVE115_RUNTIME_APPROVAL_SHA256":digest(approval)}
        def dc(*a):
            p=subprocess.run(["docker","compose","-p",target_project,"-f",str(runtime_spec),"-f",str(stack_spec),"-f",str(override),*a],env=target_env,capture_output=True,timeout=240)
            if p.returncode:
                print(json.dumps({"backup_restore_compose_exit":p.returncode,"command":list(a[:2]),"network":b"network" in p.stderr,"mount":b"mount" in p.stderr,"dependency":b"dependency" in p.stderr}),flush=True)
                raise AssertionError("backup_restore_compose_failed")
            return p.stdout
        profile_args=("--profile","current115-native-stack-review","--profile","prospective115-tls-review")
        cfg=json.loads(dc("--profile","*","config","--format","json"))
        check("backup_restore_only_eight_private_services_and_three_exact_target_volumes",set(cfg["services"])==set(names)|{"customer-business-runtime"} and all(not s.get("ports") for s in cfg["services"].values()) and {x["name"] for x in cfg["volumes"].values()}==set(target_vol.values()))
        def target_info(n):
            i=dc(*profile_args,"ps","-q",n).decode().strip()
            if not i:raise AssertionError("backup_restore_target_container_missing")
            return inspect_container(cmd,i)
        def target_ip(n,suffix):
            return next(x["IPAddress"] for k,x in target_info(n)["NetworkSettings"]["Networks"].items() if k.endswith(suffix))
        dc(*profile_args,"up","-d","customer-business-runtime")
        def business_ready():
            d=target_info("customer-business-runtime")
            p=subprocess.run(["docker","exec",d["Id"],"pg_isready","-h","127.0.0.1","-d","smarton"],capture_output=True,timeout=5)
            return p.returncode==0
        wait_for(business_ready,"backup_restore_business_ready")
        dc(*profile_args,"up","-d",*names[:5])
        restored_identity_ip=target_ip("stack-identity-edge","stack-identity-client")
        wait_for(lambda:all(curl(restored_identity_ip,"identity.smarton.4you-tech.com",public_id[0],"/realms/"+r+"/.well-known/openid-configuration")[0]==200 for r in realms),"backup_restore_native_realms_ready",attempts=120)
        check("backup_restore_both_actual_native_signing_keysets_exact",all(keys(curl,restored_identity_ip,public_id[0],r)==before_keys[r] for r in realms))
        for i,r in enumerate(roles[1:]):
            d=target_info(names[i])
            q="SELECT (SELECT system_identifier::text FROM pg_control_system())||'|'||(SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) WHERE s.ssl AND a.usename='smarton_identity' AND a.client_addr IS NOT NULL)"
            result=cmd("docker","exec","-u","postgres",d["Id"],"psql","-XAtw","-d","smarton_identity","-U","smarton_identity","-c",q).decode().strip().split("|")
            check("backup_restore_"+r+"_same_identity_private_tls",result[0]==source_clusters[r] and int(result[1])>0 and source_mount(d)==target_vol[r])
        check("backup_restore_native_admin_denied",curl(restored_identity_ip,"identity.smarton.4you-tech.com",public_id[0],"/admin/")[0]==404)
        dc(*profile_args,"up","-d","stack-reader","stack-customer-https")
        restored_customer_ip=target_ip("stack-customer-https","stack-reader-ingress")
        wait_for(lambda:curl(restored_customer_ip,"smarton.4you-tech.com",public_app[0],"/ready")[0]==200,"backup_restore_customer_ready",attempts=120)
        check("backup_restore_customer_ready_but_no_key_or_unauthenticated_session",curl(restored_customer_ip,"smarton.4you-tech.com",public_app[0],"/v1/session/status")[0]==401 and curl(restored_customer_ip,"smarton.4you-tech.com",public_app[0],"/customer/keys/status")[0]==404)
        all_target=[target_info(n) for n in ["customer-business-runtime",*names]]
        check("backup_restore_all_new_containers_only_target_private_networks",len({x["Id"] for x in all_target})==8 and all(x["Id"] not in old_ids and not x["HostConfig"]["PortBindings"] and set(x["NetworkSettings"]["Networks"]).issubset({new_net,*[target_project+"_"+k for k in cfg["networks"] if k!="current115-private"]}) for x in all_target))
        check("backup_restore_no_old_source_volume_mounted",{m["Name"] for x in all_target for m in x["Mounts"] if m["Type"]=="volume"}==set(target_vol.values()))
        check("backup_source_still_offline_while_target_serves",all(not inspect_container(cmd,i)["State"]["Running"] for i in old_ids))
        restored_browser={**browser,"customer_ip":restored_customer_ip,"identity_ip":restored_identity_ip}
        fresh_browser(root,restored_browser,runner,uid,gid,browser_script,check)
        dc(*profile_args,"stop","stack-reader","stack-customer-https","customer-business-runtime")
        check("backup_restore_business_cleanly_stopped_before_exact_audit",stopped_cluster(records["business"]["image"],target_vol["business"])==source_clusters["business"])
        out=cmd("docker","run","--rm","-i","--network","none","-v",target_vol["business"]+":"+PG,"--entrypoint","/bin/sh",records["business"]["image"],"-ec","su-exec postgres postgres --single -D "+PG+"/pgdata -c log_statement=none -c log_min_error_statement=panic smarton",data=(query+"\n").encode())
        check("backup_restore_exact_one_original_request_no_new_authority",b'stack_result = "STACK_AUDIT_OK"' in out)
        check("backup_original_archives_unchanged_after_restore",all(digest(records[r]["archive"])==records[r]["sha256"] for r in roles))
        print(json.dumps({"actual_current115_three_store_cold_backup_restore":True,"restored_clusters":3,"new_target_containers":8,"source_still_offline":True,"provider_calls":0,"production":False},sort_keys=True),flush=True)
    finally:
        if target_env is not None:
            # Exact review project only; never use down -v. All target volumes
            # are explicitly created and label-checked before their cleanup.
            p=subprocess.run(["docker","compose","-p",target_project,"-f",str(runtime_spec),"-f",str(stack_spec),"-f",str(override),"--profile","current115-native-stack-review","--profile","prospective115-tls-review","down","--remove-orphans"],env=target_env,capture_output=True,timeout=180)
            if p.returncode:raise AssertionError("backup_restore_exact_target_cleanup")
        for v in reversed(created):
            detail=json.loads(cmd("docker","volume","inspect",v))[0]
            assert v in target_vol.values() and detail["Labels"]["smarton.scratch.restore"]==token
            cmd("docker","volume","rm",v)
        if network_created:
            detail=json.loads(cmd("docker","network","inspect",new_net))[0]
            assert detail["Labels"]["smarton.scratch.restore"]==token
            cmd("docker","network","rm",new_net)
        # Root fixture directory cleanup already removes all generated inventory.
        shutil.rmtree(custody)
        shutil.rmtree(new_runtime)
