"""Actual Compose topology + isolated local-peer socket operator assembly proof.
No application startup, production database or provider. The scratch DB is
deliberately a peer-authentication fixture using the actual product OS roles.
"""
import json, os, secrets, stat, subprocess, sys, tempfile, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
SPEC=ROOT/"deploy/smarton/compose.customer-host-review.yaml"
ROLES={"offboard-approver":(1181,"customer_offboard_approver"),
       "offboard-executor":(1182,"customer_offboard_runtime"),
       "offboard-auditor":(1183,"customer_offboard_auditor")}
RUNTIME={"customer-db","customer-reader","key-enrollment","identity-db","identity-issuer","identity-edge"}
CHECKS=[]
def require(name,ok):
    if not ok or name in CHECKS:raise AssertionError(name)
    CHECKS.append(name)
def run(*args,ok=True,env=None):
    r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=120)
    if (r.returncode==0)!=ok:
        # Never print environment-expanded compose config or raw inputs.
        raise AssertionError("unexpected disposable compose command verdict: "+str(args[:3]))
    return r.stdout
def dc(root,project,*args,ok=True):
    env={**os.environ,"SMARTON_CUSTOMER_SUPERVISOR_ROOT":str(root)}
    return run("docker","compose","-p",project,"-f",str(SPEC),*args,ok=ok,env=env)
def owned_file(path,data,gid=0,mode=0o400):
    path.write_bytes(data);os.chown(path,0,gid);path.chmod(mode)
def owned_dir(path,gid=0,mode=0o700):
    path.mkdir(mode=mode);os.chown(path,0,gid);path.chmod(mode)
PROBE=r'''
import json,os,stat,sys
from pathlib import Path
import psycopg
uid=int(sys.argv[1]);role=sys.argv[2]
assert (os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(uid,uid,uid,uid)
assert set(os.listdir('/sys/class/net'))=={'lo'}
root=Path('/run/customer-offboard');st=root.lstat()
assert (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,uid,0o550)
f=root/'approval.json';st=f.lstat()
assert (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,uid,0o440)
assert json.loads(f.read_bytes())=={'fixtureRole':uid}
assert any(x.split()[4]==str(root) and 'ro' in x.split()[5].split(',') for x in Path('/proc/self/mountinfo').read_text().splitlines())
with psycopg.connect(host='/var/run/postgresql',dbname='smarton',user=role,sslmode='disable',connect_timeout=3) as c:
    assert c.execute('SELECT current_user,session_user,inet_client_addr() IS NULL,inet_server_addr() IS NULL').fetchone()==(role,role,True,True)
print('ACTUAL_COMPOSE_PEER_SOCKET_FIXTURE_ONLY')
'''
DB_SCRIPT=r'''
set -eu
runas=$(command -v gosu || command -v su-exec)
install -d -o postgres -g postgres -m 0700 /tmp/mount-review-pg
chown postgres:postgres /var/run/postgresql
chmod 0777 /var/run/postgresql
"$runas" postgres initdb -D /tmp/mount-review-pg --auth-local=peer --auth-host=scram-sha-256 >/dev/null 2>&1
"$runas" postgres pg_ctl -D /tmp/mount-review-pg -o "-c listen_addresses='' -c unix_socket_directories=/var/run/postgresql" -w start >/dev/null
"$runas" postgres psql -XAtw -h /var/run/postgresql -d postgres -c 'CREATE DATABASE smarton' >/dev/null
for r in customer_offboard_approver customer_offboard_runtime customer_offboard_auditor; do
 "$runas" postgres psql -XAtw -h /var/run/postgresql -d postgres -c "CREATE ROLE $r LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD NULL" >/dev/null
done
"$runas" postgres pg_ctl -D /tmp/mount-review-pg -w stop >/dev/null
cat > /tmp/mount-review-pg/pg_hba.conf <<'EOF'
local all postgres peer
local smarton customer_offboard_approver peer map=local_review
local smarton customer_offboard_runtime peer map=local_review
local smarton customer_offboard_auditor peer map=local_review
local all all reject
host all all 0.0.0.0/0 reject
host all all ::/0 reject
EOF
cat > /tmp/mount-review-pg/pg_ident.conf <<'EOF'
local_review smarton_offboard_approver customer_offboard_approver
local_review smarton_offboard_runtime customer_offboard_runtime
local_review smarton_offboard_auditor customer_offboard_auditor
EOF
exec "$runas" postgres /usr/local/bin/postgres -D /tmp/mount-review-pg -c listen_addresses='' -c unix_socket_directories=/var/run/postgresql
'''
def main():
    if os.getuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("SMARTON_HOST_COMPOSE_DISPOSABLE")!="1":raise RuntimeError("fixture only")
    project="sm-host-review-"+secrets.token_hex(5)
    db=project+"-scratch-db";socket_volume=project+"_customer-local-peer"
    with tempfile.TemporaryDirectory(prefix="smarton-host-compose-fixture-") as td:
        root=Path(td);root.chmod(0o700)
        # Explicit disabled dummy inputs; never use live secret files.
        for name in ("customer-db-runtime","customer-reader","key-enrollment","identity-db-runtime","identity-issuer","identity-edge",*ROLES):
            owned_file(root/(name+".env"),b"SMARTON_REVIEW_INPUT_DISABLED=1\n")
        for name in ("key-gateway","key-enrollment","identity-issuer","identity-edge","pinned-review"):
            owned_dir(root/name,0,0o755)
        owned_file(root/"pinned-review"/"probe.py",PROBE.encode(),0,0o444)
        for name,(uid,_) in ROLES.items():
            d=root/name;owned_dir(d,uid,0o550)
            owned_file(d/"approval.json",json.dumps({"fixtureRole":uid}).encode(),uid,0o440)
        full=json.loads(dc(root,project,"--profile","*","config","--format","json"))
        ss=full["services"]
        require("effective_exact_nine_services",set(ss)==RUNTIME|set(ROLES))
        require("runtime_profile_six_only",set(dc(root,project,"--profile","runtime-reviewed","config","--services").decode().split())==RUNTIME)
        for name in ROLES:
            require("independent_operator_profile_only_"+name,set(dc(root,project,"--profile",name+"-reviewed","config","--services").decode().split())=={name})
        require("no_shared_operator_profile",all(ss[name]["profiles"]==[name+"-reviewed"] for name in ROLES))
        require("all_services_default_off",all(x["profiles"] for x in ss.values()))
        require("all_no_public_ports_or_restart",all(not x.get("ports") and x.get("restart")=="no" for x in ss.values()))
        require("two_private_networks",set(full["networks"])=={"business","identity"} and all(x["internal"] for x in full["networks"].values()))
        for name,net in (("customer-db","business"),("customer-reader","business"),("key-enrollment","business"),("identity-db","identity"),("identity-issuer","identity")):
            require("private_exact_network_"+name,set(ss[name]["networks"])=={net})
        require("only_edge_bridges_networks",set(ss["identity-edge"]["networks"])=={"business","identity"})
        require("literal_key_private_ipv4",ss["key-enrollment"]["networks"]["business"]["ipv4_address"]=="172.30.199.17")
        require("volumes_distinct",set(full["volumes"])=={"customer-business-data","customer-identity-data","customer-local-peer"})
        require("source_explicit_no_auto_create_bind",SPEC.read_text().count("bind: {create_host_path: false}")==10)
        require("db_volume_and_peer_socket_only",set(x["source"] for x in ss["customer-db"]["volumes"])=={"customer-business-data","customer-local-peer"})
        require("idp_db_distinct_volume_only",set(x["source"] for x in ss["identity-db"]["volumes"])=={"customer-identity-data"})
        for name,target,uid in (("customer-reader","/run/smarton-key-gateway","65534:65534"),("key-enrollment","/run/secrets/smarton-key-enrollment","65534:65534"),("identity-issuer","/run/smarton-customer-idp","1000:0"),("identity-edge","/run/smarton-customer-idp-edge","101:101")):
            x=ss[name];m=x["volumes"][0]
            require("protected_exact_mount_"+name,x["user"]==uid and m["target"]==target and m["read_only"] and not m.get("bind",{}).get("create_host_path",False))
        for name,(uid,role) in ROLES.items():
            x=ss[name];mounts={m["target"]:m for m in x["volumes"]}
            require("operator_isolated_topology_"+name,x["network_mode"]=="none" and x["user"]==f"{uid}:{uid}" and x["read_only"] and x["cap_drop"]==["ALL"] and
                    set(mounts)=={"/var/run/postgresql","/review","/run/customer-offboard"} and mounts["/var/run/postgresql"]["source"]=="customer-local-peer" and mounts["/run/customer-offboard"]["read_only"] and mounts["/review"]["read_only"])
        try:
            run("docker","volume","create","--label","com.docker.compose.project="+project,"--label","com.docker.compose.volume=customer-local-peer",socket_volume)
            run("docker","run","--pull=never","-d","--name",db,"--network","none","-v",socket_volume+":/var/run/postgresql",
                "--entrypoint","/bin/sh","smarton-host-customer-db-offboard:review","-ec",DB_SCRIPT)
            for _ in range(80):
                ready=subprocess.run(["docker","exec","-u","postgres",db,"/bin/sh","-ec","test \"$(cat /proc/1/comm)\" = postgres && psql -XAtw -h /var/run/postgresql -d smarton -c \"SELECT 1\""],capture_output=True,timeout=5)
                if ready.returncode==0:break
                time.sleep(.25)
            else:raise AssertionError("scratch actual PG peer fixture not ready")
            require("actual_scratch_socket_ready_no_network",run("docker","inspect","--format","{{.HostConfig.NetworkMode}}",db).strip()==b"none")
            for name,(uid,role) in ROLES.items():
                prefix=["--profile",name+"-reviewed","run","--rm","--no-deps","-T","--entrypoint","/usr/bin/python3",name,"-I","/review/probe.py",str(uid)]
                require("actual_compose_peer_"+name,b"ACTUAL_COMPOSE_PEER_SOCKET_FIXTURE_ONLY" in dc(root,project,*prefix,role))
                wrong=next(v[1] for v in ROLES.values() if v[1]!=role)
                dc(root,project,*prefix,wrong,ok=False)
                require("actual_wrong_peer_denied_"+name,True)
        finally:
            subprocess.run(["docker","rm","-f",db],capture_output=True,timeout=25)
            subprocess.run(["docker","compose","-p",project,"-f",str(SPEC),"--profile","*","down","-v","--remove-orphans"],
                           env={**os.environ,"SMARTON_CUSTOMER_SUPERVISOR_ROOT":str(root)},capture_output=True,timeout=45)
    print(json.dumps({"passed":len(CHECKS),"checks":CHECKS,"failed":0,"actualCompose":True,"actualScratchPeerDatabase":True,
                      "actualProductStartup":False,"production":False,"realCustomer":False,"providerCalls":0,"activationAuthorized":False},sort_keys=True))
if __name__=="__main__":main()
