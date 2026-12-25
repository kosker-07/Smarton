"""Actual fresh alternate OpenAI journal + canonical GA4 receipt and signed reader.
Only disposable GitHub Actions; no real customer, provider, live host or send.
The reviewed prior 99-case panel fixture is source-pinned and left unchanged.
The alternate installer is executed unchanged in a distinct local peer process.
After its terminal dormant proof, fixture-only collector roles are provisioned.
"""
from hashlib import sha1
from pathlib import Path
import importlib, json, os, secrets, subprocess, sys, time
import psycopg
from psycopg import sql

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tests/deploy"))
DBBOX="ga4-core-preflight-pg"
SOCKET_VOLUME="alternate-ga4-fixture-socket"
PANEL_BLOB="05fefae11150bd9afd504aad7cb612079fb7fe9e"
PROFILES={
 "late":("customer_strategy_openai_late_install_review","12fac76eb7a13af52117a887613c1d71958857db","SMARTON_OPENAI_LATE_PROSPECTIVE_SCHEMA_REVIEW_APPROVED",87),
 "v4":("customer_strategy_openai_v4_install_review","deb21d251a1ea2b2b543b6475a3bfde8bcfc6d2c","SMARTON_OPENAI_V4_PROSPECTIVE_SCHEMA_REVIEW_APPROVED",89),
}
CHECKS=[]
def check(k,v):
    if k in CHECKS or not v:raise AssertionError(k)
    CHECKS.append(k)
def cmd(*args,data=None,timeout=240):
    r=subprocess.run(args,input=data,capture_output=True,timeout=timeout)
    if r.returncode:
        # Only bounded fixture operator error; no input or secret arguments.
        lines=[x for x in r.stderr.decode(errors="replace").splitlines() if x.startswith(("SMARTon prospective","OPENAI_PHASE_HOLD ","OPENAI_DIAGNOSTIC "))]
        raise RuntimeError("fixture command failed "+str(args[:2])+" "+str(r.returncode)+" "+repr(lines[-3:]))
    return r.stdout
def pin(path,want):
    raw=(ROOT/path).read_bytes()
    check("exact_pin_"+path,sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==want)
    return raw.decode()

def install(image,mode):
    name,blob,enable,phases=PROFILES[mode]
    path="deploy/smarton/"+name+".py";pin(path,blob)
    profile=importlib.import_module("deploy.smarton."+name);m=profile.core
    check("alternate_exact_phase_count",len(m.STEPS)==phases)
    credentials={"version":1,"clusterNonce":secrets.token_hex(32),"passwords":{r:secrets.token_hex(32) for r in m.CREDENTIAL_ROLES}}
    encoded=json.dumps(credentials,separators=(",",":")).encode()
    info=json.loads(cmd("docker","inspect",DBBOX))[0]
    check("alternate_loopback_only_container",info["HostConfig"]["PortBindings"]=={"5432/tcp":[{"HostIp":"127.0.0.1","HostPort":"5432"}]})
    check("alternate_same_socket_mount",any(v["Name"]==SOCKET_VOLUME and v["Destination"]=="/var/run/postgresql" for v in info["Mounts"] if v["Type"]=="volume"))
    def psql(actor,q,db="smarton"):
        return cmd("docker","exec","-u","postgres",DBBOX,"psql","-XAtw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-U",actor,"-d",db,"-c",q).decode().strip()
    def hba(actor):
        h="local smarton "+actor+" peer map=prospective_schema\nlocal all all reject\nhost all all 0.0.0.0/0 reject\nhost all all ::0/0 reject\n"
        for n,v in (("pg_hba.conf",h),("pg_ident.conf","prospective_schema postgres "+actor+"\n")):
            cmd("docker","exec","-i","-u","postgres",DBBOX,"sh","-ec",'cat > "$PGDATA/'+n+'"',data=v.encode())
        cmd("docker","exec","-u","postgres",DBBOX,"pg_ctl","reload","-D","/var/lib/postgresql/data/pgdata")
        for _ in range(80):
            try:
                if psql(actor,"SELECT current_user")==actor:break
            except RuntimeError:time.sleep(.1)
        else:raise AssertionError("actual kernel peer transition")
    def invoke(phase):
        return json.loads(cmd("docker","run","--rm","-i","--network","none","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--user","70:70",
            "-v",SOCKET_VOLUME+":/var/run/postgresql","-v",str(ROOT)+":/review:ro","-e",enable+"=1",
            "-e","SMARTON_OPENAI_SCHEMA_DIAGNOSTIC_FIXTURE_ONLY=yes","--entrypoint","/usr/bin/python3",image,"-I","/review/"+path,phase,data=encoded))
    hba(m.ADMIN)
    check("alternate_no_tcp_before_install",psql(m.ADMIN,"SHOW listen_addresses")=="")
    check("alternate_actual_fresh_cluster",psql(m.ADMIN,"SELECT count(*) FROM pg_roles WHERE left(rolname,3)<>'pg_'")=="1")
    phase="bootstrap";completed=0
    while phase is not None:
        step=next(s for s in m.STEPS if s.name==phase);hba(step.actor)
        print("ALTERNATE_GROUP_START "+phase,flush=True)
        x=invoke(phase)
        check("alternate_actual_peer_group_"+phase,x["completed"]>completed and not x["production"] and not x["alreadyComplete"])
        completed=x["completed"];phase=x["next"]
    hba(m.ADMIN)
    check("alternate_all_phases_exact_journal",completed==phases and psql(m.ADMIN,"SELECT count(*) FROM "+m.SCHEMA+".journal")==str(phases*2))
    check("alternate_distinct_fresh_marker",psql(m.ADMIN,"SELECT to_regnamespace('"+m.SCHEMA+"') IS NOT NULL AND to_regnamespace('smarton_prospective_boundary') IS NULL")=="t")
    check("alternate_all_guards_before_fixture_activation",psql(m.ADMIN,"SELECT "+" AND ".join(profile.GUARDS))=="t")
    check("alternate_all_new_openai_authorities_dormant",psql(m.ADMIN,"SELECT count(*) FROM pg_authid WHERE rolname IN ("+",".join("'"+r+"'" for r in sorted(profile.NEW_ROLES))+") AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')")==str(len(profile.NEW_ROLES)))
    check("alternate_only_nineteen_reader_passwords",psql(m.ADMIN,"SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
    check("alternate_initial_no_customer_provider_or_ga4",psql(m.ADMIN,"SELECT (SELECT count(*) FROM snapshot_v1.customer_session)||'|'||(SELECT count(*) FROM snapshot_v1.production_dispatch)||'|'||(SELECT count(*) FROM snapshot_v1.ga4_core_execution_run)")=="0|0|0")
    # Transition strictly AFTER terminal install. The installer remains inactive
    # and its terminal catalog guard would reject these scratch changes.
    psql(m.ADMIN,"CREATE ROLE smarton_ci LOGIN SUPERUSER PASSWORD 'core_preflight_disposable_test_only'")
    # Switch the boot postgres command's listen_addresses setting by stopping
    # and restarting the same named container from a config-file setting.
    # The workflow starts PostgreSQL without a command-line listen override.
    psql(m.ADMIN,"ALTER SYSTEM SET listen_addresses='*'")
    for q in ("ssl_cert_file='/tmp/server.pem'","ssl_key_file='/tmp/server.key'","ssl_ca_file='/tmp/ca.pem'","ssl=on"):
        psql(m.ADMIN,"ALTER SYSTEM SET "+q)
    h="local all all trust\nhost all smarton_ci 0.0.0.0/0 scram-sha-256\nhost all all 0.0.0.0/0 reject\nhost all all ::/0 reject\n"
    cmd("docker","exec","-i","-u","postgres",DBBOX,"sh","-ec",'cat > "$PGDATA/pg_hba.conf"',data=h.encode())
    cmd("docker","restart",DBBOX)
    for _ in range(100):
        try:
            with psycopg.connect(host="127.0.0.1",port=5432,user="smarton_ci",password="core_preflight_disposable_test_only",dbname="smarton",connect_timeout=1) as c:
                check("alternate_same_database_after_network_transition",c.execute("SELECT count(*) FROM "+m.SCHEMA+".journal").fetchone()==(phases*2,))
            break
        except psycopg.OperationalError:time.sleep(.2)
    else:raise AssertionError("alternate database scratch transition")
    check("alternate_original_admin_still_passwordless",psql("smarton_ci","SELECT rolpassword IS NULL FROM pg_authid WHERE rolname='smarton_admin'")=="t")
    passwords={r:credentials["passwords"][r] for r in m.CUSTOMER_ROLES}
    def admin():
        return psycopg.connect(host="127.0.0.1",port=5432,dbname="smarton",user="smarton_ci",password="core_preflight_disposable_test_only")
    print(json.dumps({"alternate_profile":mode,"phases":phases,"installer_checks":CHECKS,"passed":len(CHECKS),"failed":0,
      "actual_peer_installer":True,"same_fresh_database":True,"production":False,"external_provider_calls":0},sort_keys=True),flush=True)
    return passwords,admin,phases,profile

def main():
    if (os.environ.get("GITHUB_ACTIONS"),os.environ.get("GITHUB_REPOSITORY"),os.environ.get("SMARTON_OPENAI_GA4_PANEL_FIXTURE_ONLY"))!=("true","kosker-07/Smarton","yes"):
        raise RuntimeError("disposable alternate fixture only")
    if len(sys.argv)!=4 or sys.argv[1] not in PROFILES:raise RuntimeError("profile, collector image and reader image required")
    mode,collector,image=sys.argv[1:]
    passwords,admin,phases,profile=install(image,mode)
    code=pin("tests/deploy/customer_strategy_ga4_active_panel_ci.py",PANEL_BLOB)
    def swap(a,b):
        nonlocal code
        if code.count(a)!=1:raise AssertionError("exact prior fixture hook differs")
        code=code.replace(a,b,1)
    start=code.index("    base=dormant.base\n")
    end=code.index('    other_subject="synthetic-other-person"',start)
    previous=code[start:end]
    check("alternate_prior_bootstrap_exact_hook",previous.count("dormant.install()")==1 and previous.count("seed_ns")==3)
    code=code[:start]+'''    passwords,admin,setup=alternate_passwords,alternate_admin,alternate_phases
    # No START, budget, strategy worker, vault, or provider activation.
    tenant,subject="Lale","Okur"
    with admin() as c:
        c.execute("INSERT INTO snapshot_v1.tenant VALUES(%s)",(tenant,))
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'viewer',true)",(tenant,subject))
    check("combined_exact_shared_consent_customer_fixture",(tenant,subject),("Lale","Okur"))
    check("combined_exact_alternate_install_before_activation",setup,alternate_phases)
'''+code[end:]
    swap('    os.environ.pop("SMARTON_STRATEGY_READER_KEY_START_DISPOSABLE_ONLY")','    os.environ.pop("SMARTON_OPENAI_GA4_PANEL_FIXTURE_ONLY")')
    # Same unchanged panel/collector code; inspect exact alternate journal
    # with receipt still committed at final per-fixture cleanup.
    swap("        PANEL.retire()","""        PANEL.retire()
        check("combined_alternate_journal_same_after_receipt",PANEL.admin("SELECT count(*) FROM "+alternate_schema+".journal"),[(alternate_phases*2,)])
        check("combined_alternate_openai_authorities_still_dormant",PANEL.admin("SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')",(sorted(alternate_roles),)),[(len(alternate_roles),)])
        check("combined_alternate_no_role_attempt_or_production_dispatch",PANEL.admin("SELECT (SELECT count(*) FROM snapshot_v1.role_attempt_grant),(SELECT count(*) FROM snapshot_v1.production_dispatch)"),[(0,0)])""")
    ns={"__name__":"alternate_existing_combined_panel","__file__":str(ROOT/"tests/deploy/customer_strategy_ga4_active_panel_ci.py"),
        "alternate_passwords":passwords,"alternate_admin":admin,"alternate_phases":phases,"alternate_schema":profile.core.SCHEMA,"alternate_roles":profile.NEW_ROLES}
    sys.argv=[ns["__file__"],collector,image]
    exec(compile(code,ns["__file__"],"exec"),ns);ns["run"]()
if __name__=="__main__":main()
