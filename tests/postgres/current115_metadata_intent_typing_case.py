"""Disposable PG16 only: exact SQL intent parser vs pure Python scalar typing.

No current115 migration, customer, role, ledger, approval, credential or
provider state. Isolated minimal schema, exact source function bodies.
"""
from hashlib import sha256
import importlib.util,json,os,secrets,subprocess,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
IMAGE="postgres@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
def sha(s):return sha256(s.encode("ascii")).hexdigest()
def run(*args,data=None):
    r=subprocess.run(args,input=data,capture_output=True,timeout=30)
    if r.returncode:raise AssertionError("isolated parser fixture command failed")
    return r.stdout.decode().strip()
def extract(path,name):
    source=(ROOT/path).read_text()
    start=source.index("CREATE FUNCTION "+name+"(")
    body=source.index("AS $f$",start)+6
    end=source.index("$f$;",body)+4
    return source[start:end]
def main():
    assert os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")=="kosker-07/Smarton"
    assert os.getenv("SMARTON_METADATA_INTENT_TYPING_DISPOSABLE_ONLY")=="yes"
    name="smarton-intent-typing-"+secrets.token_hex(6)
    token=secrets.token_hex(16);created=False
    checks=[]
    def check(k,v):
        if v is not True:raise AssertionError(k)
        checks.append(k)
    try:
        run("docker","run","-d","--name",name,"--network","none","--label","smarton.synthetic.intent="+token,
            "-e","POSTGRES_USER=typing_admin","-e","POSTGRES_DB=typing_only","-e","POSTGRES_PASSWORD="+secrets.token_hex(32),
            IMAGE,"-c","listen_addresses=","-c","log_statement=none","-c","log_min_error_statement=panic");created=True
        for _ in range(100):
            p=subprocess.run(["docker","exec",name,"sh","-ec",'test "$(cat /proc/1/comm)" = postgres && pg_isready -U typing_admin -d typing_only >/dev/null'],capture_output=True,timeout=3)
            if p.returncode==0:break
            time.sleep(.1)
        else:raise AssertionError("synthetic parser startup")
        d=json.loads(run("docker","inspect",name))[0]
        check("parser_container_network_none",d["HostConfig"]["NetworkMode"]=="none" and not d["HostConfig"]["PortBindings"] and d["Config"]["Labels"]["smarton.synthetic.intent"]==token)
        def sql(q):
            return run("docker","exec","-i",name,"psql","-XAtw","-v","ON_ERROR_STOP=1","-U","typing_admin","-d","typing_only","-f","-",data=(q+"\n").encode())
        stage=extract("internal/db/customer_strategy_dispatch_v1.proposal.sql","snapshot_v1.customer_strategy_stage_key")
        parser=extract("internal/db/current115_metadata_admission_v1.proposal.sql","current115_metadata_admission_v1.parse_intent")
        sql("CREATE SCHEMA snapshot_v1; CREATE SCHEMA current115_metadata_admission_v1; "+stage+"\n"+parser)
        check("exact_pg16_parser_only",sql("SELECT current_setting('server_version_num')::int/10000")== "16")
        spec=importlib.util.spec_from_file_location("synthetic_metadata_typing_fixture",ROOT/"tests/unit/test_current115_a01_metadata_review_intent.py")
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        from internal.runtime.current115_a01_metadata_review_intent import prepare_review_intent,PURPOSE
        v=mod.fixture()
        intent=prepare_review_intent(v,now=mod.NOW)
        raw=intent.canonical_record.decode("ascii")
        def parse(raw):
            assert "$fixture$" not in raw
            return sql("SELECT current115_metadata_admission_v1.parse_intent($fixture$"+raw+"$fixture$,'"+sha(raw)+"') IS NOT NULL")=="t"
        check("parser_exact_pure_fixture",parse(raw))
        invalid=(("request_key",123456789012345678901234567890123456789012345678),("job_id",123456789012345678901234567890123456789012345678),
            ("attempt_id",12345678901234567890123456789012),("profile_cluster_identifier",12345678901234567890),
            ("credential_generation",10**12),("owner_review_until",10**12),("actual_broker_epoch",1),
            ("request_sha",1),("generation",True),("native_approval_until",1.5),("broker_binding_present",True))
        for field,value in invalid:
            bad=dict(v,**{field:value});rejected=False
            try:prepare_review_intent(bad,now=mod.NOW)
            except ValueError:rejected=True
            raw_bad=json.dumps({"purpose":PURPOSE,"intent":bad},sort_keys=True,separators=(",",":"))
            check("parser_both_reject_"+field,rejected and not parse(raw_bad))
        check("parser_no_canonical_tables",sql("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','current115_metadata_admission_v1') AND c.relkind='r'")=="0")
    finally:
        if created:
            d=json.loads(run("docker","inspect",name))[0]
            if d["Config"]["Labels"]["smarton.synthetic.intent"]!=token:raise AssertionError("unexpected synthetic container")
            run("docker","rm","-fv",name)
            check("parser_actual_container_destroyed",subprocess.run(["docker","inspect",name],capture_output=True,timeout=5).returncode!=0)
    print(json.dumps({"synthetic_pg16_intent_typing_only":True,"checks":checks,"passed":len(checks),"failed":0,"actual_current115":False,"enrollment":0,"provider":0,"production":False},sort_keys=True))
if __name__=="__main__":main()
