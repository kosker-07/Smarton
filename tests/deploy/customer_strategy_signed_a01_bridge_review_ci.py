"""Exact historical 95-phase product + real, dormant-safe A01 preparation boundary.
Synthetic GitHub-hosted scratch only; no source, provider, spend or acceptance fabricated.
"""
from hashlib import sha1,sha256
from pathlib import Path
import json,os,re,secrets,sys
import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tests/deploy"))
PROFILE="tests/deploy/customer_strategy_openai_a02_dormant_start_panel_ci.py"
GATE="customer_strategy_manifest_gate"
CHECKS=[]
def check(name,actual,expected=True):
    if name in CHECKS or actual!=expected:raise AssertionError(name)
    CHECKS.append(name)
def exact(path,digest):
    p=ROOT/path
    raw=p.read_bytes()
    if sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()!=digest:
        raise RuntimeError("historical source pin differs: "+path)
    return raw.decode()
def swap(code,a,b):
    if code.count(a)!=1:raise RuntimeError("exact historical fixture hook differs")
    return code.replace(a,b,1)
def resolve_a01(panel,tenant,subject,key):
    """Offline synthetic operator route resolves the committed root, not caller job ID."""
    if (tenant,subject)!=(panel.tenant,panel.subject) or not re.fullmatch(r"[a-f0-9]{48}",key):return None
    rows=panel.admin("""SELECT x.job_key FROM snapshot_v1.customer_strategy_request r
       JOIN snapshot_v1.customer_strategy_run u USING(tenant_id,subject,request_key)
       JOIN snapshot_v1.customer_strategy_run_job x USING(tenant_id,subject,request_key)
       JOIN snapshot_v1.customer_strategy_manifest m USING(tenant_id,subject,request_key)
       JOIN snapshot_v1.queue_job q ON (q.tenant_id,q.subject,q.request_key)=(x.tenant_id,x.subject,x.job_key)
       WHERE (r.tenant_id,r.subject,r.request_key)=(%s,%s,%s) AND x.stage='A01'
       AND q.state='PLANNED' AND q.generation=0 AND u.operator=m.operator_actor
       AND u.operator<>m.owner_actor AND m.owner_actor<>r.subject AND u.operator<>r.subject
       AND snapshot_v1.customer_strategy_manifest_map_exact(r.tenant_id,r.subject,r.request_key)
       AND snapshot_v1.customer_strategy_run_open(r.tenant_id,r.subject,x.job_key)
       AND NOT EXISTS(SELECT FROM snapshot_v1.customer_strategy_manifest_revoked z
           WHERE (z.tenant_id,z.subject,z.request_key)=(r.tenant_id,r.subject,r.request_key))""",(tenant,subject,key))
    want=sha256(("customer-strategy-stage-1|"+key+"|A01").encode()).hexdigest()[:48]
    if rows!=[(want,)]:return None
    return want
def bridge(panel,key,envelope,cmd):
    t,s=panel.tenant,panel.subject
    j=resolve_a01(panel,t,s,key)
    check("signed_root_resolves_canonical_A01",isinstance(j,str) and j!=key)
    check("wrong_root_denied",resolve_a01(panel,t,s,"0"*48),None)
    check("wrong_subject_denied",resolve_a01(panel,t,panel.other_subject,key),None)
    check("wrong_tenant_denied",resolve_a01(panel,panel.other_tenant,s,key),None)
    check("A01_seams_intact",panel.admin("SELECT snapshot_v1.manifest_a01_runtime_pins(),snapshot_v1.manifest_a01_runtime_seams()"),[(True,True)])
    check("gate_initially_dormant",panel.admin("SELECT rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT') FROM pg_authid WHERE rolname=%s",(GATE,)),[(True,)])
    prefix=panel.pem/GATE
    cmd("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+GATE,"-keyout",str(prefix)+".key","-out",str(prefix)+".csr")
    cmd("openssl","x509","-req","-days","1","-in",str(prefix)+".csr","-CA",str(panel.pem/"ca.pem"),"-CAkey",str(panel.pem/"ca.key"),"-CAserial",str(panel.pem/"ca.srl"),"-extfile",str(panel.pem/"client.ext"),"-out",str(prefix)+".crt")
    Path(str(prefix)+".key").chmod(0o600)
    pw=secrets.token_hex(32)
    with panel.pg.admin_connect("smarton") as c:
        c.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(GATE),sql.Literal(pw)))
        c.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(GATE)))
    try:
        with panel.pg.connect("snapshot_owner",panel.pg.ROLES["snapshot_owner"]) as c:
            c.execute("SELECT set_config('smarton.run_tenant',%s,true),set_config('smarton.request_subject',%s,true)",(t,s))
            c.execute("INSERT INTO snapshot_v1.customer_strategy_manifest_gate_binding VALUES(%s,%s,%s,%s)",(GATE,t,s,key));c.commit()
        check("gate_exact_single_root_binding",panel.admin("SELECT gate_login::text,tenant_id,subject,request_key FROM snapshot_v1.customer_strategy_manifest_gate_binding"),[(GATE,t,s,key)])
        base=dict(host="127.0.0.1",port=5432,dbname="smarton",user=GATE,password=pw,connect_timeout=5)
        try:
            with psycopg.connect(**base,sslmode="disable"):pass
        except psycopg.OperationalError:check("gate_password_only_refused",True)
        else:raise AssertionError("gate password-only permitted")
        def call(fn,identity,plan):
            with psycopg.connect(**base,sslmode="verify-full",sslrootcert=str(panel.pem/"ca.pem"),sslcert=str(prefix)+".crt",sslkey=str(prefix)+".key") as c:
                check(fn+"_exact_mtls_"+str(len(CHECKS)),c.execute("SELECT session_user,current_database(),ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone(),(GATE,"smarton",True))
                result=c.execute("SELECT snapshot_v1."+fn+"(%s,%s,%s,%s,%s,%s)",(*identity,Jsonb(envelope["A01"]),Jsonb(plan))).fetchone()
                c.commit();return result
        # Metadata-only manifest intentionally has neither an independently
        # approved execution plan nor attested source, vault or budget.
        for name,ident in (("exact_A01",(t,s,key,j)),("wrong_job",(t,s,key,key)),("wrong_root",(t,s,"0"*48,j)),("wrong_subject",(t,panel.other_subject,key,j)),("wrong_tenant",(panel.other_tenant,s,key,j))):
            check(name+"_prepare_canonical_refused",call("prepare_manifest_a01",ident,{}),(False,))
        check("derive_without_preparation_or_hold_refused",call("derive_manifest_a01",(t,s,key,j),{}),(False,))
        check("no_stage_use_preparation_hold_attempt_provider_rows",panel.admin("""SELECT
          (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_used),
          (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a01_prepared),
          (SELECT count(*) FROM snapshot_v1.a01_hold_approval),
          (SELECT count(*) FROM snapshot_v1.a01_hold_binding),
          (SELECT count(*) FROM snapshot_v1.role_attempt_grant),
          (SELECT count(*) FROM snapshot_v1.production_provider_approval),
          (SELECT count(*) FROM snapshot_v1.production_dispatch)"""),[(0,0,0,0,0,0,0)])
        check("A01_actual_queue_still_planned",resolve_a01(panel,t,s,key),j)
    finally:
        with panel.pg.admin_connect("smarton") as c:
            c.execute(sql.SQL("REVOKE CONNECT ON DATABASE smarton FROM {}").format(sql.Identifier(GATE)))
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(GATE)))
    check("gate_retired",panel.admin("SELECT rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT') FROM pg_authid WHERE rolname=%s",(GATE,)),[(True,)])
    print(json.dumps({"actual_signed_request_A01_bridge":True,"actual_A01_prepare_RPC":True,"actual_A01_prepared":False,"actual_A01_accepted":False,"production":False,"provider_calls":0,"checks":CHECKS,"passed":len(CHECKS),"failed":0}),flush=True)

def main():
    if (os.environ.get("GITHUB_ACTIONS"),os.environ.get("GITHUB_REPOSITORY"),os.environ.get("SMARTON_SIGNED_A01_BRIDGE_DISPOSABLE_ONLY"))!=("true","kosker-07/Smarton","yes"):
        raise RuntimeError("disposable exact signed A01 bridge only")
    os.environ.pop("SMARTON_SIGNED_A01_BRIDGE_DISPOSABLE_ONLY")
    code=exact(PROFILE,"586d6d7d3ae0b65f4defc340926829241a4a96db")
    import customer_strategy_openai_v4_start_panel_ci as v4
    v4_source=exact("tests/deploy/customer_strategy_openai_v4_start_panel_ci.py","89ed3e3778ca6a6a80e8a9a38cafc8a1a307beda")
    # Inject into the actual signed-browser flow, retaining previous checks.
    anchor='            status(view,"WORKING","v4_own_tr_started_pending",refresh=True,button_enabled=False)'
    v4_source=swap(v4_source,anchor,'            bridge(panel,key,envelope,cmd)\n'+anchor)
    ns=dict(vars(v4));ns["bridge"]=bridge;ns["__name__"]="review_signed_A01_v4_bridge"
    exec(compile(v4_source,v4.__file__,"exec"),ns)
    v4.run_strategy=ns["run_strategy"]
    old_extend=v4.extend_panel
    def extend_panel(source):
        source=old_extend(source)
        return swap(source,'for r in sorted(SIX|{"customer_strategy_starter","customer_strategy_dispatcher"}))','for r in sorted(SIX|{"customer_strategy_starter","customer_strategy_dispatcher","customer_strategy_manifest_gate"}))')
    v4.extend_panel=extend_panel
    ns={"__name__":"review_signed_A01_exact_dormant","__file__":str(ROOT/PROFILE)}
    exec(compile(code,ns["__file__"],"exec"),ns);ns["main"]()
if __name__=="__main__":main()
