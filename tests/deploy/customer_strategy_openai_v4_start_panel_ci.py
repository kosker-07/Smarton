"""Actual V4 local-peer 89-phase catalog, native GA4 collector, signed TR/EN
customer request, independent one-shot START/round, metadata-only OpenAI
manifest, no accepted draft. No provider key, paid call, attempt, budget
reservation, publishing, real customer or live activation. Exact prior
fixtures and product source are unchanged.
"""
from hashlib import sha1,sha256
from pathlib import Path
from urllib.parse import urlsplit
import json,os,re,secrets,sys,time
from psycopg import sql
from psycopg.types.json import Jsonb
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tests/deploy"))
from internal.runtime.openai_managed_preflight import OpenAIReviewedConfiguration

PRIOR="tests/deploy/customer_strategy_openai_ga4_panel_ci.py"
PRIOR_BLOB="0f7c778ead03421ae587691b991245954f78a78d"
OPERATOR="tests/postgres/customer_strategy_operator_root_fixture.py"
OPERATOR_BLOB="507e74ca7f14045b234cd6a82482c3cdfedb9910"
OPERATOR_ROLES=frozenset(("customer_strategy_starter","customer_strategy_dispatcher"))
LIMIT="customer_strategy_limit_admin"
TEMP=OPERATOR_ROLES|{LIMIT}
STAGES=("A01","A02","A13","A14","GM")
CHECKS=[]
def check(name,actual,expected=True):
    if name in CHECKS or actual!=expected:raise AssertionError(name+" "+repr(actual)[:160])
    CHECKS.append(name)
def pin(path,want):
    raw=(ROOT/path).read_bytes()
    check("exact_fixture_pin_"+path,sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),want)
    return raw.decode()
def run_strategy(panel,prior_check,cmd):
    # Scratch-only POLICY and START identities, separate from actual signed
    # customer and independent native GA4 reviewer. No budget or vault rows.
    tenant,subject=panel.tenant,panel.subject
    owner,operator="synthetic-strategy-owner","synthetic-strategy-operator"
    check("v4_canonical_ga4_receipt_before_request",panel.receipt is not None)
    check("v4_initial_operator_authorities_dormant",panel.admin("SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')",(sorted(TEMP),)),[(3,)])
    with panel.pg.admin_connect("smarton") as c:
        c.execute("INSERT INTO snapshot_v1.membership VALUES(%s,%s,'customer_strategy_owner',true),(%s,%s,'customer_strategy_operator',true)",(tenant,owner,tenant,operator))
        c.execute("INSERT INTO snapshot_v1.queue_grant VALUES(%s,%s,true,clock_timestamp()+interval '6 hours')",(tenant,subject))
        for role in sorted(TEMP):
            password="fixture_"+secrets.token_hex(32);panel.passwords[role]=password
            panel.pg.ROLES[role]=password
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role),sql.Literal(password)))
            c.execute(sql.SQL("GRANT CONNECT ON DATABASE smarton TO {}").format(sql.Identifier(role)))
    try:
        with panel.pg.connect("snapshot_owner",panel.pg.ROLES["snapshot_owner"]) as c:
            c.execute("SELECT set_config('smarton.tenant',%s,true)",(tenant,))
            c.execute("INSERT INTO snapshot_v1.customer_strategy_principal(duty,tenant_id,actor) VALUES('POLICY',%s,%s),('START',%s,%s)",(tenant,owner,tenant,operator));c.commit()
        with panel.pg.connect(LIMIT,panel.passwords[LIMIT]) as c:
            check("v4_independent_policy_limit",c.execute("SELECT snapshot_v1.set_customer_strategy_limit(1,3,clock_timestamp()+interval '1 day')").fetchone(),(1,));c.commit()
        for role in sorted(OPERATOR_ROLES):
            prefix=panel.pem/role
            cmd("openssl","req","-newkey","rsa:2048","-nodes","-subj","/CN="+role,"-keyout",str(prefix)+".key","-out",str(prefix)+".csr")
            cmd("openssl","x509","-req","-days","1","-in",str(prefix)+".csr","-CA",str(panel.pem/"ca.pem"),"-CAkey",str(panel.pem/"ca.key"),"-CAserial",str(panel.pem/"ca.srl"),"-extfile",str(panel.pem/"client.ext"),"-out",str(prefix)+".crt")
            Path(str(prefix)+".key").chmod(0o600)
        pins=[sha256(x509.load_pem_x509_certificate(p.read_bytes()).public_bytes(Encoding.DER)).hexdigest() for p in panel.pem.glob("*.crt")]
        check("v4_operators_distinct_client_certificates",len(pins)==len(set(pins)))
        def op(mode,key,variant="normal"):
            role="customer_strategy_starter" if mode=="start" else "customer_strategy_dispatcher"
            plan={"purpose":"customer-strategy-operator-once-v1","mode":mode,"subject":subject,"expires_at":int(time.time())+180}
            if mode=="start":plan.update(request_key=key,minutes=240)
            else:plan.update(tenant=tenant)
            inp={"fixture":"disposable-strategy-operator-mtls-v1","plan":plan,"variant":variant,"password":panel.passwords[role],
              "ca":(panel.pem/"ca.pem").read_text(),"cert":(panel.pem/(role+".crt")).read_text(),"key":(panel.pem/(role+".key")).read_text()}
            answer=json.loads(cmd("sudo","-n",sys.executable,"-B",str(ROOT/OPERATOR),data=json.dumps(inp).encode(),timeout=90))
            check("v4_root_fd_operator_"+mode+"_"+variant+"_"+str(len(CHECKS)),answer.get("actual_root_fd_process"),True)
            return answer.get("outcome")
        path="/v1/customer/strategy/request-status"
        draft="/v1/customer/strategy/approved-draft"
        req="/v1/customer/strategy/request"
        def say(view,k):return view.page.evaluate("async ([l,k])=>(await import('/customer/locale.mjs')).text(l,k)",[view.lang,k])
        def query(view,p,method="GET",extra=None):
            return view.page.evaluate("""async ([p,m,h])=>{const s=await fetch('/v1/session/status',{cache:'no-store'}).then(r=>r.json());const r=await fetch(p,{method:m,cache:'no-store',credentials:'same-origin',headers:{'x-smarton-session-view':s.viewTag,...(h||{})}});return [r.status,await r.json()]}""",[p,method,extra])
        def open_strategy(view):
            view.page.get_by_role("navigation").get_by_role("button",name=view.text["views"][1],exact=True).click()
        def status(view,wanted,tag,refresh=False,button_enabled=None):
            page=view.page
            if refresh:
                with page.expect_response(lambda r:urlsplit(r.url).path==path) as e:page.get_by_role("button",name=say(view,"strategy.request_state.read"),exact=True).click()
                check(tag+"_actual_refresh_http",e.value.status,200)
            row=page.locator("[data-strategy-request-state]")
            page.wait_for_function("([s])=>document.querySelector('[data-strategy-request-state]')?.dataset.strategyRequestState===s",arg=[wanted])
            check(tag+"_request_state_exact",query(view,path),[200,{"state":wanted}])
            check(tag+"_translated_state",row.inner_text(),say(view,"strategy.request_state."+wanted))
            if button_enabled is not None:check(tag+"_request_button_enabled",page.get_by_role("button",name=say(view,"strategy.request"),exact=True).is_enabled(),button_enabled)
            cross=tag.startswith("v4_other_")
            actual_draft=query(view,draft)
            if cross:
                check(tag+"_no_fake_draft_http",actual_draft,[403,{}])
            else:check(tag+"_no_fake_draft_http",actual_draft,[404,{}])
            with page.expect_response(lambda r:urlsplit(r.url).path==draft) as e:page.get_by_role("button",name=say(view,"gm.draft.read"),exact=True).click()
            check(tag+"_draft_ui_http",e.value.status,actual_draft[0])
            area=page.locator("[data-gm-customer-draft]")
            if not cross:area.get_by_text(say(view,"gm.draft.unavailable"),exact=True).wait_for()
            else:check(tag+"_no_other_draft_content",area.get_by_text(say(view,"gm.draft.objective"),exact=True).count()+area.get_by_text(say(view,"gm.draft.recommendations"),exact=True).count(),0)
            final=query(view,"/v1/customer/strategy/final-status")
            safe=final[0]==200 and final[1].get("generationAuthorized") is False and final[1].get("executionAuthorized") is False and final[1].get("state")!="ACCEPTED_SHOWN"
            check(tag+"_no_final_authority",safe or (cross and final in ([403,{}],[404,{}])))
        view=panel.enter("tr","customer")
        try:
            open_strategy(view);status(view,"NONE","v4_own_tr_initial",button_enabled=True)
            page=view.page
            with page.expect_response(lambda r:urlsplit(r.url).path==req and r.request.method=="POST") as e:page.get_by_role("button",name=say(view,"strategy.request"),exact=True).click()
            response=e.value;key=response.request.headers.get("x-smarton-request-key")
            check("v4_signed_browser_bodyless_request_accepted",response.status==202 and response.request.post_data is None and type(key) is str and bool(re.fullmatch(r"[0-9a-f]{48}",key)))
            check("v4_exact_browser_key_committed",panel.admin("SELECT tenant_id,subject,request_key FROM snapshot_v1.customer_strategy_request"),[(tenant,subject,key)])
            status(view,"QUEUED","v4_own_tr_before_start",refresh=True,button_enabled=False)
            check("v4_no_job_before_independent_start",panel.admin("SELECT count(*) FROM snapshot_v1.queue_job"),[(0,)])
            check("v4_wrong_os_uid_denied",op("start",key,"wrong_uid"),"HOLD")
            check("v4_start_without_owner_window_refused",op("start",key),"REFUSED")
            with panel.pg.connect(LIMIT,panel.passwords[LIMIT]) as c:
                check("v4_independent_owner_run_window",c.execute("SELECT snapshot_v1.set_customer_strategy_run_window(240,clock_timestamp()+interval '1 day')").fetchone(),(1,));c.commit()
            check("v4_actual_same_browser_start",op("start",key),"STARTED")
            check("v4_actual_same_browser_start_replay_closed",op("start",key),"ALREADY")
            check("v4_actual_same_browser_dispatch_round",op("round",key),"STARTED")
            stages=panel.admin("""SELECT x.stage,j.state,j.generation FROM snapshot_v1.customer_strategy_run_job x JOIN snapshot_v1.queue_job j ON (j.tenant_id,j.subject,j.request_key)=(x.tenant_id,x.subject,x.job_key) WHERE (x.tenant_id,x.subject,x.request_key)=(%s,%s,%s) ORDER BY x.stage""",(tenant,subject,key))
            check("v4_exact_five_planned_jobs_zero_generation",stages,[(s,"PLANNED",0) for s in STAGES])
            # This is only a schema-admitted metadata envelope, not a current
            # stage approval, source verification, credential or spend permit.
            # Deliberately unbound fictional refs cannot satisfy any derivation.
            envelope={}
            for stage in STAGES:
                d=lambda value:sha256(("disposable-unattested:"+stage+":"+value).encode()).hexdigest()
                cfg=OpenAIReviewedConfiguration(tenant,"openai","gpt-4.1-mini",d("tokenizer"),d("pricing"),4096,256,1,1,int(time.time())+1800)
                envelope[stage]={"provider":"openai","model":cfg.model,"config_sha":cfg.commitment(),"credential_ref":"ref-unbound-fixture-"+stage,"credential_generation":1,"source_version_sha":d("not-an-attested-source"),"purpose":"strategy-draft:"+stage,"cap_micro":1000}
            with panel.pg.connect(LIMIT,panel.passwords[LIMIT]) as c:
                check("v4_actual_policy_manifest_metadata_accepted",c.execute("SELECT snapshot_v1.approve_customer_strategy_manifest(%s,%s,clock_timestamp()+interval '30 minutes',5000,%s)",(subject,key,Jsonb(envelope))).fetchone(),(True,));c.commit()
            check("v4_exact_openai_manifest_metadata_persisted",panel.admin("SELECT envelope FROM snapshot_v1.customer_strategy_manifest WHERE (tenant_id,subject,request_key)=(%s,%s,%s)",(tenant,subject,key)),[(envelope,)])
            status(view,"WORKING","v4_own_tr_started_pending",refresh=True,button_enabled=False)
            duplicate=query(view,req,"POST",{"x-smarton-csrf":"1","x-smarton-request-key":secrets.token_hex(24)})
            check("v4_new_duplicate_request_denied",duplicate[0],429)
        finally:view.close()
        for who,wanted,tag in (("customer","WORKING","v4_own_en_started_pending"),("other-tenant","NONE","v4_other_tenant_no_request"),("stranger","NONE","v4_other_person_no_request")):
            view=panel.enter("en",who)
            try:open_strategy(view);status(view,wanted,tag,button_enabled=False if wanted=="WORKING" else None)
            finally:view.close()
        check("v4_exactly_one_strategy_request_and_manifest",panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_request),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest)"),[(1,1)])
        check("v4_no_prepared_A01_no_late_A02_plan",panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a01_prepared),(SELECT count(*) FROM snapshot_v1.customer_strategy_manifest_a02_plan)"),[(0,0)])
        check("v4_no_actual_vault_budget_dispatch_usage_or_attempt_grants",panel.admin("SELECT (SELECT count(*) FROM snapshot_v1.customer_api_vault),(SELECT count(*) FROM snapshot_v1.budget),(SELECT count(*) FROM snapshot_v1.production_provider_approval),(SELECT count(*) FROM snapshot_v1.production_dispatch),(SELECT count(*) FROM snapshot_v1.production_usage_receipt),(SELECT count(*) FROM snapshot_v1.role_attempt_grant)"),[(0,0,0,0,0,0)])
    finally:
        with panel.pg.admin_connect("smarton") as c:
            for role in sorted(TEMP):
                c.execute(sql.SQL("REVOKE CONNECT ON DATABASE smarton FROM {}").format(sql.Identifier(role)))
                c.execute(sql.SQL("ALTER ROLE {} PASSWORD NULL").format(sql.Identifier(role)))
    check("v4_temporary_three_strategy_authorities_retired",panel.admin("SELECT count(*) FROM pg_authid WHERE rolname=ANY(%s) AND rolpassword IS NULL AND NOT has_database_privilege(oid,'smarton','CONNECT')",(sorted(TEMP),)),[(3,)])
    prior_check("combined_v4_signed_strategy_request_start_and_manifest_metadata",True)
    print(json.dumps({"actual_v4_signed_customer_request_start_round":True,"actual_five_planned_jobs":True,"actual_manifest_metadata_only":True,"actual_accepted_draft":False,"late_A02_plan_derived":False,"actual_customer":False,"provider_calls":0,"production":False,"passed":len(CHECKS),"failed":0,"checks":CHECKS},sort_keys=True),flush=True)

def extend_panel(code):
    def swap(a,b):
        nonlocal code
        if code.count(a)!=1:raise AssertionError("exact old panel fixture hook")
        code=code.replace(a,b,1)
    swap('for r in sorted(SIX))','for r in sorted(SIX|{"customer_strategy_starter","customer_strategy_dispatcher"}))')
    swap('for r in sorted(OPERATORS|{ADMIN}))','for r in sorted(OPERATORS|{ADMIN,"customer_strategy_limit_admin"}))')
    marker='        check("combined_exact_single_observation_after_reads",self.admin("SELECT count(*) FROM snapshot_v1.ga4_live_observation"),[(1,)])'
    swap(marker,marker+'\n        run_strategy(self,check,cmd)')
    return code

def main():
    if len(sys.argv)!=4 or sys.argv[1]!="v4" or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("GITHUB_REPOSITORY")!="kosker-07/Smarton":raise RuntimeError("V4 scratch only")
    pin(OPERATOR,OPERATOR_BLOB);code=pin(PRIOR,PRIOR_BLOB)
    anchor='    ns={"__name__":"alternate_existing_combined_panel"'
    if code.count(anchor)!=1:raise AssertionError("prior alternate exact hook")
    code=code.replace(anchor,'    code=extend_panel(code)\n'+anchor,1)
    a='"alternate_passwords":passwords,"alternate_admin":admin,'
    if code.count(a)!=1:raise AssertionError("prior exact namespace")
    code=code.replace(a,'"run_strategy":run_strategy,'+a,1)
    ns={"__name__":"v4_prior_exact_alternate","__file__":str(ROOT/PRIOR),"extend_panel":extend_panel,"run_strategy":run_strategy}
    exec(compile(code,ns["__file__"],"exec"),ns);ns["main"]()
if __name__=="__main__":main()
