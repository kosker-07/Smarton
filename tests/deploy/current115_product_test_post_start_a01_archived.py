"""Archived115 actual EMPTY-scope compatibility only. Source-review candidate.

No business writes, new role, grant, claim, START, or actual phase1 authority.
This harness uses the already reviewed isolated archived installer root peer.
Only PostgreSQL's four positional placeholder tokens differ from the source
query (psycopg %s -> PREPARE $n); exact reconstruction is checked.
"""
import json,re,subprocess,time
from tests.deploy.current115_product_test_post_start_a01 import (
    PHASE1_SQL,PHASE2_ROLES,verify_phase1,need,
)
from tests.deploy.current115_product_test_continued_host import catalogue_query
from test_current115_product_test_canonical_customer_source import fixture

START_BODY_SHA="3da3d6408950450bf3f70385b399f4f567d90b66d496f2a22d9fc512fe59a178"

def prepared_sql():
    pieces=PHASE1_SQL.split("%s")
    need(len(pieces)==5 and all("$" not in p for p in pieces))
    exact="".join(pieces[i]+("$"+str(i+1) if i<4 else "") for i in range(5))
    need(re.sub(r"\$[1-4]", "%s",exact)==PHASE1_SQL)
    return exact

def actual(root,project,db,sql,dc,creds,profile,check):
    need(re.fullmatch(r"[a-f0-9]{64}",db) is not None and profile.core.ADMIN=="smarton_admin")
    def q(text):
        r=subprocess.run(["docker","exec","-u","postgres",db,"psql","-XAtqw","-v","ON_ERROR_STOP=1","-h","/var/run/postgresql","-d","smarton","-U","smarton_admin","-c","BEGIN READ ONLY; SET LOCAL statement_timeout='5s'; "+text+"; ROLLBACK"],capture_output=True,timeout=10)
        need(r.returncode==0 and len(r.stdout)<=8192)
        return r.stdout.decode("ascii").strip()
    exact=prepared_sql()
    check("post_start_empty_query_only_positional_placeholders",re.sub(r"\$[1-4]","%s",exact)==PHASE1_SQL)
    before=q(catalogue_query())
    role_sql="""SELECT encode(sha256(convert_to(jsonb_agg(jsonb_build_array(a.rolname::text,a.rolcanlogin,a.rolpassword IS NULL,
       a.rolsuper,a.rolinherit,a.rolcreaterole,a.rolcreatedb,a.rolreplication,a.rolbypassrls,
       has_database_privilege(a.oid,'smarton','CONNECT'),r.rolconfig) ORDER BY a.rolname)::text,'UTF8')),'hex') FROM pg_authid a JOIN pg_roles r ON r.oid=a.oid"""
    role_before=q(role_sql)
    need(re.fullmatch(r"[a-f0-9]{64}",before) is not None and re.fullmatch(r"[a-f0-9]{64}",role_before) is not None)
    check("post_start_empty_root_peer_readonly",q("SELECT current_database()||'|'||current_user||'|'||session_user||'|'||current_setting('transaction_read_only')||'|'||(inet_client_addr() IS NULL)::text")=="smarton|smarton_admin|smarton_admin|on|true")
    check("post_start_empty_archived_start_exact_body",q("SELECT encode(sha256(convert_to(prosrc,'UTF8')),'hex') FROM pg_proc WHERE oid=to_regprocedure('snapshot_v1.start_customer_strategy(text,text,integer)')")==START_BODY_SHA)
    # Fixed absent scope: no customer identifier or approval from external input.
    query="PREPARE phase1_empty(text,text,text,text[]) AS "+exact+"; SELECT parameter_types::text FROM pg_prepared_statements WHERE name='phase1_empty'; EXECUTE phase1_empty('absent-phase2-tenant','absent-phase2-subject',repeat('0',48),ARRAY['absent-phase2-actor']::text[])"
    response=q(query).splitlines()
    check("post_start_empty_actual_parameter_types",len(response)==2 and response[0]=="{text,text,text,text[]}")
    rows=json.loads(response[1])
    expected={name:None for name in ("run","jobs","request_until","grant","policy","limit","principals","actors")}
    expected["counts"]=[0]*13
    check("post_start_empty_actual_query_shape_and_no_history",rows==expected)
    _,_,binding,_,_=fixture()
    try:
        verify_phase1(rows,binding=binding,now=int(time.time()),expected_deadline_us=0)
    except ValueError:
        denied=True
    else:
        denied=False
    check("post_start_empty_actual_metadata_refused",denied)
    check("post_start_empty_no_role_catalogue_drift",q(catalogue_query())==before and q(role_sql)==role_before)
    check("post_start_empty_only_original_reader_passwords",q("SELECT count(*) FROM pg_authid WHERE rolpassword IS NOT NULL")=="19")
    check("post_start_empty_actual_metadata_still_empty",q(query).splitlines()==response)
    print(json.dumps(dict(actual_archived_pg_empty_scope=True,phase1_positive=False,actual_start=False,actual_customer=False,
        actual_authorization=False,role_activation=False,provider=False,production=False),sort_keys=True),flush=True)

if __name__=="__main__":
    from customer_prospective115_host_compose_ci import main
    main(runtime_test=actual)
