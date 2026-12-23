"""052 review-only process-specific startup contract, no provider invocation.

No environment-controlled module loading, no legacy/fixture bypass, no secrets
in logs, no authority mutations. Canonical A13 process remains separate.
"""
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import json, os, re
from internal.runtime.worker import WorkerScope
from internal.runtime.worker_authority import read_secret

ROOT=Path('/run/secrets')
PLAN='smarton-process-authorization'
CA='smarton-db-ca.pem'
REVIEW_MANIFEST_SHA='c5b8990010fed72fc312522bf03e315a20c01ce762f2e18580d391466b486ce1'
COMMON_WORKER=('queue_runtime','role_attempt_runtime','production_usage_reviewer')
PROCESS_ROLES={
    'A01_WORKER':COMMON_WORKER+('a01_plan_reader','a01_source_reader','a01_promotion_writer'),
    'A02_WORKER':COMMON_WORKER+('a02_plan_reader','a02_source_reader','a01_derived_reader','a02_promotion_writer'),
    'A14_WORKER':COMMON_WORKER+('a14_plan_reader','a14_worker_reader','a14_promotion_writer'),
    'GM_WORKER':COMMON_WORKER+('gm_input_reader','gm_promotion_writer'),
    'A01_PLANNER':('a01_plan_reader','a01_source_reader','a01_hold_writer'),
    'A02_PLANNER':('a02_plan_reader','a02_source_reader','a01_derived_reader','a02_hold_writer'),
    'A14_PLANNER':('a14_plan_reader','a14_worker_reader','a14_hold_writer'),
    'GM_PLANNER':('gm_input_reader','gm_hold_writer'),
    'A01_EVIDENCE_REVIEW':('a01_review_source_reader','artifact_evidence_writer','artifact_reader'),
    'A02_A14_EVIDENCE_REVIEW':('a02a14_review_reader','artifact_evidence_writer','artifact_reader'),
    'A01_INDEPENDENT_REVIEW':('a01_review_source_reader','artifact_reviewer','artifact_reader','queue_reviewer'),
    'A02_A14_INDEPENDENT_REVIEW':('a02a14_review_reader','artifact_reviewer','artifact_reader','queue_reviewer'),
    'GM_INDEPENDENT_REVIEW':('gm_final_review_writer',), # 051 separate, blocked below
}
_HEX=re.compile('[a-f0-9]{64}',re.ASCII)
_ID=re.compile('[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
DB_RE=re.compile('[A-Za-z0-9_]{1,63}',re.ASCII)
_HOST=re.compile('[A-Za-z0-9.-]{1,253}',re.ASCII)
class StartupBlocked(RuntimeError):pass
def need(q,reason):
    if not q:raise StartupBlocked(reason)
def pairs(v):
    obj=dict(v);need(len(obj)==len(v),'duplicate_config_field');return obj
def parse(raw):return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:need(False,'invalid_constant'))
def dsn_name(role):
    return 'smarton-role-attempt-dsn' if role=='role_attempt_runtime' else 'smarton-'+role.replace('_','-')+'-dsn'
def inventory(process):
    need(process in PROCESS_ROLES,'unknown_process')
    return frozenset({PLAN,CA,*[dsn_name(r) for r in PROCESS_ROLES[process]]})
@dataclass(frozen=True,repr=False)
class Plan:
    process:str
    scope:WorkerScope
    database:str
    job:str
    generation:int
    scope_grant:str
    scope_generation:int
    role_job_sha:str
    source_manifest_sha:str
def read_plan(raw):
    v=parse(raw)
    need(type(v)is dict and set(v)=={'process','tenant','subject','actor','database','job','generation','scopeGrant','scopeGeneration','roleJobSHA256','sourceManifestSHA256'},'process_plan_shape')
    need(type(v['process'])is str and v['process'] in PROCESS_ROLES,'unknown_process')
    need(type(v['database'])is str and DB_RE.fullmatch(v['database']),'database_name')
    need(all(type(v[k])is str and _ID.fullmatch(v[k]) for k in ('job','scopeGrant')),'job_scope')
    need(all(type(v[k])is int and 1<=v[k]<=2**53-1 for k in ('generation','scopeGeneration')),'generation')
    need(all(type(v[k])is str and _HEX.fullmatch(v[k]) for k in ('roleJobSHA256','sourceManifestSHA256')),'digest')
    need(v['sourceManifestSHA256']==REVIEW_MANIFEST_SHA,'manifest_digest')
    need(v['subject']!=v['actor'],'distinct_actor')
    return Plan(v['process'],WorkerScope(v['tenant'],v['subject'],v['actor']),v['database'],v['job'],v['generation'],v['scopeGrant'],v['scopeGeneration'],v['roleJobSHA256'],v['sourceManifestSHA256'])

def parse_dsn(raw,role,db):
    from psycopg.conninfo import conninfo_to_dict
    try:
        v=conninfo_to_dict(raw.decode('utf-8'))
        allowed={'host','port','dbname','user','password','sslmode','sslrootcert','connect_timeout'}
        need(not set(v)-allowed and v.get('user')==role and v.get('dbname')==db,'dsn_identity')
        need(v.get('sslmode')=='verify-full' and v.get('sslrootcert')=='/run/secrets/'+CA,'dsn_tls')
        need(type(v.get('host')) is str and _HOST.fullmatch(v['host']) and not v['host'].startswith('.') and '..' not in v['host'],'dsn_host')
        need(type(v.get('password'))is str and 32<=len(v['password'])<=1024,'dsn_password')
        need(v.get('connect_timeout','3') in ('2','3','4','5'),'dsn_timeout')
        need(v.get('port','5432').isdigit() and 1<=int(v.get('port','5432'))<=65535,'dsn_port')
        return {**v,'connect_timeout':v.get('connect_timeout','3')}
    except StartupBlocked:raise
    except Exception:raise StartupBlocked('invalid_dsn') from None

def load_mount(root=ROOT):
    need(not any(k.startswith('PG') or k in ('OPENAI_API_KEY','OPENAI_TOKEN','SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ),'ambient_authority')
    raw=read_secret(root/PLAN,16384);plan=read_plan(raw)
    need(frozenset(x.name for x in root.iterdir())==inventory(plan.process),'unexpected_secret_inventory')
    # CA is public but still provisioned immutably; read before connecting.
    read_secret(root/CA,65536)
    cfg={r:parse_dsn(read_secret(root/dsn_name(r),4096),r,plan.database) for r in PROCESS_ROLES[plan.process]}
    need(len({(x['host'],x.get('port','5432'),x['dbname']) for x in cfg.values()})==1,'dsn_endpoint_mismatch')
    need(len({x['password'] for x in cfg.values()})==len(cfg),'dsn_password_reuse')
    return plan,cfg

def manifest_roles(raw):
    need(sha256(raw).hexdigest()==REVIEW_MANIFEST_SHA,'manifest_digest')
    doc=parse(raw);need(doc['state']=='REVIEW_ONLY_PENDING_FINAL' and doc['approvedReleaseCommit'] is None,'review_only_manifest_expected')
    return doc['roles']

def verify_connection(db,role,database,strict_roles):
    # Catalog reads only. Explicit timeout, hard identity check, no GUC scope
    # or application table read. Existing canonical role-specific adapters
    # still independently verify body/ACL before every sensitive operation.
    need(db.autocommit is False and db.info.transaction_status.name=='IDLE','dirty_connection')
    with db.transaction():
        db.execute("SET TRANSACTION READ ONLY")
        db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
        db.execute("SET LOCAL statement_timeout='5s'")
        row=db.execute("""SELECT current_database(),current_user,session_user,
          rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
          NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
          pg_my_temp_schema()=0,
          NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY'),
          NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','public') AND has_schema_privilege(current_user,n.oid,'CREATE')),
          coalesce((SELECT s.ssl FROM pg_stat_ssl s WHERE s.pid=pg_backend_pid()),false)
          FROM pg_roles r WHERE rolname=current_user""").fetchone()
        need(row is not None and row[:8]==(database,role,role,True,True,True,True,True),'database_role_boundary')
        need(row[8] is True,'database_tls_required')
        if role in strict_roles:
            spec=strict_roles[role]
            need(spec['tablePrivilegeException'] is False,'unexpected_table_exception')
            functions=db.execute("""SELECT n.nspname||'.'||p.proname||'('||replace(oidvectortypes(p.proargtypes),' ','')||')'
                FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname IN ('snapshot_v1','profile_v1') AND has_function_privilege(current_user,p.oid,'EXECUTE') ORDER BY 1""").fetchall()
            norm=lambda x:x.replace('timestampwithtimezone','timestamptz').replace(' ','')
            need({norm(x[0]) for x in functions}=={norm(x) for x in spec['functions']},'role_function_acl')
            raw=db.execute("""SELECT NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND
                (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""").fetchone()
            need(raw==(True,),'role_raw_table_acl')
            if spec['zeroParameterLogging']:
                need(db.execute("SELECT current_setting('log_parameter_max_length'),current_setting('log_parameter_max_length_on_error')").fetchone()==('0','0'),'role_parameter_logging')
        elif role=='gm_final_review_writer':
            raise StartupBlocked('051_not_in_pinned_release')
    return True

def verify_roles(plan,connect,strict_roles):
    need(type(plan)is Plan,'invalid_process_plan')
    for role in PROCESS_ROLES[plan.process]:
        with closing(connect(role)) as db:verify_connection(db,role,plan.database,strict_roles)
    return True

def main():
    # Intentionally no production callback or account spend enabled while
    # release candidate is pending. This is an actual mount+TLS/DB startup
    # preflight, NOT a worker process that can claim or reserve work.
    try:
        plan,cfg=load_mount()
        manifest=manifest_roles(Path('/app/deploy/smarton/role-release-049.review.json').read_bytes())
        import psycopg
        verify_roles(plan,lambda role:psycopg.connect(**cfg[role],autocommit=False),manifest)
        print('role startup preflight: HOLD (independent activation unavailable)',flush=True)
        return 78
    except Exception:
        print('role startup preflight: HOLD (configuration or database authority unavailable)',flush=True)
        return 78
if __name__=='__main__':raise SystemExit(main())
