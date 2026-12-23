"""Restricted, one-shot GM projection. No provider, reviewer, or customer credentials."""
from hashlib import sha256
from pathlib import Path
from dataclasses import dataclass
import json,os,re,stat,time
from internal.skills.role_execution import ExecutionKey,_key_ok
from internal.runtime.gm_approved_draft_projector import GMApprovedDraftProjector
ROOT=Path('/run/secrets'); INPUT=Path('/run/approved-draft')
AUTH='smarton-gm-customer-draft-authorization'; CA='smarton-db-ca.pem'; DSN='smarton-gm-customer-draft-writer-dsn'
ROLE='gm_customer_draft_writer'; SIG='snapshot_v1.project_gm_customer_draft(text,text,text,bigint,text,text,text,bigint,bytea)'
SPEC={'functions':[SIG],'tablePrivilegeException':False,'zeroParameterLogging':True}
MANIFEST=Path('/app/deploy/smarton/role-release-069.review.json')
# Unset until independent exact release operator pins the final document.
FINAL_RELEASE_SHA256=None
HEX=re.compile(r'[a-f0-9]{64}',re.ASCII); IDENT=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII); DB=re.compile(r'[A-Za-z0-9_]{1,63}',re.ASCII); HOST=re.compile(r'[A-Za-z0-9.-]{1,253}',re.ASCII)
class Hold(Exception):pass
def need(ok):
    if not ok:raise Hold('projection unavailable')
def h(raw):return sha256(raw).hexdigest()
def pairs(v):
    d=dict(v);need(len(d)==len(v));return d
def parse(raw):return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:need(False))
def rootdir(p):
    s=p.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not (s.st_mode&0o027))
def read_fixed(p,cap):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not (s.st_mode&0o027) and 0<s.st_size<=cap)
        raw=os.read(fd,cap+1);need(len(raw)==s.st_size);return raw
    finally:os.close(fd)
def no_ambient():need(not any(k.startswith(('PG','OPENAI_','SMARTON_PROVIDER','SMARTON_VAULT')) or k in ('OPENAI_TOKEN','SMARTON_WORKER_ENABLE') for k in os.environ))
@dataclass(frozen=True,repr=False)
class Plan:
    key:ExecutionKey; reviewer:str; database:str; digest:str; manifest_sha:str; expires:int
def current(p):return type(p.expires)is int and time.time()<p.expires<=time.time()+300
def read_plan(raw,manifest_sha):
    v=parse(raw);need(type(v)is dict and set(v)=={'process','tenant','subject','producer','reviewer','database','job','generation','draftSHA256','sourceManifestSHA256','expiresAt'})
    need(v['process']=='GM_CUSTOMER_DRAFT_PROJECTOR' and type(v['database'])is str and DB.fullmatch(v['database']))
    key=ExecutionKey(v['tenant'],v['subject'],v['job'],v['producer'],v['generation']);need(_key_ok(key) and key.lease_generation in (1,2) and key.subject!=key.worker_actor)
    reviewer=v['reviewer'];need(type(reviewer)is str and IDENT.fullmatch(reviewer) and reviewer not in (key.subject,key.worker_actor))
    need(type(v['draftSHA256'])is str and HEX.fullmatch(v['draftSHA256']) and v['sourceManifestSHA256']==manifest_sha)
    p=Plan(key,reviewer,v['database'],v['draftSHA256'],manifest_sha,v['expiresAt']);need(current(p));return p
def parsed_dsn(raw,database):
    from psycopg.conninfo import conninfo_to_dict
    v=conninfo_to_dict(raw.decode('utf-8'));allowed={'host','port','dbname','user','password','sslmode','sslrootcert','connect_timeout'}
    need(not set(v)-allowed and v.get('dbname')==database and v.get('user')==ROLE and v.get('sslmode')=='verify-full' and v.get('sslrootcert')=='/run/secrets/'+CA)
    host=v.get('host');need(type(host)is str and HOST.fullmatch(host) and not host.startswith('.') and '..' not in host)
    need(type(v.get('password'))is str and 32<=len(v['password'])<=1024 and v.get('connect_timeout','3') in ('2','3','4','5'))
    need(v.get('port','5432').isdigit() and 1<=int(v.get('port','5432'))<=65535);return {**v,'connect_timeout':v.get('connect_timeout','3')}
def manifest_doc(raw,pin):
    need(type(pin)is str and HEX.fullmatch(pin) and h(raw)==pin);v=parse(raw)
    need(type(v)is dict and v.get('format')==1 and v.get('canonicalParent')=='024_a13_ga4_source_lineage' and v.get('roles',{}).get(ROLE)==SPEC)
    return v
def final_doc(v):
    need(v.get('state')=='INDEPENDENTLY_REVIEWED_FINAL' and v.get('pendingGates')==[] and type(v.get('approvedReleaseCommit'))is str and re.fullmatch('[a-f0-9]{40}',v['approvedReleaseCommit']))
    need(all(type(v.get(k))is str and HEX.fullmatch(v[k]) for k in ('expectedCatalogSHA256','expectedEffectiveACLSHA256')))
def run_once(*,root,artifact_dir,manifest_raw,manifest_pin):
    no_ambient();manifest_doc(manifest_raw,manifest_pin);rootdir(root);rootdir(artifact_dir)
    need({x.name for x in root.iterdir()}=={AUTH,CA,DSN} and {x.name for x in artifact_dir.iterdir()}=={'artifact.json'})
    raw_plan=read_fixed(root/AUTH,16384);plan=read_plan(raw_plan,manifest_pin);read_fixed(root/CA,65536);cfg=parsed_dsn(read_fixed(root/DSN,4096),plan.database)
    raw=read_fixed(artifact_dir/'artifact.json',65536);need(h(raw)==plan.digest)
    import psycopg
    def factory():
        need(current(plan) and read_fixed(root/AUTH,16384)==raw_plan)
        db=psycopg.connect(**cfg,autocommit=False)
        try:
            with db.transaction():
                db.execute('SET TRANSACTION READ ONLY');db.execute('SET LOCAL search_path=pg_catalog,pg_temp');db.execute("SET LOCAL statement_timeout='5s'")
                ident=db.execute("""SELECT current_database(),current_user,session_user,coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()),false), NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','public') AND has_schema_privilege(current_user,n.oid,'CREATE'))""").fetchone()
                need(ident==(plan.database,ROLE,ROLE,True,True))
            need(current(plan));return db
        except Exception:db.close();raise
    def resolve(key,digest):
        need(current(plan) and (key,digest)==(plan.key,plan.digest))
        checked=read_fixed(artifact_dir/'artifact.json',65536);need(h(checked)==digest and checked==raw);return checked
    return GMApprovedDraftProjector(factory,expected_database=plan.database,private_resolver=resolve).project(plan.key,plan.digest,plan.reviewer,ticket_expires=plan.expires)
def main():
    try:
        pin=FINAL_RELEASE_SHA256;need(type(pin)is str and HEX.fullmatch(pin));raw=MANIFEST.read_bytes();final_doc(manifest_doc(raw,pin))
        need(run_once(root=ROOT,artifact_dir=INPUT,manifest_raw=raw,manifest_pin=pin))
        print('GM draft projection: PROJECTED',flush=True);return 0
    except Exception:
        print('GM draft projection: HOLD',flush=True);return 78
if __name__=='__main__':raise SystemExit(main())
