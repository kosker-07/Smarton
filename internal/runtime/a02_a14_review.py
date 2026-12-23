"""Independent exact role-content test; no model call, no automatic publication."""
from dataclasses import dataclass
from contextlib import closing
from hashlib import sha256
import json,re
from internal.skills.role_execution import ExecutionKey,_key_ok
from internal.skills.gm_strategy_output import _localized

_KINDS={'A02_market_matrix':('A02','marketing-customer-research',frozenset(('adult_audience_aggregate','approved_market_priorities','A01_public_competitor_profile')),
          {'aggregate_adult_need':'adult_audience_aggregate','market_opportunity':None,'seasonality':None,'uncertainty':None}),
        'A14_performance_report':('A14','marketing-analytics',frozenset(('campaign_receipts','experiment_definitions','A13_validated_aggregates')),
          {'observed_metric':'A13_validated_aggregates','matched_period_interpretation':'campaign_receipts','experiment_hypothesis':'experiment_definitions','measurement_gap':None})}
_ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
_SHA=re.compile(r'[a-f0-9]{64}',re.ASCII)
def h(v):return sha256(v).hexdigest()
@dataclass(frozen=True,slots=True)
class ReviewCheck:
    role_kind:str
    parent_sha:str
    proof_sha:str
    source_digests:tuple

def verify_content(raw,parent_sha,kind,rows):
    if kind not in _KINDS or type(raw) is not bytes or h(raw)!=parent_sha or not 0<len(raw)<=65536:raise ValueError('exact parent')
    role,skill,required,mapping=_KINDS[kind]
    if type(rows) not in (list,tuple) or len(rows)!=3:raise ValueError('three source rows')
    source={}
    for k,r,d,content,expiry in rows:
        if k not in required or type(r) is not str or not _ID.fullmatch(r) or r in source or type(d) is not str or not _SHA.fullmatch(d) or type(content) is not bytes or h(content)!=d or type(expiry) is not int:raise ValueError('source mismatch')
        if type(json.loads(content)) is not dict:raise ValueError('typed source')
        source[r]=(k,d)
    if {v[0] for v in source.values()}!=required or len({v[1] for v in source.values()})!=3:raise ValueError('aliased source')
    d=json.loads(raw)
    if (d.get('role'),d.get('skill'),d.get('status'),d.get('artifact_state'),d.get('execution_authorized'),d.get('result_schema_version'))!=(role,skill,'DRAFT','DRAFT_REVIEW_REQUIRED',False,2):raise ValueError('not exact reviewed draft')
    artifact=d.get('artifact')
    if type(artifact) is not dict or artifact.get('kind')!=kind or type(artifact.get('items')) is not list or not 1<=len(artifact['items'])<=8:raise ValueError('artifact')
    seen=set()
    for item in artifact['items']:
        refs=item.get('evidence_ids');cl=item.get('classification')
        if cl not in mapping or type(refs) is not list or not refs or len(set(refs))!=len(refs) or any(x not in source for x in refs):raise ValueError('evidence')
        if mapping[cl] is not None and not any(source[x][0]==mapping[cl] for x in refs):raise ValueError('wrong source classification')
        _localized(item.get('title'),120);_localized(item.get('interpretation'),480);seen.update(refs)
    if seen!=set(source) or type(artifact.get('limitations')) is not list or not 1<=len(artifact['limitations'])<=4:raise ValueError('coverage')
    for x in artifact['limitations']:_localized(x,240)
    hashes=tuple(source[x][1] for x in sorted(source))
    return ReviewCheck(kind,parent_sha,h(('role-source-content-v1:'+kind+':'+parent_sha+':'+':'.join(hashes)).encode()),hashes)
def pass_digest(test,reviewer):
    if type(test) is not ReviewCheck or type(reviewer) is not str or not _ID.fullmatch(reviewer):raise ValueError('reviewer')
    return h(('role-source-review-pass-v1:'+test.parent_sha+':'+test.proof_sha+':'+reviewer).encode())

class ReviewSources:
    def __init__(self,connect,*,expected_database):self._connect=connect;self._db=expected_database
    def _query(self,sql,args):
        try:
            with closing(self._connect()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':return []
                with db.transaction():
                    db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                    db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                    row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                     rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                     NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if row!=(self._db,'a02a14_review_reader','a02a14_review_reader',True,True,True):return []
                    sigs=['snapshot_v1.read_a02_a14_review_sources(text,text,text,bigint,text,text,text)','snapshot_v1.read_a02_a14_accepted_status(text,text,text,bigint,text,text)']
                    acl=db.execute("""SELECT
                    (SELECT count(*)=2 FROM pg_proc p WHERE p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x)) AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner'
                      AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND NOT(p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x))) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(sigs,sigs)).fetchone()
                    if acl!=(True,True,True):return []
                    return db.execute(sql,args).fetchall()
        except Exception:return []
    def sources(self,key,kind,parent_sha,actor):
        if not _key_ok(key) or kind not in _KINDS or type(parent_sha) is not str or not _SHA.fullmatch(parent_sha) or type(actor) is not str or not _ID.fullmatch(actor) or actor==key.worker_actor:return []
        return self._query('SELECT * FROM snapshot_v1.read_a02_a14_review_sources(%s,%s,%s,%s,%s,%s,%s)',(key.tenant,key.subject,key.job_id,key.lease_generation,kind,'draft-'+parent_sha,actor))
    def accepted(self,key,kind,parent_sha):
        if not _key_ok(key) or kind not in _KINDS or type(parent_sha) is not str or not _SHA.fullmatch(parent_sha):return False
        return self._query('SELECT snapshot_v1.read_a02_a14_accepted_status(%s,%s,%s,%s,%s,%s)',(key.tenant,key.subject,key.job_id,key.lease_generation,kind,'draft-'+parent_sha))==[(True,)]
