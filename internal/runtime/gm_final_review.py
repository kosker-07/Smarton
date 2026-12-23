"""Independent exact content/lineage review, no provider or publication."""
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
import json,re
from internal.skills.role_execution import ExecutionKey,REVIEWED_MANIFEST
from internal.skills.role_envelope import ArtifactInput,RoleJob
from internal.skills.loader import ReviewedSkillLoader,checked_json
from internal.skills.model_output import OutputPolicy,Usage
from internal.skills.gm_strategy_output import normalize_gm_reply
from internal.runtime.gm_review_skill_loader import _reviewed
_SHA=re.compile(r'[a-f0-9]{64}',re.ASCII);_ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
_KIND={'versioned_brand_facts':('VERSIONED_FACTS',None),'approved_goals_caps':('OWNER_POLICY',None),
       'A01_competitor_profile':('AGENT_ARTIFACT','A01'),'A02_market_matrix':('AGENT_ARTIFACT','A02'),
       'A13_attribution_evidence':('AGENT_ARTIFACT','A13'),'A14_performance_report':('AGENT_ARTIFACT','A14')}
def h(raw):return sha256(raw).hexdigest()
def _valid_id(v):return type(v) is str and bool(_ID.fullmatch(v))
def _valid_sha(v):return type(v) is str and bool(_SHA.fullmatch(v))
@dataclass(frozen=True)
class GMReviewCheck:
    parent_sha:str
    proof_base:str
    proof_sha:str
    evidence_actor:str
def verify_gm_content(key,raw,parent_sha,rows,resolve_private,evidence_actor):
    if type(key) is not ExecutionKey or not _valid_sha(parent_sha) or not _valid_id(evidence_actor) or evidence_actor in (key.subject,key.worker_actor) or type(raw) is not bytes or h(raw)!=parent_sha or len(rows)!=6:raise ValueError('exact GM parent/scope')
    refs=[];bases=set();ids=set();kinds=set();hashes=set()
    for k,i,d,job,gen,actor,content,base in rows:
        if k not in _KIND or k in kinds or not _valid_id(i) or i in ids or not _valid_sha(d) or d in hashes or not _valid_sha(base):raise ValueError('source descriptor')
        prov,role=_KIND[k]
        if role is None:
            if any(x is not None for x in (job,gen,actor)) or type(content) is not bytes:raise ValueError('profile source')
            data=content
        else:
            if not _valid_id(job) or job==key.job_id or type(gen) is not int or gen not in (1,2) or not _valid_id(actor) or content is not None:raise ValueError('artifact source')
            data=resolve_private(ExecutionKey(key.tenant,key.subject,job,actor,gen),d)
        if type(data) is not bytes or not 0<len(data)<=16384 or h(data)!=d:raise ValueError('source byte tamper')
        checked_json(data)
        refs.append(ArtifactInput(i,key.tenant,k,d,prov,role,True,producer_id=actor));ids.add(i);hashes.add(d);kinds.add(k);bases.add(base)
    if kinds!=set(_KIND) or len(bases)!=1:raise ValueError('six exact source proof')
    doc=checked_json(raw)
    if type(doc) is not dict or doc.get('route')!='gpt-primary' or doc.get('role')!='GM' or doc.get('execution_authorized') is not False or doc.get('strategy_state')!='DRAFT_REVIEW_REQUIRED':raise ValueError('not reviewed GM draft')
    usage=doc.get('usage')
    if type(usage) is not dict or set(usage)!={'input_tokens','output_tokens','cost_microusd'}:raise ValueError('usage')
    manifest,content=_reviewed()
    contract=ReviewedSkillLoader(manifest,expected_sha256=REVIEWED_MANIFEST,content=content,audit=lambda _:True).load('GM','marketing-marketing-plan','w10-v1','ac14f8b34319c5cd8269899cc16b457813b76c466481266a908cfcc8b832bf30')
    role_job=RoleJob(key.tenant,tuple(sorted(refs,key=lambda x:x.kind)),(),key.worker_actor)
    policy=OutputPolicy(contract,frozenset(ids),frozenset(hashes),frozenset(),frozenset({'gpt-primary'}),role_job)
    telemetry={'route','usage','skill','skill_sha256','role','role_envelope_sha256','strategy_state','execution_authorized'}
    provider={k:v for k,v in doc.items() if k not in telemetry}
    normalized=normalize_gm_reply(json.dumps(provider,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii'),policy,route='gpt-primary',usage=Usage(**usage))
    if normalized!=doc:raise ValueError('canonical review output mismatch')
    base=bases.pop()
    return GMReviewCheck(parent_sha,base,h(('gm-final-content-pass-v1:'+base+':'+evidence_actor).encode()),evidence_actor)
def pass_digest(check,reviewer):
    if type(check) is not GMReviewCheck or not _valid_id(reviewer) or reviewer==check.evidence_actor:raise ValueError('independent reviewer')
    return h(('gm-final-independent-pass-v1:'+check.parent_sha+':'+check.proof_sha+':'+reviewer).encode())
class GMFinalReview:
    _SIGS=('snapshot_v1.read_gm_final_sources(text,text,text,bigint,text,text)','snapshot_v1.accept_gm_final(text,text,text,bigint,text,text)','snapshot_v1.gm_final_accepted_current(text,text,text,bigint,text,text)')
    def __init__(self,connect,*,expected_database):self._connect=connect;self._db=expected_database
    def _query(self,index,key,sha,actor):
        if type(key) is not ExecutionKey or not _valid_sha(sha) or not _valid_id(actor) or actor in (key.worker_actor,key.subject):return []
        try:
            with closing(self._connect()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':return []
                with db.transaction():
                    db.execute('SET LOCAL search_path=pg_catalog,pg_temp');db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='8s'")
                    ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                      rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if ident!=(self._db,'gm_final_review_writer','gm_final_review_writer',True,True,True):return []
                    acl=db.execute("""SELECT (SELECT count(*)=3 FROM pg_proc p WHERE p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x)) AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND NOT(p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x))) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(list(self._SIGS),list(self._SIGS))).fetchone()
                    if acl!=(True,True,True):return []
                    return db.execute('SELECT * FROM '+self._SIGS[index].split('(')[0]+'(%s,%s,%s,%s,%s,%s)',(key.tenant,key.subject,key.job_id,key.lease_generation,sha,actor)).fetchall()
        except Exception:return []
    def sources(self,key,sha,actor):return self._query(0,key,sha,actor)
    def accept(self,key,sha,reviewer):return self._query(1,key,sha,reviewer)==[(True,)]
    def accepted_current(self,key,sha,reviewer):return self._query(2,key,sha,reviewer)==[(True,)]
