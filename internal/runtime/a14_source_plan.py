"""A14's exact three-source plan: no public/customer endpoints, no dispatch."""
from contextlib import closing
from hashlib import sha256
import re
from internal.skills.role_execution import ApprovedEvidence,_key_ok
from internal.skills.role_attempts import _digest
from internal.skills.role_envelope import RoleJob,ArtifactInput
from internal.runtime.a14_historical_evidence import CAMPAIGNS,EXPERIMENTS,checked as check_history,linked
from internal.runtime.a14_aggregate_repository import checked as check_aggregate
AGGREGATE='A13_validated_aggregates'
_KINDS={CAMPAIGNS,EXPERIMENTS,AGGREGATE}
_ID=re.compile('[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
_HASH=re.compile('[a-f0-9]{64}',re.ASCII)

class A14SourcePlan:
    def __init__(self,*,key,job,scope_id,scope_generation,planned_connections,running_connections,expected_database,provider='openai'):
        if (not _key_ok(key) or type(job) is not RoleJob or job.tenant!=key.tenant or job.actor_id!=key.worker_actor
            or type(job.inputs) is not tuple or len(job.inputs)!=3 or any(type(r) is not ArtifactInput for r in job.inputs)
            or {r.kind for r in job.inputs}!=_KINDS or len({r.id for r in job.inputs})!=3 or len({r.digest for r in job.inputs})!=3
            or type(scope_id) is not str or not _ID.fullmatch(scope_id) or type(scope_generation) is not int or scope_generation<1
            or provider not in ('openai','deepseek') or not callable(planned_connections) or not callable(running_connections)
            or type(expected_database) is not str or not 1<=len(expected_database)<=63):raise ValueError('A14 exact source plan')
        for r in job.inputs:
            if (r.tenant!=key.tenant or r.verified is not True or type(r.digest) is not str or not _HASH.fullmatch(r.digest)
                or type(r.id) is not str or not _ID.fullmatch(r.id) or any(x is not None for x in (r.target_sha256,r.reviewer_id,r.verdict))):
                raise ValueError('A14 exact source plan')
            if r.kind==AGGREGATE:
                if (r.provenance,r.producer_role)!=('AGENT_ARTIFACT','A13') or type(r.producer_id) is not str or not _ID.fullmatch(r.producer_id) or r.producer_id==key.worker_actor or r.id!='a13-aggregate-'+r.digest:raise ValueError('A14 aggregate identity')
            elif r.provenance!='VERIFIED_JOB_INPUT' or r.producer_role is not None or r.producer_id is not None or not re.fullmatch('a14-[a-f0-9]{32}',r.id):raise ValueError('A14 history identity')
        self.provider=provider;self.key=key;self.job=job;self.scope_id=scope_id;self.scope_generation=scope_generation;self.job_sha=_digest(job)
        self._planned=planned_connections;self._running=running_connections;self._db=expected_database
    def _args(self):return (self.key.tenant,self.key.subject,self.key.job_id,self.key.worker_actor,self.key.lease_generation,self.scope_id,self.scope_generation,self.job_sha)
    def _execute(self,phase):
        if phase=='planned':role='a14_plan_reader';fn='a14_read_planned_sources';connections=self._planned
        elif phase=='running':role='a14_worker_reader';fn='a14_read_running_sources';connections=self._running
        else:return []
        signature='snapshot_v1.'+fn+'(text,text,text,text,bigint,text,bigint,text)'
        with closing(connections()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':return []
            with db.transaction():
                db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                identity=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                 nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.a14_history_subject',true),''),
                 rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                 NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                 FROM pg_roles r WHERE rolname=current_user""").fetchone()
                if identity!=(self._db,role,role,True,None,None,True,True):return []
                acl=db.execute("""SELECT p.prosecdef,pg_get_userbyid(p.proowner)='snapshot_owner',
                  p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                  has_function_privilege(current_user,p.oid,'EXECUTE'),
                  has_schema_privilege(current_user,'snapshot_v1','USAGE') AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE'),
                  NOT EXISTS(SELECT 1 FROM pg_proc other JOIN pg_namespace n ON n.oid=other.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND other.oid<>p.oid AND has_function_privilege(current_user,other.oid,'EXECUTE')),
                  NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
                  FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(signature,)).fetchone()
                if acl!=(True,)*7:return []
                return db.execute('SELECT * FROM snapshot_v1.'+fn+'(%s,%s,%s,%s,%s,%s,%s,%s)',self._args()).fetchall()
    def _checked(self,rows):
        if type(rows) is not list or len(rows)!=3:return None
        refs={r.kind:r for r in self.job.inputs};seen={};raws={}
        for row in rows:
            if len(row)!=5:return None
            kind,rid,digest,producer,content=row;r=refs.get(kind)
            if r is None or kind in seen or (rid,digest,producer)!=(r.id,r.digest,r.producer_id) or type(content) is not bytes or not 0<len(content)<=16384 or sha256(content).hexdigest()!=digest:return None
            if kind==AGGREGATE:
                if check_aggregate(digest,content) is None:return None
            elif not check_history(kind,content):return None
            raws[kind]=content
            seen[kind]=ApprovedEvidence(self.key.tenant,r.id,digest,content,True,self.provider,self.scope_id)
        if set(seen)!=_KINDS or not linked(raws[CAMPAIGNS],raws[EXPERIMENTS]) or sum(map(len,raws.values()))>34816:return None
        return {r.id:seen[r.kind] for r in self.job.inputs}
    def _load(self,phase):
        try:return self._checked(self._execute(phase))
        except Exception:return None
    def ready(self):return self._load('planned') is not None
    def planned(self,key,receipt_id):
        if key!=self.key:return None
        data=self._load('planned');return data.get(receipt_id) if data is not None else None
    def current(self,key,receipt_id):
        if key!=self.key:return None
        data=self._load('running');return data.get(receipt_id) if data is not None else None
    def all_current(self,key):
        return key==self.key and self._load('running') is not None
