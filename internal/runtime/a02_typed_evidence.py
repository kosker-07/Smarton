"""Review-only typed A02 sources. No external fetch, model dispatch or raw data."""
from dataclasses import dataclass
from hashlib import sha256
from contextlib import closing
import re,json
from internal.skills.role_execution import ExecutionKey,ApprovedEvidence,_key_ok
from internal.skills.role_envelope import ArtifactInput

AGGREGATE='adult_audience_aggregate'
MARKET='approved_market_priorities'
_NEEDS=frozenset(('learning_support','parent_resources','teacher_resources','product_information','general_education'))
_MARKETS=frozenset(('TR','EU','US','MEA','APAC','GLOBAL'))
_OBJECTIVES=frozenset(('adult_awareness','adult_acquisition','adult_retention','measurement_quality'))
_CHANNELS=frozenset(('website','organic_search','email','organic_social','app_store','research','analytics'))
_PRIORITIES=frozenset(('high','medium','low'))
_ID=re.compile(r'a02-[a-f0-9]{32}',re.ASCII)
_SHA=re.compile(r'[a-f0-9]{64}',re.ASCII)
_SCOPE=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
_SIG='snapshot_v1.a02_read_source(text,text,text,text,text,bigint,text,bigint,text,text,text)'
_BIND='snapshot_v1.a02_bind(text,text,text)'
_PINS={_BIND:'c5131b4782ae0cf2d754f091c4ca6b19a2677a06645a4fc01f8d7015cc9e945f',_SIG:('424cbbab2431673a38c2b2824749c3c676760b8a0f42793260b0e50646a57ff5','700b069ad3081f354cb65918ccad4841eb63a74fb69aa0c1a2c11ab8ae2dc696')}


def _dump(doc):
    return json.dumps(doc,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

@dataclass(frozen=True,slots=True,repr=False)
class AdultAggregate:
    period_start_utc_epoch:int
    adult_sample_count:int
    need_category:str
    need_count:int|None
    suppressed:bool
    def normalized(self):
        start=self.period_start_utc_epoch;n=self.adult_sample_count;k=self.need_count;s=self.suppressed
        if (type(start) is not int or not 345600<=start<=253401695999 or (start-345600)%604800
            or type(n) is not int or not 40<=n<=1000000
            or type(self.need_category) is not str or self.need_category not in _NEEDS
            or type(s) is not bool or (s and k is not None)
            or (not s and (type(k) is not int or not 20<=k<=n-20))):
            raise ValueError('adult aggregate evidence invalid')
        return _dump({'schema':1,'kind':AGGREGATE,'audience':'adult_verified_only',
                      'periodStartUtcEpoch':start,'periodEndUtcEpoch':start+604800,
                      'adultSampleCount':n,'needCategory':self.need_category,'needCount':k,'suppressed':s,'minimumCellCount':20})
    @property
    def digest(self):return sha256(self.normalized()).hexdigest()

@dataclass(frozen=True,slots=True,repr=False)
class MarketPriorities:
    effective_at_utc_epoch:int
    primary_market:str
    secondary_market:str|None
    objective:str
    channel:str
    priority:str
    def normalized(self):
        if (type(self.effective_at_utc_epoch) is not int or not 1<=self.effective_at_utc_epoch<=253402300799
            or type(self.primary_market) is not str or self.primary_market not in _MARKETS
            or (self.secondary_market is not None and (type(self.secondary_market) is not str or self.secondary_market not in _MARKETS
                or self.secondary_market==self.primary_market or 'GLOBAL' in (self.primary_market,self.secondary_market)))
            or type(self.objective) is not str or self.objective not in _OBJECTIVES
            or type(self.channel) is not str or self.channel not in _CHANNELS
            or type(self.priority) is not str or self.priority not in _PRIORITIES):
            raise ValueError('approved market priorities invalid')
        return _dump({'schema':1,'kind':MARKET,'audience':'adult_only','effectiveAtUtcEpoch':self.effective_at_utc_epoch,
                      'primaryMarket':self.primary_market,'secondaryMarket':self.secondary_market,'objective':self.objective,
                      'channel':self.channel,'priority':self.priority,'executionAuthorized':False})
    @property
    def digest(self):return sha256(self.normalized()).hexdigest()


def reconstruct(content,kind):
    if type(content) is not bytes or not 1<=len(content)<=1024:raise ValueError('source bytes invalid')
    doc=json.loads(content)
    if type(doc) is not dict:raise ValueError('source bytes invalid')
    if kind==AGGREGATE:
        source=AdultAggregate(doc['periodStartUtcEpoch'],doc['adultSampleCount'],doc['needCategory'],doc['needCount'],doc['suppressed'])
    elif kind==MARKET:
        source=MarketPriorities(doc['effectiveAtUtcEpoch'],doc['primaryMarket'],doc['secondaryMarket'],doc['objective'],doc['channel'],doc['priority'])
    else:raise ValueError('source kind invalid')
    # Canonical byte equality rejects extra keys, duplicate keys, changed
    # ordering/serialization, false scope fields and all unknown schema.
    if source.normalized()!=content:raise ValueError('source bytes invalid')
    return source


class A02EvidenceReader:
    """Only exact RUNNING A02 grant/receipt; no customer endpoint or model call."""
    def __init__(self,connect,*,expected_database,provider='openai'):
        if provider not in ('openai','deepseek'):raise ValueError('evidence provider')
        self._provider=provider
        self._connect=connect;self._database=expected_database
    def read(self,key,*,receipt_id,kind,expected_sha,scope_id,scope_generation,job_sha):
        try:
            if (type(key) is not ExecutionKey or not _key_ok(key) or any(type(x) is not str for x in (receipt_id,kind,expected_sha,scope_id,job_sha))
                or not _ID.fullmatch(receipt_id) or kind not in (AGGREGATE,MARKET) or not _SHA.fullmatch(expected_sha) or not _SHA.fullmatch(job_sha)
                or not _SCOPE.fullmatch(scope_id) or type(scope_generation) is not int or scope_generation<1):
                return None
            with closing(self._connect()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':return None
                with db.transaction():
                    db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                    db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                    row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                      rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                      FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if row!=(self._database,'a02_source_reader','a02_source_reader',True,True,True):return None
                    acl=db.execute("""SELECT p.prosecdef,pg_get_userbyid(p.proowner)='snapshot_owner',p.provolatile='v',
                      cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                      has_function_privilege(current_user,p.oid,'EXECUTE'),
                      NOT EXISTS(SELECT 1 FROM pg_proc other JOIN pg_namespace n ON n.oid=other.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND other.oid<>p.oid AND has_function_privilege(current_user,other.oid,'EXECUTE')),
                      NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER'))),
                      encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
                      FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(_SIG,)).fetchone()
                    if acl is None or acl[:7]!=(True,)*7 or acl[7] not in _PINS[_SIG]:return None
                    helper=db.execute("""SELECT NOT p.prosecdef,pg_get_userbyid(p.proowner)='snapshot_owner',p.provolatile='v',
                      cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                      NOT has_function_privilege(current_user,p.oid,'EXECUTE'),encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
                      FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(_BIND,)).fetchone()
                    if helper!=(True,)*5+(_PINS[_BIND],):return None
                    force=db.execute("""SELECT count(*)=3 AND bool_and(c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='snapshot_owner')
                      FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='snapshot_v1' AND c.relname IN ('a02_source_approval','a02_source_snapshot','a02_source_revocation')""").fetchone()
                    if force!=(True,):return None
                    args=(key.tenant,key.subject,receipt_id,key.job_id,key.worker_actor,key.lease_generation,scope_id,scope_generation,job_sha,kind,expected_sha)
                    records=db.execute('SELECT * FROM snapshot_v1.a02_read_source(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',args).fetchall()
                    if len(records)!=1 or len(records[0])!=3:return None
                    seen_kind,digest,content=records[0]
                    if seen_kind!=kind or digest!=expected_sha or type(content) is not bytes or sha256(content).hexdigest()!=digest:return None
                    reconstruct(content,kind)
                    ref=ArtifactInput(receipt_id,key.tenant,kind,digest,'AUTHORIZED_AGGREGATE' if kind==AGGREGATE else 'OWNER_POLICY',None,True)
                    evidence=ApprovedEvidence(key.tenant,receipt_id,digest,content,True,self._provider,scope_id)
                    return ref,evidence
        except Exception:return None
