"""Review-only immutable public-source input projection. No network, no dispatch."""
from dataclasses import dataclass
from hashlib import sha256
from contextlib import closing
import re,json
from internal.skills.role_execution import ExecutionKey,ApprovedEvidence,_key_ok
from internal.skills.role_envelope import ArtifactInput

WEB='dated_public_source_snapshot'
ADS='lawful_ad_library_observations'
_WEB=frozenset(('public_offer_visible','public_pricing_visible','public_business_positioning','public_educational_content'))
_ADS=frozenset(('public_ad_observed','public_ad_video_observed','public_ad_image_observed'))
_HOSTS={'meta_ad_library':'https://www.facebook.com/ads/library','google_ads_transparency':'https://adstransparency.google.com','tiktok_commercial_library':'https://library.tiktok.com'}
_URL=re.compile(r'https://([a-z][a-z0-9-]{0,62}\.)+[a-z]{2,12}(/[a-z0-9][a-z0-9_-]{0,47}){0,6}/?',re.ASCII)
_RESERVED=re.compile(r'(^https://|\.)(localhost|local|internal|example|invalid|test)(/|\.|$)',re.ASCII)
_ID=re.compile(r'a01-[a-f0-9]{32}',re.ASCII)
_SHA=re.compile('[a-f0-9]{64}',re.ASCII)
_SCOPE=re.compile('[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
_SIG='snapshot_v1.a01_read_public(text,text,text,text,text,bigint,text,bigint,text,text,text)'

@dataclass(frozen=True,slots=True,repr=False)
class PublicSnapshot:
    kind:str
    source_url:str
    captured_at_utc_epoch:int
    observation:str
    channel:str
    def normalized(self):
        if (type(self.kind) is not str or type(self.source_url) is not str or len(self.source_url)>240
            or not _URL.fullmatch(self.source_url) or _RESERVED.search(self.source_url)
            or type(self.captured_at_utc_epoch) is not int or not 1<=self.captured_at_utc_epoch<=253402300799
            or type(self.observation) is not str or type(self.channel) is not str):
            raise ValueError('public evidence invalid')
        if self.kind==WEB:
            if self.channel!='public_web' or self.observation not in _WEB:raise ValueError('public evidence invalid')
        elif self.kind==ADS:
            host=_HOSTS.get(self.channel)
            if not host or not (self.source_url==host or self.source_url.startswith(host+'/')) or self.observation not in _ADS:
                raise ValueError('public evidence invalid')
        else:raise ValueError('public evidence invalid')
        return json.dumps({'schema':1,'kind':self.kind,'sourceUrl':self.source_url,'capturedAtUtcEpoch':self.captured_at_utc_epoch,
            'observation':self.observation,'channel':self.channel,'audience':'adult_general_only'},separators=(',',':'),ensure_ascii=True).encode('ascii')
    @property
    def digest(self):return sha256(self.normalized()).hexdigest()

class PublicEvidenceReader:
    """Returns evidence only for one exact current, approved A01 job and receipt."""
    def __init__(self,connect,*,expected_database,provider='openai'):
        if provider not in ('openai','deepseek'):raise ValueError('evidence provider')
        self._provider=provider
        self._connect=connect;self._database=expected_database
    def read(self,key,*,receipt_id,kind,expected_sha,scope_id,scope_generation,job_sha):
        try:
            if (type(key) is not ExecutionKey or not _key_ok(key) or any(type(x) is not str for x in (receipt_id,kind,expected_sha,scope_id,job_sha))
                or not _ID.fullmatch(receipt_id) or kind not in (WEB,ADS) or not _SHA.fullmatch(expected_sha) or not _SHA.fullmatch(job_sha)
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
                    if row!=(self._database,'a01_source_reader','a01_source_reader',True,True,True):return None
                    acl=db.execute("""SELECT p.prosecdef,pg_get_userbyid(p.proowner)='snapshot_owner',p.provolatile='v',
                      cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                      has_function_privilege(current_user,p.oid,'EXECUTE'),
                      NOT EXISTS(SELECT 1 FROM pg_proc other JOIN pg_namespace n ON n.oid=other.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND other.oid<>p.oid AND has_function_privilege(current_user,other.oid,'EXECUTE')),
                      NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
                      FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(_SIG,)).fetchone()
                    if acl!=(True,)*7:return None
                    args=(key.tenant,key.subject,receipt_id,key.job_id,key.worker_actor,key.lease_generation,scope_id,scope_generation,job_sha,kind,expected_sha)
                    records=db.execute('SELECT * FROM snapshot_v1.a01_read_public(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',args).fetchall()
                    if len(records)!=1 or len(records[0])!=3:return None
                    seen_kind,digest,content=records[0]
                    if seen_kind!=kind or digest!=expected_sha or type(content) is not bytes or sha256(content).hexdigest()!=digest:return None
                    doc=json.loads(content)
                    reconstructed=PublicSnapshot(doc['kind'],doc['sourceUrl'],doc['capturedAtUtcEpoch'],doc['observation'],doc['channel'])
                    if reconstructed.normalized()!=content:return None
                    ref=ArtifactInput(receipt_id,key.tenant,kind,digest,'PUBLIC_EVIDENCE',None,True)
                    evidence=ApprovedEvidence(key.tenant,receipt_id,digest,content,True,self._provider,scope_id)
                    return ref,evidence
        except Exception:return None
