"""Immutable, independently approved adult aggregate history. No network or execution."""
from contextlib import closing
from datetime import date
from hashlib import sha256
import json,re
from internal.skills.role_execution import ExecutionKey,ApprovedEvidence,_key_ok
from internal.skills.role_envelope import ArtifactInput

CAMPAIGNS='campaign_receipts'
EXPERIMENTS='experiment_definitions'
KINDS=(CAMPAIGNS,EXPERIMENTS)
_RECEIPT=re.compile(r'a14-[a-f0-9]{32}',re.ASCII)
_CAMPAIGN=re.compile(r'cmp-[a-f0-9]{32}',re.ASCII)
_EXPERIMENT=re.compile(r'exp-[a-f0-9]{32}',re.ASCII)
_SHA=re.compile('[a-f0-9]{64}',re.ASCII)
_SCOPE=re.compile('[A-Za-z0-9][A-Za-z0-9_-]{0,95}',re.ASCII)
_CHANNELS=('google_ads','meta_ads','tiktok_ads','youtube_ads','organic','email')
_CURRENCIES=('USD','EUR','GBP','TRY','AED')
_DENOMINATORS={'ctr':'impressions','conversion_rate':'clicks','cost_per_conversion':'conversions'}
_CAMPAIGN_KEYS=('recordId','version','sourceSHA256','periodStart','periodEndExclusive','observedAtEpoch','channel','currency','spendMinorUnits','adultCohortSize','impressions','clicks','conversions')
_EXPERIMENT_KEYS=('recordId','version','sourceSHA256','registeredAtEpoch','testStart','testEndExclusive','method','primaryMetric','denominator','minimumAdultSample','baselineReceiptId','baselineReceiptVersion','baselineSourceSHA256')
_SIG='snapshot_v1.a14_history_read(text,text,text,text,text,bigint,text,bigint,text,text,text)'
_MIN=date(2010,1,1);_MAX=date(2100,12,31)
_MAX_COUNT=9007199254740991

def _invalid():
    raise ValueError('historical evidence invalid')

def _string(x,pattern):
    if type(x) is not str or not pattern.fullmatch(x):_invalid()
    return x

def _hash(x):
    if _string(x,_SHA)=='0'*64:_invalid()
    return x

def _number(x,minimum,maximum):
    if type(x) is not int or not minimum<=x<=maximum:_invalid()
    return x

def _date(x):
    try:
        if type(x) is not str or len(x)!=10:_invalid()
        d=date.fromisoformat(x)
        if d.isoformat()!=x or not _MIN<=d<=_MAX:_invalid()
        return d
    except (ValueError,TypeError):_invalid()

def _window(row,start,end):
    a,b=_date(row[start]),_date(row[end])
    if not 1<=(b-a).days<=366:_invalid()
    return a,b

def _epoch(d):
    return (d-date(1970,1,1)).days*86400

def _aggregate_count(x):
    if x is None:return None
    n=_number(x,0,_MAX_COUNT)
    if 0<n<20:_invalid()
    return n

def _campaign(row):
    if type(row) is not dict or set(row)!=set(_CAMPAIGN_KEYS):_invalid()
    _string(row['recordId'],_CAMPAIGN);_number(row['version'],1,1000);_hash(row['sourceSHA256'])
    _,end=_window(row,'periodStart','periodEndExclusive')
    _number(row['observedAtEpoch'],_epoch(end),253402300799)
    if type(row['channel']) is not str or row['channel'] not in _CHANNELS or type(row['currency']) is not str or row['currency'] not in _CURRENCIES:_invalid()
    _number(row['spendMinorUnits'],0,10**12)
    cohort=_number(row['adultCohortSize'],20,_MAX_COUNT)
    impressions=_number(row['impressions'],cohort,_MAX_COUNT)
    clicks=_aggregate_count(row['clicks']);conversions=_aggregate_count(row['conversions'])
    # Counts refer to one explicitly defined click funnel, not disparate metrics.
    if clicks is None and conversions is not None or clicks is not None and (clicks>impressions or conversions is not None and conversions>clicks):_invalid()
    return {k:row[k] for k in _CAMPAIGN_KEYS}

def _experiment(row):
    if type(row) is not dict or set(row)!=set(_EXPERIMENT_KEYS):_invalid()
    _string(row['recordId'],_EXPERIMENT);_number(row['version'],1,1000);_hash(row['sourceSHA256'])
    start,_=_window(row,'testStart','testEndExclusive')
    _number(row['registeredAtEpoch'],_epoch(_MIN),_epoch(start))
    if type(row['method']) is not str or row['method'] not in ('matched_period_adult_aggregate','randomized_adult_aggregate'):_invalid()
    metric=row['primaryMetric'];denom=row['denominator']
    if type(metric) is not str or metric not in _DENOMINATORS or denom!=_DENOMINATORS[metric]:_invalid()
    _number(row['minimumAdultSample'],20,_MAX_COUNT)
    _string(row['baselineReceiptId'],_CAMPAIGN);_number(row['baselineReceiptVersion'],1,1000);_hash(row['baselineSourceSHA256'])
    if row['sourceSHA256']==row['baselineSourceSHA256']:_invalid()
    return {k:row[k] for k in _EXPERIMENT_KEYS}

def normalized(kind,rows):
    """Canonical ASCII bytes. One version per opaque record ID per approved batch."""
    if type(kind) is not str or kind not in KINDS or type(rows) not in (tuple,list) or not 1<=len(rows)<=12:_invalid()
    mapped=[(_campaign if kind==CAMPAIGNS else _experiment)(r) for r in rows]
    ids=[r['recordId'] for r in mapped];digests=[r['sourceSHA256'] for r in mapped]
    if len(ids)!=len(set(ids)) or len(digests)!=len(set(digests)):_invalid()
    ordered=sorted(mapped,key=lambda r:r['recordId'])
    return json.dumps({'schema':1,'kind':kind,'audience':'adult_aggregate_only','rows':ordered},separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

def checked(kind,content):
    try:
        if type(content) is not bytes or not 1<=len(content)<=16384:return False
        def pairs(values):
            r={}
            for k,v in values:
                if k in r:_invalid()
                r[k]=v
            return r
        doc=json.loads(content.decode('ascii'),object_pairs_hook=pairs)
        return type(doc) is dict and normalized(kind,doc['rows'])==content
    except (ValueError,TypeError,KeyError,UnicodeError,OverflowError,RecursionError):return False

def linked(campaign_content,experiment_content):
    """Every experiment must match an exact historical receipt version/hash.
    Matched-period comparisons use identically long non-overlapping windows.
    No performance results may be registered as an experiment definition.
    """
    try:
        if not checked(CAMPAIGNS,campaign_content) or not checked(EXPERIMENTS,experiment_content):return False
        histories={r['recordId']:r for r in json.loads(campaign_content)['rows']}
        defs=json.loads(experiment_content)['rows']
        for e in defs:
            c=histories.get(e['baselineReceiptId'])
            if c is None or (c['version'],c['sourceSHA256'])!=(e['baselineReceiptVersion'],e['baselineSourceSHA256']):return False
            a,b=_window(c,'periodStart','periodEndExclusive')
            x,y=_window(e,'testStart','testEndExclusive')
            if b>x or c['observedAtEpoch']>e['registeredAtEpoch']:return False
            if e['method']=='matched_period_adult_aggregate' and (b-a)!=(y-x):return False
            if c[e['denominator']] is None or min(c[e['denominator']],c['adultCohortSize'])<e['minimumAdultSample']:return False
        return True
    except (ValueError,TypeError,KeyError,UnicodeError):return False

class HistoricalEvidenceReader:
    """Trusted internal plan must supply exact current scope and immutable receipt."""
    def __init__(self,connect,*,expected_database,provider='openai'):
        if provider not in ('openai','deepseek'):raise ValueError('evidence provider')
        self._provider=provider
        if not callable(connect) or type(expected_database) is not str or not 1<=len(expected_database)<=63:raise ValueError('history reader configuration')
        self._connect=connect;self._database=expected_database
    def read(self,key,*,receipt_id,kind,expected_sha,scope_id,scope_generation,job_sha):
        try:
            if (type(key) is not ExecutionKey or not _key_ok(key) or any(type(x) is not str for x in (receipt_id,kind,expected_sha,scope_id,job_sha))
                or not _RECEIPT.fullmatch(receipt_id) or kind not in KINDS or not _SHA.fullmatch(expected_sha) or not _SHA.fullmatch(job_sha)
                or not _SCOPE.fullmatch(scope_id) or type(scope_generation) is not int or scope_generation<1):return None
            with closing(self._connect()) as db:
                if db.autocommit is not False or db.info.transaction_status.name!='IDLE':return None
                with db.transaction():
                    db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
                    db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                    db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                    row=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                      nullif(current_setting('smarton.tenant',true),''),nullif(current_setting('smarton.a14_history_subject',true),''),
                      rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                      NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
                      FROM pg_roles r WHERE rolname=current_user""").fetchone()
                    if row!=(self._database,'a14_history_reader','a14_history_reader',True,None,None,True,True):return None
                    acl=db.execute("""SELECT p.prosecdef,pg_get_userbyid(p.proowner)='snapshot_owner',p.provolatile='v',
                      cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                      has_function_privilege(current_user,p.oid,'EXECUTE'),
                      has_schema_privilege(current_user,'snapshot_v1','USAGE') AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE'),
                      NOT EXISTS(SELECT 1 FROM pg_proc other JOIN pg_namespace n ON n.oid=other.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND other.oid<>p.oid AND has_function_privilege(current_user,other.oid,'EXECUTE')),
                      NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))
                      FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(_SIG,)).fetchone()
                    if acl!=(True,)*8:return None
                    args=(key.tenant,key.subject,receipt_id,key.job_id,key.worker_actor,key.lease_generation,scope_id,scope_generation,job_sha,kind,expected_sha)
                    records=db.execute('SELECT * FROM snapshot_v1.a14_history_read(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)',args).fetchall()
                    if len(records)!=1 or len(records[0])!=3:return None
                    seen_kind,digest,content=records[0]
                    if seen_kind!=kind or digest!=expected_sha or type(content) is not bytes or sha256(content).hexdigest()!=digest or not checked(kind,content):return None
                    ref=ArtifactInput(receipt_id,key.tenant,kind,digest,'VERIFIED_JOB_INPUT',None,True)
                    return ref,ApprovedEvidence(key.tenant,receipt_id,digest,content,True,self._provider,scope_id)
        except Exception:return None
