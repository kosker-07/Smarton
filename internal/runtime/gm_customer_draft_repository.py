"""Fixed session-only safe GM strategy DTO; no private artifacts or writer authority."""
from contextlib import closing
from internal.contracts.service import Response
import re,unicodedata
_SIG="snapshot_v1.read_gm_customer_draft(bytea)"
# After the separate display approval is installed the reader has only this one; the two are never both allowed.
_ACCEPTED_SIG="snapshot_v1.read_gm_accepted_draft_v1(bytea)"
_ROLE="gm_customer_draft_reader"
_BAD=re.compile(r"(<|>|https?://|www\.|[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|(?:sk|bearer)[ _-][A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{12,}|[0-9]{7,}|[a-f0-9]{20,}|[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})",re.I)
_CHOICES={
'channel':('website','organic_search','email','organic_social','app_store','research','analytics'),
'proposed_work':('research','draft_content','improve_measurement','review_experiment','review_existing_asset'),
'metric':('sessions','qualified_leads','conversion_rate','engagement_rate','organic_visibility','retention','not_available'),
'horizon':('next_7_days','next_30_days','next_90_days'),'priority':('high','medium','low')}
def _loc(v,cap):
    return type(v) is dict and set(v)=={'tr','en'} and all(type(x) is str and 1<=len(x)<=cap and x==x.strip() and unicodedata.normalize('NFC',x)==x and not _BAD.search(x) and not any(unicodedata.category(c) in ('Cc','Cf','Cs','Co','Cn') for c in x) for x in v.values())
def project(value):
    if type(value) is not dict or set(value)!={'kind','strategy','generationAuthorized','executionAuthorized'} or value['kind']!='GM_FINAL_DRAFT' or value['generationAuthorized'] is not False or value['executionAuthorized'] is not False:return None
    s=value['strategy']
    if type(s) is not dict or set(s)!={'objective','recommendations','limitations'} or not _loc(s['objective'],280) or type(s['recommendations']) is not list or not 1<=len(s['recommendations'])<=6 or type(s['limitations']) is not list or not 1<=len(s['limitations'])<=4 or not all(_loc(x,240) for x in s['limitations']):return None
    for r in s['recommendations']:
        if type(r) is not dict or set(r)!={'title','rationale',*_CHOICES} or not _loc(r['title'],120) or not _loc(r['rationale'],480) or any(type(r[k]) is not str or r[k] not in vals for k,vals in _CHOICES.items()):return None
    return value
class GMCustomerDraftRepository:
    def __init__(self,factory,*,expected_database,accepted_display=False):
        if type(accepted_display) is not bool:raise ValueError('draft reader configuration')
        self.accepted_display=accepted_display;self._factory=factory;self._db=expected_database;self._sig=_ACCEPTED_SIG if accepted_display else _SIG
    def _call(self,digest=None):
        with closing(self._factory()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
            with db.transaction():
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp');db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='8s'")
                ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                    rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                    NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
                    NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY')
                    FROM pg_roles r WHERE rolname=current_user""").fetchone()
                if ident!=(self._db,_ROLE,_ROLE,True,True,True,True):raise ValueError()
                acl=db.execute("""SELECT EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure(%s) AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND p.oid<>to_regprocedure(%s) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                    NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(self._sig,self._sig)).fetchone()
                if acl!=(True,True,True):raise ValueError()
                if digest is None:return True
                return db.execute("SELECT * FROM "+self._sig.split("(")[0]+"(%s)",(digest,)).fetchall()
    def ready(self):
        try:return self._call() is True
        except Exception:return False
    def latest(self,digest):
        if type(digest) is not bytes or len(digest)!=32:return Response(401,{})
        try:
            r=self._call(digest)
            if len(r)!=1 or len(r[0])!=2:return Response(503,{})
            status,body=r[0]
            if type(status) is not int:return Response(503,{})
            if status in (401,403,404) and body=={}:return Response(status,{})
            if status==200 and project(body) is not None:return Response(200,body)
        except Exception:pass
        return Response(503,{})
