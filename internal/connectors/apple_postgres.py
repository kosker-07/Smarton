"""Dedicated Apple DB roles; no raw provider bodies, tokens, or customer selectors."""
from contextlib import closing
from datetime import date,datetime,timezone
from internal.connectors.apple_ads_live import AppleBinding,AppleObservation,AppleAdsReportClient,AppleAdsLiveBroker
from internal.connectors.marketing_reports import APPLE,MarketingBinding,_binding_ok
from internal.connectors.read_broker import Grant
from internal.contracts.service import Context,Response
import re

_WRITER=('snapshot_v1.apple_source_allowed(text,text,text,bigint,bigint,bytea,text,text,text,text,text,text)',
         'snapshot_v1.apple_append(text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,bytea,bytea,bytea,date,bigint,bigint)')
_READER=('snapshot_v1.read_customer_apple(bytea)',)
_APPROVER=('snapshot_v1.apple_approve_binding(text,text,text,bigint,bigint,bytea,text,text,text,text,text,text,bigint)',
           'snapshot_v1.apple_revoke_binding(text,text,text,bigint,bigint,bytea)')
def _args(context,binding,grant):
    if type(context) is not Context or context.mfa is not True or type(binding) is not AppleBinding or type(binding.inventory) is not MarketingBinding or type(grant) is not Grant:raise ValueError()
    b=binding.inventory
    if (context.tenant,context.subject)!=(b.tenant,binding.subject) or (grant.tenant,grant.subject,grant.source,grant.account)!=(b.tenant,binding.subject,APPLE,b.account) or grant.active is not True or grant.membership_active is not True or type(grant.scopes) is not frozenset or grant.scopes!=frozenset({'campaign_group:read:taps'}) or not _binding_ok(b,b.tenant,APPLE,b.account,grant):raise ValueError()
    return (b.tenant,binding.subject,b.account,grant.generation,b.generation,b.fingerprint,binding.org_id,b.provider_account,b.app_id,b.campaign_id,b.currency,binding.credential_ref)
def _sha(v):return type(v) is bytes and len(v)==32
class _Role:
    def __init__(self,factory,*,expected_database,role,sigs):
        if not callable(factory) or type(expected_database) is not str or not expected_database:raise ValueError('Apple DB configuration')
        self._factory=factory;self._db=expected_database;self._role=role;self._sigs=sigs
    def _call(self,index,args):
        with closing(self._factory()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError()
            with db.transaction():
                db.execute('SET LOCAL search_path=pg_catalog,pg_temp');db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='8s'")
                ident=db.execute("""SELECT current_database(),current_user,session_user,pg_my_temp_schema()=0,
                     rolcanlogin AND NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolinherit OR rolreplication),
                     NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
                     NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY'),
                     NOT EXISTS(SELECT 1 FROM pg_namespace n WHERE n.nspname IN ('snapshot_v1','profile_v1','public') AND has_schema_privilege(current_user,n.oid,'CREATE'))
                     FROM pg_roles r WHERE rolname=current_user""").fetchone()
                if ident!=(self._db,self._role,self._role,True,True,True,True,True):raise ValueError()
                acl=db.execute("""SELECT (SELECT count(*)=%s FROM pg_proc p WHERE p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x)) AND p.prosecdef AND pg_get_userbyid(p.proowner)='snapshot_owner' AND p.provolatile='v' AND cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp' AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                     NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND NOT(p.oid=ANY(SELECT to_regprocedure(x)::oid FROM unnest(%s::text[]) u(x))) AND has_function_privilege(current_user,p.oid,'EXECUTE')),
                     NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('snapshot_v1','profile_v1') AND c.relkind IN ('r','p','v','m','f') AND(has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(len(self._sigs),list(self._sigs),list(self._sigs))).fetchone()
                if acl!=(True,True,True):raise ValueError()
                if index is None:return True
                name=self._sigs[index].split('(')[0]
                marks=','.join(['%s']*len(args))
                return db.execute('SELECT * FROM '+name+'('+marks+')',args).fetchall()
    def ready(self):
        try:return self._call(None,()) is True
        except Exception:return False

class AppleBindingApprover(_Role):
    """Internal approved operator only. Never exposed as a customer API."""
    def __init__(self,factory,*,expected_database):super().__init__(factory,expected_database=expected_database,role='apple_binding_approver',sigs=_APPROVER)
    def approve(self,context,binding,grant,expires):
        try:return type(expires) is int and self._call(0,(*_args(context,binding,grant),expires))==[(True,)]
        except Exception:return False
    def revoke(self,context,binding,grant):
        try:return self._call(1,_args(context,binding,grant)[:6])==[(True,)]
        except Exception:return False

class AppleObservationStore(_Role):
    def __init__(self,factory,*,expected_database):super().__init__(factory,expected_database=expected_database,role='apple_observation_writer',sigs=_WRITER)
    def authorize(self,context,binding,grant):
        try:return self._call(0,_args(context,binding,grant))==[(True,)]
        except Exception:return False
    def __call__(self,context,binding,grant,observation):
        try:
            args=_args(context,binding,grant)
            if type(observation) is not AppleObservation or observation.verified_transport is not True or observation.binding_sha256!=args[5] or observation.grant_generation!=grant.generation or not all(_sha(x) for x in (observation.request_sha256,observation.acl_sha256,observation.report_sha256)) or type(observation.day) is not str or type(observation.as_of) is not int or type(observation.taps) is not int:return None
            rows=self._call(1,(*args,observation.request_sha256,observation.acl_sha256,observation.report_sha256,date.fromisoformat(observation.day),observation.as_of,observation.taps))
            return rows[0][0] if len(rows)==1 and len(rows[0])==1 and _sha(rows[0][0]) else None
        except Exception:return None

class CustomerAppleRepository(_Role):
    """Session-only fixed read; no account or receipt selector and no provider call."""
    def __init__(self,factory,*,expected_database):super().__init__(factory,expected_database=expected_database,role='apple_customer_reader',sigs=_READER)
    def latest(self,digest):
        if not _sha(digest):return Response(401,{})
        try:
            rows=self._call(0,(digest,))
            if len(rows)!=1 or len(rows[0])!=2:return Response(503,{})
            status,body=rows[0]
            if type(status) is not int or type(body) is not dict:return Response(503,{})
            if status in (401,404) and not body:return Response(status,{})
            if status!=200 or set(body)!={'source','metric','quality','day','asOf','taps'} or (body['source'],body['metric'],body['quality'])!=('apple_ads','taps','observed_not_final') or type(body['asOf']) is not int or not 0<body['asOf']<=253402300799 or type(body['taps']) is not int or not 0<=body['taps']<=2**53-1 or type(body['day']) is not str or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',body['day']):return Response(503,{})
            date.fromisoformat(body['day'])
            return Response(200,body)
        except Exception:return Response(503,{})

def create_apple_live_broker(postgres,binding_repository,writer_factory,*,expected_database,token_resolver,enabled=False,clock=None):
    """Composition remains disabled unless explicitly authorized by trusted launcher."""
    import time
    clock=clock or time.time
    writer=AppleObservationStore(writer_factory,expected_database=expected_database)
    client=AppleAdsReportClient(token_resolver,enabled=enabled is True,clock=clock)
    return AppleAdsLiveBroker(postgres,binding_repository,client,writer,source_authorizer=writer.authorize,clock=clock)
