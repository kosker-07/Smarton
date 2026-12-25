"""Review-only GA4 consent-bound collector composition. Fixed read-only Google wire.

Three separately authenticated roles hold source, audit, append authority. No
web customer entry or worker receives the Google service credential or DB DSNs.
"""
from contextlib import closing
from datetime import date
from hashlib import sha256
import json,time
from internal.contracts.service import Context
from internal.connectors.ga4_live import Binding,GA4ReportClient,GoogleServiceAccountTokens,ScopedToken
from internal.connectors.ga4_admin_stream import GA4AdminStreamVerifier,StreamSetupProof
from internal.connectors.marketing_reports import GOOGLE,MarketingBinding
from internal.connectors.read_broker import Grant
from internal.runtime.ga4_core_consent_metadata import VerifiedConsentMetadata,STATUS
from internal.runtime.ga4_core_peer import CoreExecutionPeer

ROLES={'source':'ga4_core_execution_source','audit':'ga4_core_execution_audit','append':'ga4_observation_writer'}
SQL={'source':'SELECT snapshot_v1.ga4_core_execution_source(%s,%s,%s,%s,%s,%s,%s,%s)',
     'audit':'SELECT snapshot_v1.ga4_core_execution_audit(%s,%s,%s,%s,%s,%s::date,%s,%s,%s,%s,%s)',
     'append':'SELECT snapshot_v1.ga4_core_execution_append(%s,%s,%s)'}
PINS={'snapshot_v1.ga4_core_execution_peer()': ('d7501d9f12c279c50c2abcd933c9d5a1ad0085eea2df8dad8090a00bcbb57a0c', True, 's'), 'snapshot_v1.ga4_core_execution_bound(bytea,bytea,bytea)': ('2f2eb5b8606cdc7e4dbc06ebeb60a93250b0996c8fe7bb49db8497b24a7c861b', False, 'v'), 'snapshot_v1.ga4_core_execution_source(bytea,bytea,bytea,text,bytea,bigint,text,bytea)': ('611fbd5f8bc6cebbd4f227d1e3ddadb82c0c9a7517df1878267a087fa175a4d7', True, 'v'), 'snapshot_v1.ga4_core_execution_payload(bytea,bytea,date,bigint,bigint,bytea,bytea,bigint)': ('0690e40634cb7b5e73afc56de1c9ce79488144f0af10cff46740d5f8d3901b69', False, 'i'), 'snapshot_v1.ga4_core_execution_audit(bytea,bytea,bytea,bytea,bytea,date,bigint,bigint,bytea,bytea,bigint)': ('497314a48424d85d7bd6004101b34c6d4f6fea9cf249d957b10581241692df5e', True, 'v'), 'snapshot_v1.ga4_core_execution_append(bytea,bytea,bytea)': ('8cfb12176751af29f067978983c4939c85f01a10903fc064bd8e019c2f0554cc', True, 'v')}

def _digest(x):return type(x) is bytes and len(x)==32

class CoreExecutionRole:
    """Exact dedicated identity (TLS peer digest is computed by PostgreSQL)."""
    def __init__(self,factory,*,expected_database,role,peer):
        if not callable(factory) or type(expected_database) is not str or not expected_database or role not in ROLES or not _digest(peer):raise ValueError('GA4 execution role')
        self.factory=factory;self.db=expected_database;self.role=role;self.peer=peer
    def call(self,args):
        with closing(self.factory()) as db:
            if db.autocommit is not False or db.info.transaction_status.name!='IDLE':raise ValueError('GA4 execution connection')
            with db.transaction():
                db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE');db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
                db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
                identity=db.execute('SELECT current_database(),current_user,session_user,snapshot_v1.ga4_core_execution_peer()').fetchone()
                if identity!=(self.db,ROLES[self.role],ROLES[self.role],self.peer):raise ValueError('GA4 execution peer')
                for signature,(body,definer,vol) in PINS.items():
                    catalog=db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),pg_get_userbyid(p.proowner),p.prosecdef,p.provolatile::text,
                      cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',
                      NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)
                      FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(signature,)).fetchone()
                    if catalog!=(body,'snapshot_owner',definer,vol,True,True):raise ValueError('GA4 execution catalog')
                row=db.execute(SQL[self.role],args).fetchone()
                if type(row) is not tuple or len(row)!=1:raise ValueError('GA4 execution result')
                return row[0]

class GA4CoreExecution:
    """A one-shot service operation from a signed consent, not a caller-supplied MFA boolean."""
    def __init__(self,source,audit,append,tokens,*,enabled=False,clock=time.time,independent=False):
        r=(source,audit,append)
        # Existing exact direct-role composition remains for isolated review
        # fixtures only. Product launcher explicitly demands Unix peers; it
        # cannot receive audit/append DSNs or arbitrary callable substitutes.
        exact=(type(source) is CoreExecutionRole and type(audit) is CoreExecutionPeer and type(append) is CoreExecutionPeer) if independent is True else all(type(x) is CoreExecutionRole for x in r)
        if type(independent) is not bool or not exact or tuple(x.role for x in r)!=('source','audit','append') or len({x.peer for x in r})!=3 or len({x.db for x in r})!=1 or type(tokens) is not GoogleServiceAccountTokens or type(enabled) is not bool or not callable(clock):raise ValueError('GA4 execution configuration')
        if independent and (audit.plan!=append.plan or source.peer!=audit.plan.peer('source')):raise ValueError('GA4 independent execution plan')
        self.source,self.audit,self.append,self.tokens=source,audit,append,tokens;self.enabled=enabled;self.clock=clock;self.independent=independent
    def collect(self,consent,binding):
        if not self.enabled or type(consent) is not VerifiedConsentMetadata or consent.status!=STATUS or consent.execution_authorized is not False or not all(map(_digest,(consent.action_sha256,consent.state_sha256,consent.token_sha256))) or type(binding) is not Binding or type(binding.inventory) is not MarketingBinding or binding.credential_ref!='ga4-mvp-viewer' or type(binding.credential_generation) is not int:return None
        a=(consent.action_sha256,consent.state_sha256,consent.token_sha256);b=binding.inventory
        if b.source!=GOOGLE:return None
        if self.independent:
            plan=self.audit.plan
            if (a,binding.subject,b.fingerprint,binding.credential_generation)!=(plan.arguments(),plan.subject,plan.binding_sha,plan.generation):return None
        def source(op,payload=None):return self.source.call((*a,binding.subject,b.fingerprint,binding.credential_generation,op,payload))
        try:
            expiry=source('begin')
            if type(expiry) is not int or self.clock()+15>=expiry:return None
            def current():return self.clock()+15<expiry and source('current')==expiry
            # DB has proven current signed MFA consent, exact current membership,
            # independent reviewer, exact scope, credential generation and TLS peer.
            context=Context(b.tenant,binding.subject,True,False)
            grant=Grant(b.tenant,binding.subject,GOOGLE,b.account,frozenset({'property:read:sessions'}),True,True,expiry,b.grant_generation)
            if source('oauth')!=expiry:return None
            token=self.tokens(binding.credential_ref,before_send=current)
            if type(token) is not ScopedToken or not current():return None
            def token_once(ref):return token if ref==binding.credential_ref and current() else None
            # One actual scoped token, no repeated token exchange and no provider fallback.
            if source('setup')!=expiry:return None
            proof=GA4AdminStreamVerifier(token_once,lambda c,bb,g:(c,bb,g)==(context,binding,grant) and current(),enabled=True,clock=self.clock).verify(context,binding,grant)
            if type(proof) is not StreamSetupProof or not proof.fixed_transport or not current():return None
            if source('report')!=expiry:return None
            observation=GA4ReportClient(token_once,enabled=True,clock=self.clock).read(binding,grant,source_authorizer=current)
            if not current():return None
            payload=(observation.request_sha256,observation.response_sha256,date.fromisoformat(observation.day),observation.as_of,observation.sessions,proof.request_sha256,proof.response_sha256,proof.observed_at)
            digest=sha256(json.dumps([payload[0].hex(),payload[1].hex(),payload[2].isoformat(),payload[3],payload[4],payload[5].hex(),payload[6].hex(),payload[7]],ensure_ascii=True,separators=(', ',': ')).encode('utf-8')).digest()
            if source('seal',digest)!=expiry:return None
            if self.audit.call((*a,*payload)) is not True:return None
            receipt=self.append.call(a)
            return receipt if _digest(receipt) else None
        except Exception:return None  # No retry, no raw error or provider data.
