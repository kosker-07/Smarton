"""Private fixed one-shot GA4 source/audit/append service entrypoint.

The source holds only source DB + Google credential mounts. The independent
audit and append OS processes each hold one different DB identity and no
provider credentials; the only handoff is exact root-plan Unix peer IPC.
No HTTP route, browser token, arbitrary DSN, provider fallback or retry.
"""
from contextlib import ExitStack,closing
import os
import re
import stat
import sys

from cryptography import x509
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from internal.connectors.ga4_live import Binding,GoogleServiceAccountTokens
from internal.connectors.marketing_reports import GOOGLE,MarketingBinding,_binding_ok
from internal.connectors.read_broker import Grant
from internal.runtime.ga4_core_consent_metadata import VerifiedConsentMetadata
from internal.runtime.ga4_core_execution import CoreExecutionRole,GA4CoreExecution,ROLES,PINS
from internal.runtime.ga4_core_peer import CoreExecutionPeer,DATABASE,UIDS,IPC_GID,parse_plan,strict_json,need,integer,label,serve

ROOT='/run/smarton-ga4-role'
HOST='smarton-customer-db.railway.internal'
_ENABLE='SMARTON_GA4_CORE_COLLECT_ENABLE'
_KIND='SMARTON_GA4_ROLE'
_COMMON=frozenset(('plan.json','db.json','ca.pem','client.crt','client.key'))
_SOURCE=_COMMON|{'binding.json','google-service.json'}
_RPC={
 'source':'snapshot_v1.ga4_core_execution_source(bytea,bytea,bytea,text,bytea,bigint,text,bytea)',
 'audit':'snapshot_v1.ga4_core_execution_audit(bytea,bytea,bytea,bytea,bytea,date,bigint,bigint,bytea,bytea,bigint)',
 'append':'snapshot_v1.ga4_core_execution_append(bytea,bytea,bytea)'}
_PEER='snapshot_v1.ga4_core_execution_peer()'

def _snapshot(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)

class FixedFile:
    """Protected immutable file, read by FD; key bytes never copied for TLS."""
    def __init__(self,stack,directory,name,uid,limit):
        self.fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=directory)
        stack.callback(os.close,self.fd)
        self.limit=limit;st=os.fstat(self.fd)
        need(stat.S_ISREG(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,uid,0o440)
             and st.st_nlink==1 and 0<st.st_size<=limit)
        self.identity=_snapshot(st)
    def current(self):
        need(_snapshot(os.fstat(self.fd))==self.identity)
    def read(self):
        self.current();out=bytearray();size=self.identity[6]
        while len(out)<size:
            chunk=os.pread(self.fd,size-len(out),len(out));need(bool(chunk));out.extend(chunk)
        self.current();need(len(out)==size)
        return bytes(out)
    def path(self):
        self.current()
        # libpq reopens these exact inherited file descriptors in this
        # process, never a replaceable caller path or another role's file.
        return '/proc/self/fd/'+str(self.fd)

class Mount:
    def __init__(self,stack,kind):
        uid=UIDS[kind]
        root=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        stack.callback(os.close,root)
        st=os.fstat(root)
        need((st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(0,uid,0o550))
        names=_SOURCE if kind=='source' else _COMMON
        need(set(os.listdir(root))==names)
        limits={'plan.json':4096,'db.json':1024,'ca.pem':65536,'client.crt':65536,'client.key':65536,
                'binding.json':16384,'google-service.json':16384}
        self.files={name:FixedFile(stack,root,name,uid,limits[name]) for name in sorted(names)}
        need(len({x.identity[:2] for x in self.files.values()})==len(self.files))
        self.plan=parse_plan(self.files['plan.json'].read())
        self.kind=kind
        cfg=strict_json(self.files['db.json'].read())
        need(type(cfg) is dict and set(cfg)=={'version','role','password'} and type(cfg['version']) is int
             and cfg['version']==1 and cfg['role']==ROLES[kind] and type(cfg['password']) is str
             and re.fullmatch(r'[a-f0-9]{64}',cfg['password']) is not None)
        cert=x509.load_pem_x509_certificate(self.files['client.crt'].read())
        ca=x509.load_pem_x509_certificate(self.files['ca.pem'].read())
        cn=cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        need(len(cn)==1 and cn[0].value==ROLES[kind] and cert.issuer==ca.subject
             and ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
             and ExtendedKeyUsageOID.CLIENT_AUTH in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        cert.verify_directly_issued_by(ca)
        self.params={'host':HOST,'port':5432,'dbname':DATABASE,'user':ROLES[kind],'password':cfg['password'],
                     'sslmode':'verify-full','sslrootcert':self.files['ca.pem'].path(),
                     'sslcert':self.files['client.crt'].path(),'sslkey':self.files['client.key'].path(),'connect_timeout':3}
    def current(self):
        now=self.plan.current()
        for f in self.files.values():f.current()
        return now
    def connection(self):
        self.current()
        import psycopg
        return psycopg.connect(**self.params,autocommit=False,application_name='smarton-ga4-'+self.kind)
    def binding(self):
        need(self.kind=='source')
        d=strict_json(self.files['binding.json'].read())
        need(type(d) is dict and set(d)=={'subject','inventory','credentialRef','credentialGeneration'}
             and label(d['subject'])==self.plan.subject and d['credentialRef']=='ga4-mvp-viewer'
             and integer(d['credentialGeneration'],1)==self.plan.generation
             and type(d['inventory']) is dict and set(d['inventory'])==set(MarketingBinding.__dataclass_fields__))
        b=MarketingBinding(**d['inventory']);need(b.source==GOOGLE and b.fingerprint==self.plan.binding_sha)
        g=Grant(label(b.tenant),d['subject'],GOOGLE,label(b.account),frozenset({'property:read:sessions'}),True,True,self.plan.expires,b.grant_generation)
        need(_binding_ok(b,b.tenant,GOOGLE,b.account,g))
        return Binding(b,d['subject'],d['credentialRef'],d['credentialGeneration'])
    def google_secret(self,ref):
        # The exact existing GoogleServiceAccountTokens calls the current DB
        # source fence before this function and after signing/before TLS bytes.
        self.current();need(self.kind=='source' and ref=='ga4-mvp-viewer')
        return strict_json(self.files['google-service.json'].read())

def _attest(mount):
    """Actual identity/catalog/privilege preflight, no state/credential/wire."""
    kind=mount.kind
    with closing(mount.connection()) as db:
        need(db.autocommit is False and db.info.transaction_status.name=='IDLE')
        with db.transaction():
            db.execute('SET TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE')
            db.execute('SET LOCAL search_path=pg_catalog,pg_temp')
            db.execute("SET LOCAL lock_timeout='3s'");db.execute("SET LOCAL statement_timeout='5s'")
            row=db.execute("""SELECT current_database(),current_user,session_user,
              current_setting('transaction_isolation'),current_setting('transaction_read_only'),pg_my_temp_schema()=0,
              r.rolcanlogin AND NOT(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolinherit OR r.rolreplication),
              NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid),
              snapshot_v1.ga4_core_execution_peer() FROM pg_roles r WHERE r.rolname=current_user""").fetchone()
            need(row==(DATABASE,ROLES[kind],ROLES[kind],'read committed','off',True,True,True,mount.plan.peer(kind)))
            allowed=(_PEER,_RPC[kind])
            acl=db.execute("""SELECT has_schema_privilege(current_user,'snapshot_v1','USAGE')
              AND NOT has_schema_privilege(current_user,'snapshot_v1','CREATE')
              AND has_function_privilege(current_user,to_regprocedure(%s),'EXECUTE')
              AND has_function_privilege(current_user,to_regprocedure(%s),'EXECUTE')
              AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')
                  AND left(n.nspname,8)<>'pg_temp_' AND left(n.nspname,14)<>'pg_toast_temp_'
                  AND has_function_privilege(current_user,p.oid,'EXECUTE')
                  AND p.oid NOT IN (to_regprocedure(%s),to_regprocedure(%s)))
              AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname NOT IN ('pg_catalog','information_schema','pg_toast')
                  AND left(n.nspname,8)<>'pg_temp_' AND left(n.nspname,14)<>'pg_toast_temp_'
                  AND c.relkind IN ('r','p','v','m','f')
                  AND (has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
                       OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE,TRIGGER')))""",(*allowed,*allowed)).fetchone()
            need(acl==(True,))
            for signature,(body,definer,vol) in PINS.items():
                row=db.execute("""SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),pg_get_userbyid(p.proowner),p.prosecdef,p.provolatile::text,
                   COALESCE(cardinality(p.proconfig)=1 AND replace(p.proconfig[1],' ','')='search_path=pg_catalog,pg_temp',false),
                   NOT EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0)
                   FROM pg_proc p WHERE p.oid=to_regprocedure(%s)""",(signature,)).fetchone()
                need(row==(body,'snapshot_owner',definer,vol,True,True))
    return True

def run():
    enabled=os.environ.get(_ENABLE,'0')
    need(enabled in ('0','1'))
    if enabled=='0':return 'DISABLED'
    kind=os.environ.get(_KIND,'source');need(kind in UIDS)
    uid=UIDS[kind]
    need((os.getuid(),os.geteuid(),os.getgid(),os.getegid())==(uid,uid,uid,uid)
         and IPC_GID in os.getgroups() and set(os.getgroups())<={uid,IPC_GID})
    for k in os.environ:
        need(not (k.startswith(('PG','POSTGRES_','DATABASE_','GOOGLE_','OPENAI_','DEEPSEEK_','HIGGSFIELD_','SSL_CERT','LD_'))
              or k.lower().endswith('_proxy') or k in ('PYTHONPATH','PYTHONHOME','PYTHONUSERBASE','PYTHONSTARTUP')
              or (k.startswith('SMARTON_') and k not in (_ENABLE,_KIND))))
    with ExitStack() as stack:
        mount=Mount(stack,kind);need(_attest(mount))
        plan=mount.plan;role=CoreExecutionRole(mount.connection,expected_database=DATABASE,role=kind,peer=plan.peer(kind))
        if kind!='source':
            return 'COMPLETE' if serve(kind,plan,role,lambda:_attest(mount)) else 'HOLD'
        binding=mount.binding()
        audit=CoreExecutionPeer('audit',plan);append=CoreExecutionPeer('append',plan)
        need(audit.attest() and append.attest())
        meta=VerifiedConsentMetadata(*plan.arguments())
        tokens=GoogleServiceAccountTokens(mount.google_secret,clock=mount.current)
        execution=GA4CoreExecution(role,audit,append,tokens,enabled=True,clock=mount.current,independent=True)
        mount.current()
        got=execution.collect(meta,binding)
        return 'COLLECTED' if type(got) is bytes and len(got)==32 else 'HOLD'

def main():
    try:
        need(len(sys.argv)==1)
        result=run()
    except Exception:
        result='HOLD'
    print(result,flush=True)
    return 0 if result in ('DISABLED','COMPLETE','COLLECTED') else 2

if __name__=='__main__':raise SystemExit(main())
