"""Explicit disposable signed-catalog A01 broker review profile; never a production entrypoint.

The historical review remains pinned to smarton_w07_service:55432. This
separate executable admits only the actual synthetic signed-panel scratch
catalog smarton:5432 with role-specific native mTLS and a root-owned inherited
FD containing the exact ephemeral vault enrollment material. Existing broker
catalog/body/ACL/lease gates and protected FD6 response handoff remain mandatory.
"""
from base64 import b64decode
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import os,socket,stat,sys,time
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from psycopg.conninfo import conninfo_to_dict,make_conninfo
from internal.runtime import provider_openai_broker_positive_review as legacy
from internal.runtime.provider_broker_process_proposal import _load_binding,_peer,_binding_valid,_parse,_wire
from internal.runtime.provider_openai_broker_positive_packet_review import BUNDLE_FILE,MAX_BUNDLE,reconstruct
from internal.runtime.provider_openai_loopback_review_wire import OpenAILoopbackReviewWire,redacted_correlation
from internal.runtime.role_process_preflight import parse_dsn
from internal.skills.openai_transport import _payload
from internal.vault.customer_keys import VaultCipher,EncryptedSecret

DB='smarton'
HOST='127.0.0.1'
PORT='5432'
PURPOSE='disposable-signed-a01-mtls-broker-review-v1'
ENABLE='disposable_signed_a01_mtls_review'
ROOT=Path('/run/smarton-signed-a01-review')
ROLE=legacy.ROLE
CANONICAL_ROLE=legacy.CANONICAL_ROLE
ROLES=(ROLE,CANONICAL_ROLE)
NEED=legacy.need
CA=legacy.CA
FILES={ROLE:legacy.DSN,CANONICAL_ROLE:legacy.CANONICAL_DSN}
CERTS={r:r+'.crt' for r in ROLES}
KEYS={r:r+'.key' for r in ROLES}
INVENTORY=frozenset((CA,legacy.WIRE_FILE,BUNDLE_FILE,*FILES.values(),*CERTS.values(),*KEYS.values()))
# Exact NEW_PINS from the authoritative 95-phase dormant schema installer:
# deploy/smarton/customer_strategy_openai_a02_dormant_install_review.py
# Verified against actual signed scratch PG16; legacy profile stays unchanged.
RESPONSE_PREREQ_PIN='0c07cf9aa5e217253769a8948ea3995f6d681cb798bf163b06b17720c559d70c'
METADATA_PREREQ_PIN='f5c5681a7471c265a708e8905b45ff3ca5b859c21366a39288386a2bf4f880c7'

def mtls_dsn(raw,role):
    NEED(role in ROLES and type(raw) is bytes and 0<len(raw)<=4096)
    values=conninfo_to_dict(raw.decode('utf-8'))
    expected={'sslrootcert':str(ROOT/CA),'sslcert':str(ROOT/CERTS[role]),'sslkey':str(ROOT/KEYS[role])}
    NEED(all(values.get(k)==v for k,v in expected.items()))
    NEED((values.get('host'),values.get('port'),values.get('dbname'))==(HOST,PORT,DB))
    # Reuse the legacy strict DSN grammar for all non-mTLS parameters.
    # Its startup gate remains fixed to its original path; only this distinct
    # profile substitutes its fixed certificate inventory after validation.
    public={k:v for k,v in values.items() if k not in ('sslcert','sslkey')}
    public['sslrootcert']='/run/secrets/'+CA
    cfg=parse_dsn(make_conninfo(**public).encode('utf-8'),role,DB)
    return {**cfg,**expected}

def _read_inventory(root,uid):
    NEED(root==ROOT and type(uid) is int and uid>0)
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        meta=os.fstat(d)
        NEED(meta.st_uid==0 and meta.st_gid==uid and stat.S_IMODE(meta.st_mode)==0o750 and frozenset(os.listdir(d))==INVENTORY)
        def read(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
            try:
                a=os.fstat(fd)
                public=name==CA
                NEED(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and 0<a.st_size<=limit)
                NEED(stat.S_IMODE(a.st_mode)==(0o444 if public else 0o440) and (public or a.st_gid==uid))
                data=os.pread(fd,limit+1,0)
                b=os.fstat(fd)
                ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                NEED(len(data)==a.st_size and ident(a)==ident(b))
                return data
            finally:os.close(fd)
        ca=x509.load_pem_x509_certificate(read(CA,65536))
        cfg={};certs={}
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        for role in ROLES:
            cfg[role]=mtls_dsn(read(FILES[role],4096),role)
            cert=x509.load_pem_x509_certificate(read(CERTS[role],65536))
            private=load_pem_private_key(read(KEYS[role],65536),password=None)
            NEED(cert.subject==x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,role)]))
            NEED(cert.issuer==ca.subject and cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)==private.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
            certs[role]=cert
        NEED(cfg[ROLE]['password']!=cfg[CANONICAL_ROLE]['password'])
        NEED(certs[ROLE].serial_number!=certs[CANONICAL_ROLE].serial_number)
        need_distinct_keys={c.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo) for c in certs.values()}
        NEED(len(need_distinct_keys)==2)
        return cfg,certs,read(legacy.WIRE_FILE,384000),read(BUNDLE_FILE,MAX_BUNDLE)
    finally:os.close(d)

def native_mtls_connection(cfg,cert,role):
    import psycopg
    db=psycopg.connect(**cfg,autocommit=False)
    try:
        with db.transaction():
            db.execute("SET TRANSACTION READ ONLY")
            db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
            db.execute("SET LOCAL statement_timeout='5s'")
            row=db.execute("""SELECT current_database(),current_user,session_user,s.ssl,s.client_dn,s.client_serial
                FROM pg_stat_ssl s WHERE s.pid=pg_backend_pid()""").fetchone()
            NEED(row in ((DB,role,role,True,'CN='+role,cert.serial_number),(DB,role,role,True,'/CN='+role,cert.serial_number)))
        return db
    except Exception:
        db.close();raise

class SignedCatalogAdmission(legacy.CanonicalAdmissionReview):
    """Same exact admission flow, distinct verified endpoint and enrollment source."""
    @staticmethod
    def _catalog_allowed(database):
        return database==DB
    def __init__(self,meta,canonical,binding,plan_sha,current,wire,body,policy,req,enrollment):
        NEED(type(enrollment) is bytes and len(enrollment)==32)
        self._enrollment=enrollment
        super().__init__(meta,canonical,DB,binding,plan_sha,current,wire,body,policy,req)
    def _response_prerequisite_pin(self):
        return RESPONSE_PREREQ_PIN
    def _metadata_pinset(self):
        return tuple((sig,METADATA_PREREQ_PIN if sig=='snapshot_v1.broker_metadata_prerequisites()' else digest,definer,volatility,grant)
                     for sig,digest,definer,volatility,grant in legacy._PINS)
    def _decrypt_fixture_credential(self,tenant,record):
        # Exact ephemeral enrollment from the same signed scratch vault;
        # the base flow still requires its synthetic-only credential marker.
        return VaultCipher(lambda v:self._enrollment if v=='fixture-v1' else None,'fixture-v1').decrypt(tenant,EncryptedSecret(*record))
    def run_once(self):
        try:return super().run_once()
        finally:self._enrollment=None

def scoped_plan(raw,binding):
    v=_parse(raw,4096)
    NEED(v.get('purpose')==PURPOSE)
    db,digest=legacy.parse_plan(_wire({**v,'purpose':'managed-broker-metadata-startup-v1'}),binding)
    NEED(db==DB)
    return digest

def startup(binding_fd,peer,plan_fd,enrollment_fd):
    NEED(os.geteuid()!=0 and os.getuid()==os.geteuid() and os.getgroups()==[])
    NEED(os.environ.get('SMARTON_PROVIDER_BROKER_ENABLE')==ENABLE)
    NEED(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_','PYTHON')) or k.lower().endswith('_proxy') or k in ('SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ))
    binding=_load_binding(binding_fd,time.time)
    NEED(binding is not None and binding.broker_uid==os.geteuid())
    current=lambda:_peer(peer,binding,'broker',time.time)
    NEED(current())
    plan_sha=scoped_plan(legacy._root_descriptor(plan_fd),binding)
    enrollment=legacy._root_descriptor(enrollment_fd)
    NEED(len(enrollment)==32)
    cfg,certs,raw,bundle=_read_inventory(ROOT,binding.broker_uid)
    NEED(current())
    policy,req=reconstruct(bundle,binding,time.time)
    v=_parse(raw,384000)
    NEED(set(v)=={'port','certificate_b64','certificate_sha','payload_b64','correlation'})
    body=b64decode(v['payload_b64'],validate=True);cert=b64decode(v['certificate_b64'],validate=True)
    NEED(body==_payload(req) and 0<len(body)<=262144 and sha256(body).hexdigest()==binding.payload_sha256 and v['correlation']==redacted_correlation(binding.request_sha256))
    wire=OpenAILoopbackReviewWire(v['port'],cert,v['certificate_sha'],v['correlation'])
    def factory(role):return lambda:native_mtls_connection(cfg[role],certs[role],role)
    # Both connections authenticate by native TLS before the flow's exact SQL
    # catalog and ACL pins. No callback/grant is issued by this executable.
    for role in ROLES:
        with closing(factory(role)()):pass
    NEED(current())
    flow=SignedCatalogAdmission(factory(ROLE),factory(CANONICAL_ROLE),binding,plan_sha,current,wire,body,policy,req,enrollment)
    enrollment=None
    return flow.run_once()

def main():
    try:
        NEED(len(sys.argv)==1)
        with socket.socket(fileno=4) as peer:
            result=startup(3,peer,5,7)
            if result=='observed-response':
                print('Signed A01 broker review: HOLD (positive private fixture observation)',flush=True);return 78
    except Exception:pass
    print('Signed A01 broker review: HOLD (unavailable)',flush=True)
    return 78

if __name__=='__main__':sys.exit(main())
