"""Independent signed scratch A01 receipt reviewer, only local mTLS, no provider.

Different explicit disposable mount and purpose from historical 55432
reviewer. Inherits exact reconstruction and ACL/pin checks, never receives
vault enrollment, broker/worker credentials, challenge, or raw API key.
"""
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
import json,os,stat,sys
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_pem_private_key
from psycopg.conninfo import conninfo_to_dict,make_conninfo
from internal.runtime import provider_openai_a01_receipt_reviewer_process as legacy
from internal.runtime.provider_openai_broker_signed_mtls_review import native_mtls_connection
from internal.runtime.role_process_preflight import parse_dsn
from internal.skills.production_receipt import ProductionUsageReviewer

DB='smarton';ROLE=legacy.ROLE
PURPOSE='disposable-signed-a01-independent-mtls-receipt-v1'
ENABLE='disposable_signed_a01_mtls_reviewer'
ROOT=Path('/run/smarton-signed-a01-receipt-review')
CA=legacy.CA;DSN=legacy.DSN;CERT=ROLE+'.crt';KEY=ROLE+'.key'
INVENTORY=frozenset((CA,DSN,CERT,KEY))
need=legacy.need

def mtls_dsn(raw):
    v=conninfo_to_dict(raw.decode("utf-8"))
    paths={'sslrootcert':str(ROOT/CA),'sslcert':str(ROOT/CERT),'sslkey':str(ROOT/KEY)}
    need(all(v.get(k)==val for k,val in paths.items()) and (v.get('host'),v.get('port'),v.get('dbname'))==('127.0.0.1','5432',DB))
    base={k:val for k,val in v.items() if k not in ('sslcert','sslkey')}
    base['sslrootcert']='/run/secrets/'+CA
    return {**parse_dsn(make_conninfo(**base).encode(),ROLE,DB),**paths}

def load_mtls(uid):
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        info=os.fstat(d)
        need(info.st_uid==0 and info.st_gid==uid and stat.S_IMODE(info.st_mode)==0o750 and frozenset(os.listdir(d))==INVENTORY)
        def read(name,limit):
            fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
            try:
                a=os.fstat(fd);public=name==CA
                need(stat.S_ISREG(a.st_mode) and a.st_uid==0 and a.st_nlink==1 and 0<a.st_size<=limit)
                need(stat.S_IMODE(a.st_mode)==(0o444 if public else 0o440) and (public or a.st_gid==uid))
                raw=os.pread(fd,limit+1,0);b=os.fstat(fd)
                ident=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_gid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                need(len(raw)==a.st_size and ident(a)==ident(b));return raw
            finally:os.close(fd)
        ca=x509.load_pem_x509_certificate(read(CA,65536))
        cfg=mtls_dsn(read(DSN,4096))
        cert=x509.load_pem_x509_certificate(read(CERT,65536))
        key=load_pem_private_key(read(KEY,65536),password=None)
        need(cert.subject==x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,ROLE)]) and cert.issuer==ca.subject)
        need(not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        need(set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)=={x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH})
        need(cert.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)==key.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
        return cfg,cert
    finally:os.close(d)

def main():
    stage='identity'
    try:
        need(os.geteuid()!=0 and len(sys.argv)==1 and os.environ.get('SMARTON_MANAGED_RECEIPT_REVIEW')==ENABLE)
        need(not any(k.startswith(('PG','OPENAI_','DEEPSEEK_','NVIDIA_','SSL_','LD_','PYTHON')) or k.lower().endswith('_proxy') or k in ('SMARTON_PROVIDER_AUTHORIZATION','SMARTON_VAULT_KEY') for k in os.environ))
        stage='review';p,key,response=legacy._scoped_review(legacy.root_fd(3,131072),legacy.root_fd(4,262144),PURPOSE,DB)
        stage='mount';cfg,cert=load_mtls(p['reviewer_uid']);legacy.identity(p)
        def connect():return native_mtls_connection(cfg,cert,ROLE)
        stage='acl'
        with closing(connect()) as db:legacy._reviewer_preflight(db,DB)
        legacy.identity(p);e=response.evidence;u=response.usage
        stage='confirm'
        with closing(connect()) as db:
            legacy._reviewer_preflight(db,DB)
            with db.transaction():
                db.execute("SET LOCAL search_path=pg_catalog,pg_temp")
                db.execute("SET LOCAL lock_timeout='2s'")
                db.execute("SET LOCAL statement_timeout='5s'")
                need(db.execute("SELECT set_config('smarton.tenant',%s,true)",(key.tenant,)).fetchone()==(key.tenant,))
                legacy.identity(p)
                need(db.execute("SELECT "+legacy.CONFIRM.split('(')[0]+"("+','.join(['%s']*13)+")",
                    (key.tenant,key.subject,key.job_id,e.request_sha256,e.payload_sha256,e.configuration_sha256,e.response_id_sha256,e.response_sha256,e.reply_sha256,
                    response.normalized_sha256,u.input_tokens,u.output_tokens,u.cost_microusd)).fetchone()==(True,))
        stage='receipt';legacy.identity(p)
        reviewer=ProductionUsageReviewer(connect,key,lambda candidate:u if candidate==e else None,expected_database=DB,provider_mode='openai',provider_marker=True)
        need(reviewer(e)==u)
        print(json.dumps({'status':'RECEIPT_COMMITTED','pid':os.getpid(),'uid':os.geteuid(),
            'request_sha':e.request_sha256,'payload_sha':e.payload_sha256,'response_sha':e.response_sha256,
            'reply_sha':e.reply_sha256,'normalized_sha':response.normalized_sha256,'usage':asdict(u),
            'exact_acl':True,'protected_mount':True},sort_keys=True),flush=True)
        return 0
    except Exception as e:
        print(json.dumps({'status':'HOLD','stage':stage,'error':type(e).__name__},sort_keys=True),flush=True)
        return 78
if __name__=='__main__':sys.exit(main())
